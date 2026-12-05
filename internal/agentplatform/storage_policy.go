package agentplatform

import (
	"context"
	"net/http"
	"slices"
	"sort"
	"time"
)

func sameStorageScope(a, b storageOwnership) bool {
	return a.Scope == b.Scope && a.OwnerID == b.OwnerID
}

func validateStoragePolicy(reg storageRegistry, p StoragePolicy) error {
	if !slices.Contains([]string{"single", "most_free", "priority", "round_robin"}, p.Aggregation) {
		return invalid("Unsupported storage policy aggregation.")
	}
	if len(p.DeviceIDs) == 0 || p.MinTotalReplicas < 1 || p.MinTotalReplicas > len(p.DeviceIDs) {
		return invalid("minTotalReplicas must be between one and the number of policy devices.")
	}
	devices := make(map[string]bool, len(p.DeviceIDs))
	for _, id := range p.DeviceIDs {
		dev, ok := reg.Devices[id]
		if devices[id] || !ok || !sameStorageScope(p.storageOwnership, dev.storageOwnership) {
			return invalid("Policy devices must be unique and belong to the same storage scope and owner.")
		}
		devices[id] = true
	}
	rules := make(map[string]bool, len(p.Rules))
	for _, r := range p.Rules {
		if !safeID(r.ID) || rules[r.ID] || !label(r.Name, 128) || r.MinReplicas < 1 || r.MinReplicas > len(r.DeviceIDs) || (r.WriteMode != "sync" && r.WriteMode != "async") {
			return invalid("Invalid storage replica rule.")
		}
		rules[r.ID] = true
		seen := map[string]bool{}
		for _, id := range r.DeviceIDs {
			if seen[id] || !devices[id] {
				return invalid("Replica rule devices must be unique members of the policy.")
			}
			seen[id] = true
		}
	}
	return nil
}

type storageTarget struct {
	id       string
	instance StorageInstance
	quota    *StorageQuota
}

func (s *storageStore) onlineDevices(ctx context.Context, p StoragePolicy) map[string]storageTarget {
	type result struct {
		target storageTarget
		ok     bool
	}
	results := make(chan result, len(p.DeviceIDs))
	for _, id := range p.DeviceIDs {
		go func() {
			probe, cancel := context.WithTimeout(ctx, 8*time.Second)
			defer cancel()
			instance, err := s.instance(id)
			if err != nil {
				results <- result{target: storageTarget{id: id}}
				return
			}
			q, err := instance.Quota(probe)
			results <- result{storageTarget{id, instance, q}, err == nil}
		}()
	}
	online := make(map[string]storageTarget, len(p.DeviceIDs))
	for range p.DeviceIDs {
		r := <-results
		status := "offline"
		if r.ok {
			online[r.target.id] = r.target
			status = "online"
		}
		s.mu.Lock()
		if s.instances[r.target.id] == r.target.instance {
			s.observations[r.target.id] = storageDeviceObservation{status: status, quota: r.target.quota}
		}
		s.mu.Unlock()
	}
	return online
}

func storageFree(t storageTarget) uint64 {
	if t.quota == nil {
		return 0
	}
	return t.quota.FreeBytes
}

func (s *storageStore) placementOrder(p StoragePolicy, online map[string]storageTarget) []string {
	order := slices.Clone(p.DeviceIDs)
	switch p.Aggregation {
	case "most_free":
		sort.SliceStable(order, func(i, j int) bool { return storageFree(online[order[i]]) > storageFree(online[order[j]]) })
	case "round_robin":
		s.mu.Lock()
		index := int(s.decisions[p.ID] % uint64(len(order)))
		s.decisions[p.ID]++
		s.mu.Unlock()
		order = append(slices.Clone(order[index:]), order[:index]...)
	}
	return order
}

func storageReplicaCount(ids []string, selected map[string]bool) int {
	n := 0
	for _, id := range ids {
		if selected[id] {
			n++
		}
	}
	return n
}

func storageQuorumError(rule string) error {
	message := "No online storage device can accept the write."
	if rule != "" {
		message = "Storage replica rule " + rule + " cannot meet its synchronous replica count."
	}
	return problem(http.StatusServiceUnavailable, "STORAGE_QUORUM_UNAVAILABLE", message)
}

// Each group chooses from the same set so overlapping rules may share
// replicas. Already successful devices count even if they disconnect later.
func planStorageSync(p StoragePolicy, order []string, available map[string]storageTarget, successful map[string]bool) ([]string, error) {
	selected := map[string]bool{}
	for id := range successful {
		selected[id] = true
	}
	choose := func(ids []string, count int) bool {
		for _, id := range order {
			if storageReplicaCount(ids, selected) >= count {
				return true
			}
			if _, ok := available[id]; ok && slices.Contains(ids, id) {
				selected[id] = true
			}
		}
		return storageReplicaCount(ids, selected) >= count
	}
	for _, rule := range p.Rules {
		if rule.WriteMode == "sync" && !choose(rule.DeviceIDs, rule.MinReplicas) {
			return nil, storageQuorumError(rule.Name)
		}
	}
	if !choose(p.DeviceIDs, 1) {
		return nil, storageQuorumError("")
	}
	var chosen []string
	for _, id := range order {
		if selected[id] && !successful[id] {
			chosen = append(chosen, id)
		}
	}
	return chosen, nil
}

func planStorageBackups(p StoragePolicy, order []string, synced map[string]bool) []string {
	selected := map[string]bool{}
	for id := range synced {
		selected[id] = true
	}
	choose := func(ids []string, count int) {
		n := storageReplicaCount(ids, selected)
		for _, id := range order {
			if n >= count {
				return
			}
			if !selected[id] && slices.Contains(ids, id) {
				selected[id] = true
				n++
			}
		}
	}
	for _, r := range p.Rules {
		if r.WriteMode == "async" {
			choose(r.DeviceIDs, r.MinReplicas)
		}
	}
	choose(p.DeviceIDs, p.MinTotalReplicas)
	var backups []string
	for _, id := range order {
		if selected[id] && !synced[id] {
			backups = append(backups, id)
		}
	}
	return backups
}

func (s *storageStore) targetsForRead(p StoragePolicy, replicas map[string]string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	priority := map[string]int{"local_fs": 0, "node_storage": 1, "s3": 2, "webdav": 2, "google_drive": 3}
	out := make([]string, 0, len(p.DeviceIDs))
	for _, id := range p.DeviceIDs {
		if replicas != nil && replicas[id] != "synced" {
			continue
		}
		dev, ok := s.registry.Devices[id]
		if !ok {
			continue
		}
		if dev.Driver == "node_storage" && s.broker.node(setting(dev.Config, "machineId", "")) == nil {
			continue
		}
		out = append(out, id)
	}
	sort.SliceStable(out, func(i, j int) bool {
		return priority[s.registry.Devices[out[i]].Driver] < priority[s.registry.Devices[out[j]].Driver]
	})
	return out
}
