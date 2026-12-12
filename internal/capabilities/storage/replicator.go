package storage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"maps"
	"path"
	"slices"
	"time"
)

func (s *Store) enqueueReplicaJobs(implID, p string, synced map[string]bool, jobs []ReplicaJob) error {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	next := s.Registry.Clone()
	kept := next.Jobs[:0]
	for _, job := range next.Jobs {
		if p != "" && job.ImplID == implID && job.Operation == "copy" {
			replaced := job.ObjectOrPath == p && synced[job.TargetDeviceID] || slices.ContainsFunc(jobs, func(other ReplicaJob) bool {
				if other.TargetDeviceID != job.TargetDeviceID {
					return false
				}
				if (other.Operation == "rename" || other.Operation == "delete") && other.Recursive {
					return Within(other.ObjectOrPath, job.ObjectOrPath)
				}
				return other.ObjectOrPath == job.ObjectOrPath
			})
			if replaced {
				continue
			}
		}
		kept = append(kept, job)
	}
	if len(jobs) == 0 && len(kept) == len(s.Registry.Jobs) {
		return nil
	}
	next.Jobs = append(kept, jobs...)
	if err := s.SaveRegistry(next); err != nil {
		return err
	}
	s.SignalReplicaWork()
	return nil
}

func virtualCleanupJobs(implID string, files []virtualNode) []ReplicaJob {
	var jobs []ReplicaJob
	for _, file := range files {
		for id := range file.Replicas {
			jobs = append(jobs, ReplicaJob{ImplID: implID, TargetDeviceID: id, ObjectOrPath: VirtualBlobPath(file.Blob), Operation: "delete"})
		}
	}
	return jobs
}

func (s *Store) queueStorageCleanup(implID, p string, ids map[string]bool) {
	var jobs []ReplicaJob
	for id := range ids {
		jobs = append(jobs, ReplicaJob{ImplID: implID, TargetDeviceID: id, ObjectOrPath: p, Operation: "delete"})
	}
	if err := s.enqueueReplicaJobs(implID, p, nil, jobs); err != nil {
		slog.Error("Could not persist storage cleanup jobs", "implementation", implID)
	}
}

func (s *Store) nativeMutation(ctx context.Context, r storageRoute, job ReplicaJob) error {
	online := s.onlineDevices(ctx, r.policy)
	order := s.placementOrder(r.policy, online)
	chosen, err := planStorageSync(r.policy, order, online, nil)
	if err != nil {
		return err
	}
	synced := map[string]bool{}
	for len(chosen) > 0 {
		for _, id := range chosen {
			err := s.applyNativeJob(ctx, r, online[id].instance, job)
			if err != nil {
				if len(r.policy.DeviceIDs) == 1 {
					return err
				}
				delete(online, id)
				continue
			}
			synced[id] = true
		}
		chosen, err = planStorageSync(r.policy, order, online, synced)
		if err != nil {
			return err
		}
	}
	backups := planStorageBackups(r.policy, order, synced)
	// Native pools may contain externally created files on any device.
	// Deletions and renames therefore also reach devices outside the quorum.
	if job.Operation != "mkdir" {
		for _, id := range order {
			if !synced[id] && !slices.Contains(backups, id) {
				backups = append(backups, id)
			}
		}
	}
	jobs := make([]ReplicaJob, 0, len(backups))
	for _, id := range backups {
		job.ImplID, job.TargetDeviceID = r.Impl.ID, id
		jobs = append(jobs, job)
	}
	return s.enqueueReplicaJobs(r.Impl.ID, job.ObjectOrPath, synced, jobs)
}

func (s *Store) applyNativeJob(ctx context.Context, r storageRoute, device StorageInstance, job ReplicaJob) error {
	switch job.Operation {
	case "mkdir":
		return device.MkdirAll(ctx, job.ObjectOrPath)
	case "delete":
		err := device.Delete(ctx, job.ObjectOrPath, job.Recursive)
		if IsNotFound(err) {
			return nil
		}
		return err
	case "rename":
		err := device.Rename(ctx, job.ObjectOrPath, job.ToPath)
		if !IsNotFound(err) {
			return err
		}
		if _, err := device.Stat(ctx, job.ToPath); err == nil {
			return nil
		}
		for _, id := range s.targetsForRead(r.policy, nil) {
			source, err := s.Instance(id)
			if err != nil || source == device {
				continue
			}
			for _, from := range []string{job.ObjectOrPath, job.ToPath} {
				if !s.visibleNativeReplica(r.Impl.ID, id, from) {
					continue
				}
				err = Copy(ctx, source, from, device, job.ToPath, true, false)
				if IsNotFound(err) {
					continue
				}
				return err
			}
		}
		return missing()
	default:
		return invalid("Unknown storage replica operation.")
	}
}

func (s *Store) storageReplicator() {
	defer s.wg.Done()
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	s.repairStorageQueue("")
	for {
		select {
		case <-s.Ctx.Done():
			return
		case <-ticker.C:
		case <-s.wake:
		}
		s.Mu.Lock()
		repairs := sortedKeys(s.repairs)
		clear(s.repairs)
		s.Mu.Unlock()
		for _, id := range repairs {
			s.repairStorageQueue(id)
		}
		s.replicateStoragePass()
	}
}

func (s *Store) RequestReplicaRepair(policyID string) {
	s.Mu.Lock()
	s.repairs[policyID] = true
	s.Mu.Unlock()
	s.SignalReplicaWork()
}

func (s *Store) repairStorageQueue(policyID string) {
	s.Mu.Lock()
	impls := maps.Clone(s.Registry.Implementations)
	s.Mu.Unlock()
	for _, impl := range impls {
		if impl.DirMode != "virtual" || policyID != "" && impl.PolicyID != policyID {
			continue
		}
		mu := s.implementationLock(impl.ID)
		mu.Lock()
		err := s.repairVirtualReplicas(impl)
		mu.Unlock()
		if err != nil {
			slog.Error("Could not rebuild storage replica queue", "implementation", impl.ID)
		}
	}
}

func (s *Store) repairVirtualReplicas(impl StorageImplementation) error {
	t, err := s.VirtualTree(impl.ID)
	if err != nil {
		return err
	}
	s.Mu.Lock()
	policy := s.Registry.Policies[impl.PolicyID]
	queued := slices.Clone(s.Registry.Jobs)
	s.Mu.Unlock()
	var jobs []ReplicaJob
	for _, node := range t.Nodes {
		if node.Blob == "" {
			continue
		}
		p := VirtualBlobPath(node.Blob)
		synced := map[string]bool{}
		for id, status := range node.Replicas {
			if status == "synced" {
				synced[id] = true
			}
		}
		order := policy.DeviceIDs
		var source string
		for _, id := range order {
			if synced[id] {
				source = id
				break
			}
		}
		if source == "" {
			continue
		}
		desired := planStorageBackups(policy, order, synced)
		for _, rule := range policy.Rules {
			if rule.WriteMode != "sync" {
				continue
			}
			selected := maps.Clone(synced)
			for _, id := range desired {
				selected[id] = true
			}
			for _, id := range rule.DeviceIDs {
				if storageReplicaCount(rule.DeviceIDs, selected) >= rule.MinReplicas {
					break
				}
				if !selected[id] {
					desired = append(desired, id)
					selected[id] = true
				}
			}
		}
		for _, id := range desired {
			exists := slices.ContainsFunc(queued, func(job ReplicaJob) bool {
				return job.ImplID == impl.ID && job.TargetDeviceID == id && job.ObjectOrPath == p
			})
			if !exists {
				jobs = append(jobs, ReplicaJob{ImplID: impl.ID, SourceDeviceID: source, TargetDeviceID: id, ObjectOrPath: p, Operation: "copy", ExpectedSHA256: node.Info.SHA256, Size: node.Info.Size})
			}
		}
	}
	return s.enqueueReplicaJobs(impl.ID, "", nil, jobs)
}

func (s *Store) replicateStoragePass() {
	s.Mu.Lock()
	jobs := slices.Clone(s.Registry.Jobs)
	s.Mu.Unlock()
	type queue struct{ impl, device string }
	blocked := map[queue]bool{}
	for _, job := range jobs {
		if s.Ctx.Err() != nil {
			return
		}
		q := queue{job.ImplID, job.TargetDeviceID}
		if blocked[q] {
			continue
		}
		lock := s.implementationLock(job.ImplID)
		lock.Lock()
		failed := s.processReplicaJob(job)
		lock.Unlock()
		blocked[q] = failed
	}
}

func sameReplicaJob(a, b ReplicaJob) bool {
	a.Failed, b.Failed = false, false
	return a == b
}

func (s *Store) processReplicaJob(job ReplicaJob) bool {
	s.Mu.Lock()
	current := slices.ContainsFunc(s.Registry.Jobs, func(j ReplicaJob) bool { return sameReplicaJob(j, job) })
	impl, exists := s.Registry.Implementations[job.ImplID]
	policy := s.Registry.Policies[impl.PolicyID]
	s.Mu.Unlock()
	if !current {
		return false
	}
	ctx, cancel := context.WithCancel(s.Ctx)
	defer cancel()
	var err error
	if exists && slices.Contains(policy.DeviceIDs, job.TargetDeviceID) {
		var target StorageInstance
		target, err = s.Instance(job.TargetDeviceID)
		if err == nil {
			if job.Operation == "copy" {
				err = s.replicateFile(ctx, impl, policy, job, target)
			} else {
				err = s.applyNativeJob(ctx, storageRoute{impl, policy, job.ObjectOrPath}, target, job)
			}
		}
	}
	if s.Ctx.Err() != nil {
		return true
	}
	if impl.DirMode == "virtual" && job.Operation == "copy" {
		if saveErr := s.markVirtualReplica(impl.ID, job, err); saveErr != nil {
			slog.Error("Could not save virtual replica status", "implementation", impl.ID)
			return true
		}
	}
	reportFailure := false
	defer func() {
		if reportFailure && s.replicaFailure != nil {
			s.replicaFailure(job.ImplID)
		}
	}()
	s.Mu.Lock()
	defer s.Mu.Unlock()
	index := slices.IndexFunc(s.Registry.Jobs, func(j ReplicaJob) bool { return sameReplicaJob(j, job) })
	if index < 0 || err != nil && s.Registry.Jobs[index].Failed {
		return err != nil
	}
	next := s.Registry.Clone()
	if err != nil {
		next.Jobs[index].Failed = true
	} else {
		next.Jobs = slices.Delete(next.Jobs, index, index+1)
	}
	if err := s.SaveRegistry(next); err != nil {
		slog.Error("Could not persist storage replica result", "implementation", impl.ID)
		return true
	}
	reportFailure = err != nil
	return reportFailure
}

func (s *Store) markVirtualReplica(implID string, job ReplicaJob, outcome error) error {
	t, err := s.VirtualTree(implID)
	if err != nil {
		return err
	}
	id := path.Base(job.ObjectOrPath)
	node, ok := t.Nodes[id]
	if !ok || node.Blob != id {
		return nil
	}
	status := "synced"
	if outcome != nil {
		status = "failed"
	}
	if node.Replicas[job.TargetDeviceID] == status {
		return nil
	}
	next := t.clone()
	node.Replicas = maps.Clone(node.Replicas)
	node.Replicas[job.TargetDeviceID] = status
	next.Nodes[id] = node
	return s.saveVirtualTree(implID, next)
}

func (s *Store) replicateFile(ctx context.Context, impl StorageImplementation, p StoragePolicy, job ReplicaJob, target StorageInstance) error {
	var replicas map[string]string
	if impl.DirMode == "virtual" {
		t, err := s.VirtualTree(impl.ID)
		if err != nil {
			return err
		}
		n, ok := t.Nodes[path.Base(job.ObjectOrPath)]
		if !ok {
			return nil
		} // The blob was retired before its copy completed.
		replicas = n.Replicas
	}
	last := errors.New("No synced source replica is currently available.")
	for _, id := range s.targetsForRead(p, replicas) {
		if id == job.TargetDeviceID || !s.visibleNativeReplica(impl.ID, id, job.ObjectOrPath) {
			continue
		}
		source, err := s.Instance(id)
		if err != nil {
			last = err
			continue
		}
		stream, _, redirect, err := source.OpenRange(ctx, job.ObjectOrPath, 0, -1)
		if err != nil || redirect != "" || stream == nil {
			if err != nil {
				last = err
			}
			continue
		}
		h := sha256.New()
		counter := &byteCountingReader{Reader: io.TeeReader(stream, h)}
		_, err = target.PutStream(ctx, job.ObjectOrPath, counter, true)
		closeErr := stream.Close()
		if err != nil || closeErr != nil {
			last = errors.Join(err, closeErr)
			continue
		}
		if counter.n != job.Size || job.ExpectedSHA256 != "" && hex.EncodeToString(h.Sum(nil)) != job.ExpectedSHA256 {
			last = errors.New("Source replica changed before it could be copied.")
			continue
		}
		return nil
	}
	return last
}

func (s *Store) StoragePolicyView(p StoragePolicy) StoragePolicy {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	health := &StoragePolicyHealth{TotalDevices: len(p.DeviceIDs)}
	for _, id := range p.DeviceIDs {
		if s.DeviceViewLocked(s.Registry.Devices[id]).Status == "online" {
			health.OnlineDevices++
		}
	}
	for _, job := range s.Registry.Jobs {
		if s.Registry.Implementations[job.ImplID].PolicyID == p.ID {
			if job.Failed {
				health.FailedReplicas++
			} else {
				health.PendingReplicas++
			}
		}
	}
	p.Health = health
	return p
}
