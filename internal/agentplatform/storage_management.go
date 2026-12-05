package agentplatform

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

type storageOverview struct {
	IsSiteAdmin     bool                    `json:"isSiteAdmin"`
	Devices         []StorageDevice         `json:"devices"`
	Policies        []StoragePolicy         `json:"policies"`
	Implementations []StorageImplementation `json:"implementations"`
	Volumes         []StorageVolume         `json:"volumes"`
	Mirrors         []StorageMirror         `json:"mirrors"`
	WebDAVRootURL   string                  `json:"webdavRootUrl"`
}

func (s *storageStore) deviceViewLocked(d storedStorageDevice) StorageDevice {
	out := d.StorageDevice
	if out.Config == nil {
		out.Config = map[string]any{}
	}
	if out.SecretStatus == nil {
		out.SecretStatus = map[string]bool{}
	}
	if out.Status == "" || out.Status == "untested" {
		if d.Driver == "local_fs" {
			out.Status = "online"
		} else {
			out.Status = "unconfigured"
		}
	}
	if observation, ok := s.observations[d.ID]; ok {
		out.Status = observation.status
		if observation.quota != nil && observation.quota.TotalBytes > 0 {
			q := *observation.quota
			out.Quota = &q
		}
	}
	if d.Driver == "node_storage" {
		out.Status = "offline"
		if node := s.broker.node(setting(d.Config, "machineId", "")); node != nil {
			out.Status = "online"
			node.mu.Lock()
			if report := node.report; report != nil {
				out.Quota = &StorageQuota{TotalBytes: report.TotalBytes, FreeBytes: report.FreeBytes, UsedBytes: report.TotalBytes - report.FreeBytes}
			}
			node.mu.Unlock()
		}
	}
	return out
}

func (s *Server) storageOverview(st *state, a assetAccess, scope StorageScope, r *http.Request) storageOverview {
	store := s.storage
	view := storageOverview{IsSiteAdmin: isSiteAdmin(st, a.userID), Devices: []StorageDevice{}, Policies: []StoragePolicy{}, Implementations: []StorageImplementation{}, Mirrors: []StorageMirror{}, Volumes: store.accessibleVolumes(st, a), WebDAVRootURL: "/dav/"}
	if origin := s.auth.publicOrigin; origin != "" {
		view.WebDAVRootURL = origin + "/dav/"
	}
	visible := func(o storageOwnership) bool {
		return (scope == "" || scope == o.Scope) && storageOwnerVisible(st, a.userID, o.Scope, o.OwnerID)
	}
	store.mu.Lock()
	reg := store.registry
	for _, id := range sortedKeys(reg.Devices) {
		if d := reg.Devices[id]; visible(d.storageOwnership) {
			view.Devices = append(view.Devices, store.deviceViewLocked(d))
		}
	}
	store.mu.Unlock()
	for _, id := range sortedKeys(reg.Policies) {
		if p := reg.Policies[id]; visible(p.storageOwnership) {
			view.Policies = append(view.Policies, store.storagePolicyView(p))
		}
	}
	for _, id := range sortedKeys(reg.Implementations) {
		if item := reg.Implementations[id]; visible(item.storageOwnership) {
			view.Implementations = append(view.Implementations, item)
		}
	}
	for _, id := range sortedKeys(reg.Mirrors) {
		item := reg.Mirrors[id]
		if visible(item.storageOwnership) {
			view.Mirrors = append(view.Mirrors, item)
		}
	}
	return view
}

func (s *Server) storageManagementHTTP(w http.ResponseWriter, r *http.Request) {
	resource, rest, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, storageAPI+"/"), "/")
	id := r.PathValue("id")
	action := ""
	if id != "" {
		_, action, _ = strings.Cut(rest, "/")
	}
	write := storageMutationMethod(r.Method)
	s.store.mu.Lock()
	st := &s.store.state
	a, err := s.storageAccess(st, r, write, action == "delete")
	if err == nil {
		err = s.storage.reconcileStorageWithState(st)
	}
	if err != nil {
		s.store.mu.Unlock()
		writeError(w, err)
		return
	}

	// The volume and file deletion API share a URI. A path field
	// distinguishes a file deletion from a management deletion.
	if resource == "volumes" && action == "delete" {
		var in struct {
			Path      json.RawMessage `json:"path"`
			Recursive *bool           `json:"recursive"`
		}
		if err := readStorageJSON(w, r, &in); err != nil {
			s.store.mu.Unlock()
			writeError(w, err)
			return
		}
		if in.Path != nil || in.Recursive != nil {
			v, err := s.storage.authorizedVolume(st, a, id, true)
			s.store.mu.Unlock()
			var candidate string
			if err == nil {
				var name string
				if json.Unmarshal(in.Path, &name) != nil || name == "" {
					err = invalid("A file deletion requires a storage path.")
				} else {
					candidate, err = storagePath(name)
				}
				if err == nil {
					err = s.storage.delete(r.Context(), v, candidate, in.Recursive != nil && *in.Recursive)
				}
				if err == nil {
					err = s.storage.moveDAVProperties(v.ID, candidate, "", "")
				}
			}
			if err != nil {
				writeError(w, err)
			} else {
				if a.session != nil {
					s.publishSessionResourceActivity(a.session.Session.ID, driveFileActivity(v, candidate, "deleted", StorageEntry{}))
				}
				writeJSON(w, 200, map[string]bool{"ok": true})
			}
			return
		}
	}
	if (a.session != nil || a.scriptProject != nil) && resource != "volumes" {
		s.store.mu.Unlock()
		writeError(w, problem(403, "RUNTIME_SCOPE_DENIED", "Runtime credentials only allow file access within their scope."))
		return
	}
	if write && (a.session != nil || a.scriptProject != nil) {
		s.store.mu.Unlock()
		writeError(w, problem(403, "RUNTIME_SCOPE_DENIED", "Runtime credentials cannot manage storage."))
		return
	}
	if !write {
		if resource != "drivers" && resource != "volumes" {
			if err := a.authorizeScope(st, "", false); err != nil {
				s.store.mu.Unlock()
				writeError(w, err)
				return
			}
		}
		scope := StorageScope(r.URL.Query().Get("scope"))
		if scope != "" && scope != storageGlobal && scope != storagePersonal {
			s.store.mu.Unlock()
			writeError(w, invalid("Storage scope must be personal or global."))
			return
		}
		if resource == "drivers" {
			s.store.mu.Unlock()
			drivers := make([]StorageDriverDescriptor, 0, len(s.storage.drivers))
			for _, id := range sortedKeys(s.storage.drivers) {
				drivers = append(drivers, s.storage.drivers[id].Descriptor())
			}
			writeJSON(w, 200, map[string]any{"drivers": drivers})
			return
		}
		view := s.storageOverview(st, a, scope, r)
		s.store.mu.Unlock()
		var result any
		switch resource {
		case "overview":
			result = view
		case "devices":
			result = map[string]any{"devices": view.Devices}
		case "policies":
			result = map[string]any{"policies": view.Policies}
		case "implementations":
			result = map[string]any{"implementations": view.Implementations}
		case "volumes":
			result = map[string]any{"volumes": view.Volumes}
		case "mirrors":
			result = map[string]any{"mirrors": view.Mirrors}
		}
		writeJSON(w, 200, result)
		return
	}
	if resource == "oauth" {
		s.store.mu.Unlock()
		s.storageGoogleOAuth(w, r)
		return
	}
	if action == "test" || action == "sync" {
		s.storage.mu.Lock()
		dev := s.storage.registry.Devices[id]
		policy := s.storage.registry.Policies[id]
		s.storage.mu.Unlock()
		own := dev.storageOwnership
		if action == "sync" {
			own = policy.storageOwnership
		}
		allowed := own.ID != "" && storageOwnerVisible(st, a.userID, own.Scope, own.OwnerID) && a.authorizeScope(st, "", true) == nil
		s.store.mu.Unlock()
		if !allowed {
			writeError(w, missing())
			return
		}
		if action == "test" {
			s.storageTestDevice(w, r, id)
			return
		}
		s.storage.requestReplicaRepair(id)
		writeJSON(w, 202, map[string]any{"policy": s.storage.storagePolicyView(policy), "ok": true})
		return
	}
	defer s.store.mu.Unlock()
	if err := a.authorizeScope(st, "", true); err != nil {
		writeError(w, err)
		return
	}
	var raw map[string]json.RawMessage
	if !(resource == "volumes" && action == "delete") {
		if err := readStorageJSON(w, r, &raw); err != nil {
			writeError(w, err)
			return
		}
	}
	out, status, err := s.mutateStorageManagement(st, a.userID, resource, id, action, raw)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, status, out)
}

func storageDecodeFields(raw map[string]json.RawMessage, out any) error {
	encoded, err := json.Marshal(raw)
	if err != nil {
		return err
	}
	if err := strictDecode(encoded, out); err != nil {
		return invalid("Invalid or unsupported storage configuration fields.")
	}
	return nil
}

func storageManagedMeta(raw map[string]json.RawMessage, existing storageOwnership, st *state, user, prefix string, now time.Time) (storageOwnership, error) {
	o := existing
	for _, key := range []string{"scope", "name", "description", "ownerId"} {
		if value, ok := raw[key]; ok {
			var text string
			if err := json.Unmarshal(value, &text); err != nil {
				return o, invalid("Invalid storage " + key + ".")
			}
			delete(raw, key)
			switch key {
			case "scope":
				o.Scope = StorageScope(text)
			case "name":
				o.Name = text
			case "description":
				o.Description = text
			case "ownerId":
				o.OwnerID = text
			}
		}
	}
	if o.Scope == "" {
		o.Scope = storagePersonal
	}
	if o.Scope == storagePersonal && o.OwnerID == "" {
		o.OwnerID = user
	}
	if o.Scope == storageGlobal && o.OwnerID != "" {
		return o, invalid("Global storage configuration cannot have a personal owner.")
	}
	if existing.ID != "" && !sameStorageScope(existing, o) {
		return o, invalid("Cannot change storage scope or owner.")
	}
	if !storageOwnerVisible(st, user, o.Scope, o.OwnerID) {
		return o, problem(403, "FORBIDDEN", "You cannot manage storage in the requested scope.")
	}
	if !label(o.Name, 128) || !bounded(o.Description, 2048) {
		return o, invalid("Storage name and description exceed their allowed lengths, or the name is missing.")
	}
	if o.ID == "" {
		id, err := newID(prefix)
		if err != nil {
			return o, err
		}
		o.ID, o.CreatedAt = id, now
	}
	o.UpdatedAt = now
	return o, nil
}

func storageSlug(value string) bool {
	if len(value) == 0 || len(value) > 100 || strings.HasPrefix(value, "-") || strings.HasSuffix(value, "-") {
		return false
	}
	for _, r := range value {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

func (s *Server) mutateStorageManagement(st *state, user, resource, id, action string, raw map[string]json.RawMessage) (any, int, error) {
	store := s.storage
	store.mu.Lock()
	defer store.mu.Unlock()
	next := store.registry.clone()
	var existing storageOwnership
	switch resource {
	case "devices":
		existing = next.Devices[id].storageOwnership
	case "policies":
		existing = next.Policies[id].storageOwnership
	case "implementations":
		existing = next.Implementations[id].storageOwnership
	case "volumes":
		existing = next.Volumes[id].storageOwnership
	case "mirrors":
		existing = next.Mirrors[id].storageOwnership
	}
	if id != "" && (existing.ID == "" || !storageOwnerVisible(st, user, existing.Scope, existing.OwnerID)) {
		return nil, 0, missing()
	}
	if existing.IsSystemDefault && !(resource == "volumes" && action != "delete" && existing.Scope == storagePersonal) {
		return nil, 0, problem(403, "STORAGE_SYSTEM_DEFAULT", "This system storage configuration is managed by the Controller.")
	}
	if action == "delete" {
		if err := s.deleteStorageConfig(next, resource, id); err != nil {
			return nil, 0, err
		}
		if err := store.saveRegistry(next); err != nil {
			return nil, 0, err
		}
		if resource == "devices" {
			delete(store.instances, id)
			delete(store.observations, id)
		}
		return map[string]bool{"ok": true}, 200, nil
	}

	var key string
	var out any
	now := s.now().UTC()
	switch resource {
	case "devices":
		device := next.Devices[id]
		meta, err := storageManagedMeta(raw, existing, st, user, "dev_", now)
		if err != nil {
			return nil, 0, err
		}
		device.storageOwnership = meta
		config := maps.Clone(device.Config)
		if id != "" {
			config, err = store.deviceConfig(id, device)
			if err != nil {
				return nil, 0, err
			}
		}
		var input struct {
			Driver  string            `json:"driver"`
			Config  map[string]any    `json:"config"`
			Secrets map[string]string `json:"secrets"`
		}
		if err := storageDecodeFields(raw, &input); err != nil {
			return nil, 0, err
		}
		if len(input.Secrets) > 0 {
			if input.Config == nil {
				input.Config = map[string]any{}
			}
			for k, v := range input.Secrets {
				input.Config[k] = v
			}
		}
		if input.Driver != "" {
			if device.Driver != "" && input.Driver != device.Driver {
				return nil, 0, invalid("Cannot change an existing device's driver.")
			}
			device.Driver = input.Driver
		}
		driver := store.drivers[device.Driver]
		if driver == nil {
			return nil, 0, invalid("Unknown storage driver.")
		}
		if driver.Descriptor().AdminOnly && !isSiteAdmin(st, user) {
			return nil, 0, problem(403, "FORBIDDEN", "Only the site admin can configure a local filesystem device.")
		}
		if config == nil {
			config = map[string]any{}
		}
		for _, field := range driver.Descriptor().Fields {
			if value, ok := input.Config[field.Key]; ok && field.Secret {
				if value == nil {
					delete(config, field.Key)
				}
				if value == nil || value == "" {
					delete(input.Config, field.Key)
				}
			}
		}
		if id != "" && storageDeviceInUse(next, id) {
			for _, key := range []string{"rootPath", "machineId", "subpath", "customAllowedPath", "bucket", "rootPrefix", "endpoint", "endpointUrl", "rootFolderPath"} {
				if value, ok := input.Config[key]; ok && value != config[key] {
					return nil, 0, conflict("Detach the device from storage policies before changing its backing location.")
				}
			}
		}
		maps.Copy(config, input.Config)
		if err := driver.ValidateConfig(config); err != nil {
			return nil, 0, err
		}
		if device.Driver == "node_storage" {
			m := st.Machines[setting(config, "machineId", "")]
			if m == nil || m.Machine.Revoked || m.HiddenClusterID != "" || m.Machine.OwnerID != user {
				return nil, 0, problem(403, "STORAGE_NODE_FORBIDDEN", "Storage devices can only bind an active, non-hidden machine owned by this account.")
			}
		}
		if device.Driver == "local_fs" {
			p := setting(config, "rootPath", "")
			if p == "" {
				p = filepath.Join(store.directory, "local-"+meta.ID)
				config["rootPath"] = p
			}
			if err := os.MkdirAll(p, 0700); err != nil {
				return nil, 0, err
			}
			device.Status = "online"
		} else if id == "" {
			device.Status = "unconfigured"
		}
		device, err = store.protectDevice(device.StorageDevice, config)
		if err != nil {
			return nil, 0, err
		}
		next.Devices[device.ID] = device
		key, out = "device", store.deviceViewLocked(device)
	case "policies":
		p := next.Policies[id]
		meta, err := storageManagedMeta(raw, existing, st, user, "pol_", now)
		if err != nil {
			return nil, 0, err
		}
		p.storageOwnership = meta
		if id == "" {
			p.Aggregation, p.MinTotalReplicas, p.Rules = "single", 1, []ReplicaRule{}
		}
		input := struct {
			DeviceIDs        []string      `json:"deviceIds"`
			Aggregation      string        `json:"aggregation"`
			MinTotalReplicas int           `json:"minTotalReplicas"`
			Rules            []ReplicaRule `json:"rules"`
		}{p.DeviceIDs, p.Aggregation, p.MinTotalReplicas, p.Rules}
		if err := storageDecodeFields(raw, &input); err != nil {
			return nil, 0, err
		}
		p.DeviceIDs, p.Aggregation, p.MinTotalReplicas, p.Rules = input.DeviceIDs, input.Aggregation, input.MinTotalReplicas, input.Rules
		if p.Rules == nil {
			p.Rules = []ReplicaRule{}
		}
		for i := range p.Rules {
			if p.Rules[i].ID == "" {
				ruleID, err := newID("rule_")
				if err != nil {
					return nil, 0, err
				}
				p.Rules[i].ID = ruleID
			}
		}
		if err := validateStoragePolicy(next, p); err != nil {
			return nil, 0, err
		}
		for _, impl := range next.Implementations {
			if impl.PolicyID != id || id == "" {
				continue
			}
			for _, old := range next.Policies[id].DeviceIDs {
				if !slices.Contains(p.DeviceIDs, old) {
					return nil, 0, conflict("Detach implementations before removing policy devices.")
				}
			}
		}
		next.Policies[p.ID] = p
		key, out = "policy", p
	case "implementations":
		impl := next.Implementations[id]
		meta, err := storageManagedMeta(raw, existing, st, user, "impl_", now)
		if err != nil {
			return nil, 0, err
		}
		impl.storageOwnership = meta
		input := struct {
			PolicyID string `json:"policyId"`
			DirMode  string `json:"dirMode"`
		}{impl.PolicyID, impl.DirMode}
		if err := storageDecodeFields(raw, &input); err != nil {
			return nil, 0, err
		}
		if id != "" && (impl.PolicyID != input.PolicyID || impl.DirMode != input.DirMode) {
			return nil, 0, conflict("Create a new implementation to change its policy or directory mode.")
		}
		impl.PolicyID, impl.DirMode = input.PolicyID, input.DirMode
		p, ok := next.Policies[impl.PolicyID]
		if !ok || !sameStorageScope(meta, p.storageOwnership) {
			return nil, 0, invalid("Implementation policy must be in the same storage scope.")
		}
		if impl.DirMode != "native" && impl.DirMode != "virtual" {
			return nil, 0, invalid("dirMode must be native or virtual.")
		}
		next.Implementations[impl.ID] = impl
		key, out = "implementation", impl
	case "volumes":
		v, err := store.configureVolume(st, user, next, id, raw, now)
		if err != nil {
			return nil, 0, err
		}
		next.Volumes[v.ID] = v
		key, out = "volume", v
	case "mirrors":
		m, err := store.configureMirror(st, user, next, id, raw, now)
		if err != nil {
			return nil, 0, err
		}
		next.Mirrors[m.ID] = m
		key, out = "mirror", m
	default:
		return nil, 0, missing()
	}
	if err := store.saveRegistry(next); err != nil {
		return nil, 0, err
	}
	if resource == "devices" && id != "" {
		delete(store.instances, id)
		delete(store.observations, id)
	}
	status := 200
	if id == "" {
		status = 201
	}
	return map[string]any{key: out}, status, nil
}

func (s *storageStore) protectDevice(device StorageDevice, config map[string]any) (storedStorageDevice, error) {
	device.Config = maps.Clone(config)
	device.SecretStatus = map[string]bool{}
	secrets := map[string]any{}
	for _, field := range s.drivers[device.Driver].Descriptor().Fields {
		if !field.Secret {
			continue
		}
		if value := config[field.Key]; value != nil && value != "" {
			secrets[field.Key] = value
			device.SecretStatus[field.Key] = true
		}
		delete(device.Config, field.Key)
	}
	sealed, err := s.sealDevice(device.ID, secrets)
	return storedStorageDevice{StorageDevice: device, SecretCipher: sealed}, err
}

func storageDeviceInUse(reg storageRegistry, id string) bool {
	for _, p := range reg.Policies {
		if slices.Contains(p.DeviceIDs, id) {
			return true
		}
	}
	return false
}

func (s *Server) deleteStorageConfig(reg storageRegistry, resource, id string) error {
	switch resource {
	case "devices":
		if storageDeviceInUse(reg, id) {
			return conflict("A storage policy still uses this device.")
		}
		delete(reg.Devices, id)
	case "policies":
		for _, impl := range reg.Implementations {
			if impl.PolicyID == id {
				return conflict("A storage implementation still uses this policy.")
			}
		}
		delete(reg.Policies, id)
	case "implementations":
		for _, v := range reg.Volumes {
			if v.RootImplID == id || slices.ContainsFunc(v.Mounts, func(m VolumeMount) bool { return m.ImplID == id }) {
				return conflict("A storage volume still uses this implementation.")
			}
		}
		delete(reg.Implementations, id)
	case "volumes":
		for _, m := range reg.Mirrors {
			if m.VolumeID == id {
				return conflict("A mirror still uses this volume.")
			}
		}
		delete(reg.Volumes, id)
		delete(reg.DAVProperties, id)
	case "mirrors":
		delete(reg.Mirrors, id)
	}
	return nil
}

func (s *storageStore) configureVolume(st *state, user string, reg storageRegistry, id string, raw map[string]json.RawMessage, now time.Time) (StorageVolume, error) {
	v := reg.Volumes[id]
	if id == "" && string(raw["kind"]) == `"allocated_home"` {
		var owner string
		if !isSiteAdmin(st, user) {
			return v, problem(403, "FORBIDDEN", "Only the site admin can allocate another account's home volume.")
		}
		if err := json.Unmarshal(raw["ownerId"], &owner); err != nil || st.Users[owner] == nil {
			return v, invalid("Select an existing account to allocate a home volume.")
		}
		if home, exists := reg.Volumes["vol_home_"+owner]; exists {
			return home, nil
		}
		return v, missing()
	}
	if id == "" {
		v.Kind, v.RootSubpath, v.Writable, v.Mounts = "personal_volume", "/", true, []VolumeMount{}
	}
	meta, err := storageManagedMeta(raw, v.storageOwnership, st, user, "vol_", now)
	if err != nil {
		return v, err
	}
	v.storageOwnership = meta
	if id == "" && v.Scope == storageGlobal {
		v.Kind = "global_root"
	}
	input := struct {
		Kind        string        `json:"kind"`
		Slug        string        `json:"slug"`
		RootImplID  string        `json:"rootImplId"`
		RootSubpath string        `json:"rootSubpath"`
		Mounts      []VolumeMount `json:"mounts"`
		Writable    bool          `json:"writable"`
	}{v.Kind, v.Slug, v.RootImplID, v.RootSubpath, v.Mounts, v.Writable}
	if err := storageDecodeFields(raw, &input); err != nil {
		return v, err
	}
	if id != "" && (input.RootImplID != v.RootImplID || input.RootSubpath != v.RootSubpath || input.Slug != v.Slug || input.Kind != v.Kind) {
		return v, invalid("Cannot change a volume's root, kind or slug.")
	}
	v.Kind, v.Slug, v.RootImplID, v.RootSubpath, v.Mounts, v.Writable = input.Kind, input.Slug, input.RootImplID, input.RootSubpath, input.Mounts, input.Writable
	if id == "" {
		if v.Kind == "personal_volume" && v.Scope != storagePersonal || v.Kind == "global_root" && v.Scope != storageGlobal || v.Kind != "personal_volume" && v.Kind != "global_root" {
			return v, invalid("Use personal_volume in personal storage or global_root in global storage.")
		}
		impl, ok := reg.Implementations[v.RootImplID]
		if !ok || !sameStorageScope(meta, impl.storageOwnership) {
			return v, invalid("Volume root implementation must be in the same storage scope.")
		}
		if v.Slug == "" {
			v.Slug = v.ID
		}
		if !storageSlug(v.Slug) || v.Slug == "home" || v.Slug == "global-root" || strings.HasPrefix(v.Slug, "project-") {
			return v, invalid("Volume slug is invalid or reserved.")
		}
		for _, other := range reg.Volumes {
			if other.Slug == v.Slug && (other.Scope == storageGlobal || v.Scope == storageGlobal || other.OwnerID == v.OwnerID) {
				return v, conflict("A visible volume already uses the slug.")
			}
		}
	}
	v.RootSubpath, err = storagePath(v.RootSubpath)
	if err != nil {
		return v, err
	}
	if v.Mounts == nil {
		v.Mounts = []VolumeMount{}
	}
	mounts := map[string]bool{}
	mountIDs := map[string]bool{}
	for i := range v.Mounts {
		m := &v.Mounts[i]
		if m.ID == "" {
			m.ID, err = newID("mount_")
			if err != nil {
				return v, err
			}
		}
		m.MountPath, err = storagePath(m.MountPath)
		if err != nil || m.MountPath == "/" || mounts[m.MountPath] || !safeID(m.ID) || mountIDs[m.ID] {
			return v, invalid("Volume mount paths and IDs must be unique, valid, and below the root.")
		}
		m.Subpath, err = storagePath(m.Subpath)
		if err != nil {
			return v, err
		}
		impl, ok := reg.Implementations[m.ImplID]
		if !ok || !sameStorageScope(meta, impl.storageOwnership) {
			return v, invalid("Volume mounts must use implementations in the same storage scope.")
		}
		mounts[m.MountPath], mountIDs[m.ID] = true, true
	}
	v.WebDAVPath = "/dav/" + v.Slug + "/"
	return v, nil
}

func (s *storageStore) configureMirror(st *state, user string, reg storageRegistry, id string, raw map[string]json.RawMessage, now time.Time) (StorageMirror, error) {
	m := reg.Mirrors[id]
	if title, ok := raw["title"]; ok {
		raw["name"] = title
	} else if id != "" {
		raw["name"] = storageJSONRaw(m.Title)
	}
	delete(raw, "title")
	meta, err := storageManagedMeta(raw, m.storageOwnership, st, user, "mirror_", now)
	if err != nil {
		return m, err
	}
	m.storageOwnership, m.Title = meta, meta.Name
	input := struct {
		Slug       string `json:"slug"`
		VolumeID   string `json:"volumeId"`
		BasePath   string `json:"basePath"`
		Visibility string `json:"visibility"`
		Enabled    bool   `json:"enabled"`
	}{m.Slug, m.VolumeID, m.BasePath, m.Visibility, m.Enabled}
	if err := storageDecodeFields(raw, &input); err != nil {
		return m, err
	}
	m.Slug, m.VolumeID, m.BasePath, m.Visibility, m.Enabled = input.Slug, input.VolumeID, input.BasePath, input.Visibility, input.Enabled
	if !storageSlug(m.Slug) || m.Visibility != "public" && m.Visibility != "authenticated" {
		return m, invalid("Mirror requires a valid slug and visibility.")
	}
	for _, other := range reg.Mirrors {
		if other.ID != m.ID && other.Slug == m.Slug {
			return m, conflict("A mirror already uses the slug.")
		}
	}
	v, ok := reg.Volumes[m.VolumeID]
	if !ok {
		return m, missing()
	}
	if v.Scope == storageProject {
		if !manageable(projectRole(st, user, v.ProjectID)) {
			return m, problem(403, "FORBIDDEN", "Only project owners and admins can publish its storage.")
		}
	} else if !storageOwnerVisible(st, user, v.Scope, v.OwnerID) {
		return m, missing()
	}
	m.BasePath, err = storagePath(m.BasePath)
	return m, err
}

func (s *Server) storageTestDevice(w http.ResponseWriter, r *http.Request, id string) {
	store := s.storage
	inst, err := store.instance(id)
	var quota *StorageQuota
	if err == nil {
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		quota, err = inst.Quota(ctx)
		cancel()
	}
	store.mu.Lock()
	next := store.registry.clone()
	d, ok := next.Devices[id]
	if !ok || inst != nil && store.instances[id] != inst {
		store.mu.Unlock()
		writeError(w, conflict("Storage device changed during its connection test."))
		return
	}
	d.Status = "online"
	d.StatusMessage = ""
	if err != nil {
		d.Status = "offline"
		d.StatusMessage = "无法连接到该存储设备，请检查配置参数与网络连通性。"
	}
	if quota != nil && quota.TotalBytes > 0 {
		q := *quota
		d.Quota = &q
	}
	next.Devices[id] = d
	saveErr := store.saveRegistry(next)
	if saveErr == nil {
		delete(store.observations, id)
	}
	view := store.deviceViewLocked(d)
	store.mu.Unlock()
	if saveErr != nil {
		writeError(w, saveErr)
		return
	}
	if err != nil {
		writeJSON(w, 200, map[string]any{"device": view, "ok": false, "error": "Could not connect to the storage device. Check its settings and availability."})
		return
	}
	writeJSON(w, 200, map[string]any{"device": view, "ok": true})
}

func (s *Server) storageGoogleOAuth(w http.ResponseWriter, r *http.Request) {
	var input struct {
		ClientID     string `json:"clientId"`
		ClientSecret string `json:"clientSecret"`
		RedirectURI  string `json:"redirectUri"`
		Code         string `json:"code"`
	}
	if err := readStorageJSON(w, r, &input); err != nil {
		writeError(w, err)
		return
	}
	uri, err := url.Parse(input.RedirectURI)
	if !label(input.ClientID, 512) || err != nil || uri.Hostname() == "" || uri.User != nil || uri.Fragment != "" || (uri.Scheme != "https" && !(uri.Scheme == "http" && loopbackHost(uri.Hostname()))) {
		writeError(w, invalid("Google OAuth requires a client ID and an HTTPS or loopback redirect URI."))
		return
	}
	if path.Base(r.URL.Path) == "authorize-url" {
		q := url.Values{"client_id": {input.ClientID}, "redirect_uri": {input.RedirectURI}, "scope": {"https://www.googleapis.com/auth/drive"}, "access_type": {"offline"}, "prompt": {"consent"}, "response_type": {"code"}}
		writeJSON(w, 200, map[string]string{"url": "https://accounts.google.com/o/oauth2/v2/auth?" + q.Encode()})
		return
	}
	if !label(input.Code, 4096) {
		writeError(w, invalid("Google OAuth authorization code is required."))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	token, err := requestGoogleToken(ctx, s.storage.http, s.storage.googleTokenURL, url.Values{"client_id": {input.ClientID}, "client_secret": {input.ClientSecret}, "code": {input.Code}, "redirect_uri": {input.RedirectURI}, "grant_type": {"authorization_code"}})
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"refreshToken": token.RefreshToken, "accessToken": token.AccessToken, "expiresIn": token.ExpiresIn})
}
