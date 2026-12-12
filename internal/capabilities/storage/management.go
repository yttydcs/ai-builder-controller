package storage

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

type Overview struct {
	IsSiteAdmin     bool                    `json:"isSiteAdmin"`
	Devices         []StorageDevice         `json:"devices"`
	Policies        []StoragePolicy         `json:"policies"`
	Implementations []StorageImplementation `json:"implementations"`
	Volumes         []StorageVolume         `json:"volumes"`
	Mirrors         []StorageMirror         `json:"mirrors"`
	WebDAVRootURL   string                  `json:"webdavRootUrl"`
}

func (s *Store) DeviceViewLocked(d storedStorageDevice) StorageDevice {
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
	if observation, ok := s.Observations[d.ID]; ok {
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
			node.Mu.Lock()
			if report := node.Report; report != nil {
				out.Quota = &StorageQuota{TotalBytes: report.TotalBytes, FreeBytes: report.FreeBytes, UsedBytes: report.TotalBytes - report.FreeBytes}
			}
			node.Mu.Unlock()
		}
	}
	return out
}

func (s *Store) Overview(st View, a Access, scope StorageScope, origin string) Overview {
	store := s
	view := Overview{IsSiteAdmin: st.IsAdmin(a.UserID), Devices: []StorageDevice{}, Policies: []StoragePolicy{}, Implementations: []StorageImplementation{}, Mirrors: []StorageMirror{}, Volumes: store.AccessibleVolumes(st, a), WebDAVRootURL: "/dav/"}
	if origin != "" {
		view.WebDAVRootURL = origin + "/dav/"
	}
	visible := func(o StorageOwnership) bool {
		return (scope == "" || scope == o.Scope) && OwnerVisible(st, a.UserID, o.Scope, o.OwnerID)
	}
	store.Mu.Lock()
	reg := store.Registry
	for _, id := range sortedKeys(reg.Devices) {
		if d := reg.Devices[id]; visible(d.StorageOwnership) {
			view.Devices = append(view.Devices, store.DeviceViewLocked(d))
		}
	}
	store.Mu.Unlock()
	for _, id := range sortedKeys(reg.Policies) {
		if p := reg.Policies[id]; visible(p.StorageOwnership) {
			view.Policies = append(view.Policies, store.StoragePolicyView(p))
		}
	}
	for _, id := range sortedKeys(reg.Implementations) {
		if item := reg.Implementations[id]; visible(item.StorageOwnership) {
			view.Implementations = append(view.Implementations, item)
		}
	}
	for _, id := range sortedKeys(reg.Mirrors) {
		item := reg.Mirrors[id]
		if visible(item.StorageOwnership) {
			view.Mirrors = append(view.Mirrors, item)
		}
	}
	return view
}

func storageDecodeFields(raw map[string]json.RawMessage, out any) error {
	encoded, err := json.Marshal(raw)
	if err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(out); err != nil {
		return invalid("Invalid or unsupported storage configuration fields.")
	}
	return nil
}

func storageManagedMeta(raw map[string]json.RawMessage, existing StorageOwnership, st View, user, prefix string, now time.Time) (StorageOwnership, error) {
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
		o.Scope = StoragePersonal
	}
	if o.Scope == StoragePersonal && o.OwnerID == "" {
		o.OwnerID = user
	}
	if o.Scope == StorageGlobal && o.OwnerID != "" {
		return o, invalid("Global storage configuration cannot have a personal owner.")
	}
	if existing.ID != "" && !sameStorageScope(existing, o) {
		return o, invalid("Cannot change storage scope or owner.")
	}
	if !OwnerVisible(st, user, o.Scope, o.OwnerID) {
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

func (s *Store) Manage(st View, user, resource, id, action string, raw map[string]json.RawMessage) (any, int, error) {
	store := s
	store.Mu.Lock()
	defer store.Mu.Unlock()
	next := store.Registry.Clone()
	var existing StorageOwnership
	switch resource {
	case "devices":
		existing = next.Devices[id].StorageOwnership
	case "policies":
		existing = next.Policies[id].StorageOwnership
	case "implementations":
		existing = next.Implementations[id].StorageOwnership
	case "volumes":
		existing = next.Volumes[id].StorageOwnership
	case "mirrors":
		existing = next.Mirrors[id].StorageOwnership
	}
	if id != "" && (existing.ID == "" || !OwnerVisible(st, user, existing.Scope, existing.OwnerID)) {
		return nil, 0, missing()
	}
	if existing.IsSystemDefault && !(resource == "volumes" && action != "delete" && existing.Scope == StoragePersonal) {
		return nil, 0, problem(403, "STORAGE_SYSTEM_DEFAULT", "This system storage configuration is managed by the Controller.")
	}
	if action == "delete" {
		if err := s.deleteStorageConfig(next, resource, id); err != nil {
			return nil, 0, err
		}
		if err := store.SaveRegistry(next); err != nil {
			return nil, 0, err
		}
		if resource == "devices" {
			delete(store.Instances, id)
			delete(store.Observations, id)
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
		device.StorageOwnership = meta
		config := maps.Clone(device.Config)
		if id != "" {
			config, err = store.DeviceConfig(id, device)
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
		driver := store.Drivers[device.Driver]
		if driver == nil {
			return nil, 0, invalid("Unknown storage driver.")
		}
		if driver.Descriptor().AdminOnly && !st.IsAdmin(user) {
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
			m := st.Machine(setting(config, "machineId", ""))
			if m.Revoked || m.Hidden || m.OwnerID != user {
				return nil, 0, problem(403, "STORAGE_NODE_FORBIDDEN", "Storage devices can only bind an active, non-hidden machine owned by this account.")
			}
		}
		if device.Driver == "local_fs" {
			p := setting(config, "rootPath", "")
			if p == "" {
				p = filepath.Join(store.Directory, "local-"+meta.ID)
				config["rootPath"] = p
			}
			if err := os.MkdirAll(p, 0700); err != nil {
				return nil, 0, err
			}
			device.Status = "online"
		} else if id == "" {
			device.Status = "unconfigured"
		}
		device, err = store.ProtectDevice(device.StorageDevice, config)
		if err != nil {
			return nil, 0, err
		}
		next.Devices[device.ID] = device
		key, out = "device", store.DeviceViewLocked(device)
	case "policies":
		p := next.Policies[id]
		meta, err := storageManagedMeta(raw, existing, st, user, "pol_", now)
		if err != nil {
			return nil, 0, err
		}
		p.StorageOwnership = meta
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
		impl.StorageOwnership = meta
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
		if !ok || !sameStorageScope(meta, p.StorageOwnership) {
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
	if err := store.SaveRegistry(next); err != nil {
		return nil, 0, err
	}
	if resource == "devices" && id != "" {
		delete(store.Instances, id)
		delete(store.Observations, id)
	}
	status := 200
	if id == "" {
		status = 201
	}
	return map[string]any{key: out}, status, nil
}

func (s *Store) ProtectDevice(device StorageDevice, config map[string]any) (storedStorageDevice, error) {
	device.Config = maps.Clone(config)
	device.SecretStatus = map[string]bool{}
	secrets := map[string]any{}
	for _, field := range s.Drivers[device.Driver].Descriptor().Fields {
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

func (s *Store) deleteStorageConfig(reg storageRegistry, resource, id string) error {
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

func (s *Store) configureVolume(st View, user string, reg storageRegistry, id string, raw map[string]json.RawMessage, now time.Time) (StorageVolume, error) {
	v := reg.Volumes[id]
	if id == "" && string(raw["kind"]) == `"allocated_home"` {
		var owner string
		if !st.IsAdmin(user) {
			return v, problem(403, "FORBIDDEN", "Only the site admin can allocate another account's home volume.")
		}
		if err := json.Unmarshal(raw["ownerId"], &owner); err != nil || !st.HasUser(owner) {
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
	meta, err := storageManagedMeta(raw, v.StorageOwnership, st, user, "vol_", now)
	if err != nil {
		return v, err
	}
	v.StorageOwnership = meta
	if id == "" && v.Scope == StorageGlobal {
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
		if v.Kind == "personal_volume" && v.Scope != StoragePersonal || v.Kind == "global_root" && v.Scope != StorageGlobal || v.Kind != "personal_volume" && v.Kind != "global_root" {
			return v, invalid("Use personal_volume in personal storage or global_root in global storage.")
		}
		impl, ok := reg.Implementations[v.RootImplID]
		if !ok || !sameStorageScope(meta, impl.StorageOwnership) {
			return v, invalid("Volume root implementation must be in the same storage scope.")
		}
		if v.Slug == "" {
			v.Slug = v.ID
		}
		if !storageSlug(v.Slug) || v.Slug == "home" || v.Slug == "global-root" || strings.HasPrefix(v.Slug, "project-") {
			return v, invalid("Volume slug is invalid or reserved.")
		}
		for _, other := range reg.Volumes {
			if other.Slug == v.Slug && (other.Scope == StorageGlobal || v.Scope == StorageGlobal || other.OwnerID == v.OwnerID) {
				return v, conflict("A visible volume already uses the slug.")
			}
		}
	}
	v.RootSubpath, err = Path(v.RootSubpath)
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
		m.MountPath, err = Path(m.MountPath)
		if err != nil || m.MountPath == "/" || mounts[m.MountPath] || !safeID(m.ID) || mountIDs[m.ID] {
			return v, invalid("Volume mount paths and IDs must be unique, valid, and below the root.")
		}
		m.Subpath, err = Path(m.Subpath)
		if err != nil {
			return v, err
		}
		impl, ok := reg.Implementations[m.ImplID]
		if !ok || !sameStorageScope(meta, impl.StorageOwnership) {
			return v, invalid("Volume mounts must use implementations in the same storage scope.")
		}
		mounts[m.MountPath], mountIDs[m.ID] = true, true
	}
	v.WebDAVPath = "/dav/" + v.Slug + "/"
	return v, nil
}

func (s *Store) configureMirror(st View, user string, reg storageRegistry, id string, raw map[string]json.RawMessage, now time.Time) (StorageMirror, error) {
	m := reg.Mirrors[id]
	if title, ok := raw["title"]; ok {
		raw["name"] = title
	} else if id != "" {
		raw["name"] = StorageJSONRaw(m.Title)
	}
	delete(raw, "title")
	meta, err := storageManagedMeta(raw, m.StorageOwnership, st, user, "mirror_", now)
	if err != nil {
		return m, err
	}
	m.StorageOwnership, m.Title = meta, meta.Name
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
		if !manageable(st.ProjectRole(user, v.ProjectID)) {
			return m, problem(403, "FORBIDDEN", "Only project owners and admins can publish its storage.")
		}
	} else if !OwnerVisible(st, user, v.Scope, v.OwnerID) {
		return m, missing()
	}
	m.BasePath, err = Path(m.BasePath)
	return m, err
}

func (s *Store) CheckDevice(ctx context.Context, id string) (StorageDevice, bool, error) {

	inst, err := s.Instance(id)
	var quota *StorageQuota
	if err == nil {
		ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		quota, err = inst.Quota(ctx)
		cancel()
	}
	s.Mu.Lock()
	defer s.Mu.Unlock()
	next := s.Registry.Clone()
	d, ok := next.Devices[id]
	if !ok || inst != nil && s.Instances[id] != inst {
		return StorageDevice{}, false, conflict("Storage device changed during its connection test.")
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
	saveErr := s.SaveRegistry(next)
	if saveErr == nil {
		delete(s.Observations, id)
	}
	view := s.DeviceViewLocked(d)
	return view, err == nil, saveErr
}

func (s *Store) DriverDescriptors() []StorageDriverDescriptor {
	result := make([]StorageDriverDescriptor, 0, len(s.Drivers))
	for _, id := range sortedKeys(s.Drivers) {
		result = append(result, s.Drivers[id].Descriptor())
	}
	return result
}

func (s *Store) ConfigurationTarget(action, id string) (StorageOwnership, StoragePolicy) {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	if action == "sync" {
		policy := s.Registry.Policies[id]
		return policy.StorageOwnership, policy
	}
	return s.Registry.Devices[id].StorageOwnership, StoragePolicy{}
}

func (s *Store) ExchangeGoogleCode(ctx context.Context, values url.Values) (GoogleToken, error) {
	return RequestGoogleToken(ctx, s.Network.Client(false), s.GoogleTokenURL, values)
}
