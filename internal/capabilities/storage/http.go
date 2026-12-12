package storage

import (
	"encoding/json"
)

func OwnerVisible(st View, user string, scope StorageScope, owner string) bool {
	return user != "" && (scope == StorageGlobal && st.IsAdmin(user) || scope == StoragePersonal && owner == user)
}

func (s *Store) AuthorizeVolume(st View, a Access, id string, write bool) (StorageVolume, error) {
	if s.Disabled {
		return StorageVolume{}, problem(503, "DATA_STORE_UNCONFIGURED", "Storage is disabled.")
	}
	s.Mu.Lock()
	v, ok := s.Registry.Volumes[id]
	s.Mu.Unlock()
	if !ok {
		return v, missing()
	}
	if v.Scope != storageProject && !OwnerVisible(st, a.UserID, v.Scope, v.OwnerID) {
		return v, missing()
	}
	if err := a.Authorize(v.ProjectID, write); err != nil {
		return v, err
	}
	v.Writable = v.Writable && (v.ProjectID == "" || editable(st.ProjectRole(a.UserID, v.ProjectID))) && (a.PAT == nil || a.PAT.Mode == "write")
	if write && !v.Writable {
		return v, problem(403, "STORAGE_VOLUME_READ_ONLY", "This storage volume is read-only.")
	}
	return s.volumeQuota(v), nil
}

func (s *Store) volumeQuota(v StorageVolume) StorageVolume {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	impl := s.Registry.Implementations[v.RootImplID]
	p := s.Registry.Policies[impl.PolicyID]
	if len(p.DeviceIDs) == 1 {
		d := s.DeviceViewLocked(s.Registry.Devices[p.DeviceIDs[0]])
		if d.Quota != nil && d.Quota.TotalBytes > 0 {
			q := *d.Quota
			v.Quota = &q
		}
	}
	return v
}

func (s *Store) AccessibleVolumes(st View, a Access) []StorageVolume {
	s.Mu.Lock()
	ids := sortedKeys(s.Registry.Volumes)
	s.Mu.Unlock()
	out := []StorageVolume{}
	for _, id := range ids {
		if v, err := s.AuthorizeVolume(st, a, id, false); err == nil {
			out = append(out, v)
		}
	}
	return out
}

func StorageJSONRaw(value any) json.RawMessage {
	raw, _ := json.Marshal(value)
	return raw
}
