package agentplatform

import (
	"net/http"
	"slices"
)

func locationView(st *state, loc ProjectLocation) ProjectLocation {
	m := st.Machines[loc.MachineID].Machine
	loc.MachineName, loc.MachineOwnerID = m.Name, m.OwnerID
	if owner := st.Users[m.OwnerID]; owner != nil {
		loc.MachineOwnerName = owner.User.Name
	}
	return loc
}

func (s *Server) projectDeviceViews(st *state, p *projectRecord) []ProjectDeviceBinding {
	s.resources.mu.Lock()
	defer s.resources.mu.Unlock()
	items := make([]ProjectDeviceBinding, 0, len(p.BoundDevices))
	for _, b := range p.BoundDevices {
		if d, ok := s.resources.state.Records[b.DeviceID]; ok && d.Kind == "device_resource" {
			b.OwnerID, b.Name = d.OwnerID, d.Name
			if d.Connection != nil {
				b.Type, b.Endpoint, b.Namespace = d.Connection.Type, d.Connection.Endpoint, d.Connection.Namespace
			}
		}
		if owner := st.Users[b.OwnerID]; owner != nil {
			b.OwnerName = owner.User.Name
		}
		items = append(items, b)
	}
	return items
}

func validDeviceMode(mode string) bool {
	return mode == "read_only" || mode == "ask" || mode == "allow"
}

func (s *Server) replaceProjectDevices(p *projectRecord, userID string, input []ProjectDeviceBinding) ([]ProjectDeviceBinding, error) {
	if len(input) > 256 {
		return nil, invalid("At most 256 device bindings are supported.")
	}
	s.resources.mu.Lock()
	defer s.resources.mu.Unlock()
	old := make(map[string]ProjectDeviceBinding, len(p.BoundDevices))
	for _, b := range p.BoundDevices {
		old[b.DeviceID] = b
	}
	seen := map[string]bool{}
	bindings := make([]ProjectDeviceBinding, 0, len(input))
	for _, b := range input {
		if b.Mode == "" {
			b.Mode = "ask"
		}
		if seen[b.DeviceID] || !validDeviceMode(b.Mode) {
			return nil, invalid("Bindings need unique devices and read_only/ask/allow mode.")
		}
		seen[b.DeviceID] = true
		d := s.resources.state.Records[b.DeviceID]
		existing := old[b.DeviceID]
		if existing.DeviceID != "" && (b.Mode == existing.Mode || b.Mode == "ask" && existing.Mode == "") {
			bindings = append(bindings, existing)
			continue
		}
		if d.Kind != "device_resource" || d.OwnerID != userID {
			return nil, missing()
		}
		added := existing.AddedAt
		if added.IsZero() {
			added = s.now().UTC()
		}
		bindings = append(bindings, ProjectDeviceBinding{DeviceID: b.DeviceID, OwnerID: d.OwnerID, Mode: b.Mode, AddedAt: added})
	}
	return bindings, nil
}

func (s *Server) bindProjectDevice(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input struct {
		DeviceID string `json:"deviceId"`
		Mode     string `json:"mode"`
	}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	if !validDeviceMode(input.Mode) {
		return 0, nil, invalid("mode must be read_only, ask or allow.")
	}
	userID := actor(r).UserID
	s.resources.mu.Lock()
	d := s.resources.state.Records[input.DeviceID]
	s.resources.mu.Unlock()
	if d.Kind != "device_resource" || d.OwnerID != userID {
		return 0, nil, missing()
	}
	p := st.Projects[r.PathValue("id")]
	index := slices.IndexFunc(p.BoundDevices, func(b ProjectDeviceBinding) bool { return b.DeviceID == input.DeviceID })
	now := s.now().UTC()
	status := 200
	if index < 0 {
		if len(p.BoundDevices) >= 256 {
			return 0, nil, errStateLimit
		}
		index = len(p.BoundDevices)
		p.BoundDevices = append(p.BoundDevices, ProjectDeviceBinding{DeviceID: input.DeviceID, AddedAt: now})
		status = 201
	}
	p.BoundDevices[index].OwnerID, p.BoundDevices[index].Mode = userID, input.Mode
	p.Project.UpdatedAt = now
	return status, map[string]any{"binding": s.projectDeviceViews(st, p)[index]}, nil
}

func (s *Server) ownsProjectDevice(p *projectRecord, deviceID, userID string) bool {
	s.resources.mu.Lock()
	defer s.resources.mu.Unlock()
	for _, b := range p.BoundDevices {
		if b.DeviceID == deviceID {
			return b.OwnerID == userID || s.resources.state.Records[deviceID].OwnerID == userID
		}
	}
	return false
}

func (s *Server) removeProjectDevice(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input struct{}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	p := st.Projects[r.PathValue("id")]
	id := r.PathValue("deviceId")
	index := slices.IndexFunc(p.BoundDevices, func(b ProjectDeviceBinding) bool { return b.DeviceID == id })
	if index < 0 {
		return 0, nil, missing()
	}
	p.BoundDevices = slices.Delete(p.BoundDevices, index, index+1)
	p.Project.UpdatedAt = s.now().UTC()
	return 200, map[string]bool{"ok": true}, nil
}

func (s *Server) removeMemberDevices(p *projectRecord, userID string) map[string]bool {
	s.resources.mu.Lock()
	defer s.resources.mu.Unlock()
	removed := map[string]bool{}
	p.BoundDevices = slices.DeleteFunc(p.BoundDevices, func(b ProjectDeviceBinding) bool {
		if b.OwnerID != userID && s.resources.state.Records[b.DeviceID].OwnerID != userID {
			return false
		}
		removed[b.DeviceID] = true
		return true
	})
	return removed
}
