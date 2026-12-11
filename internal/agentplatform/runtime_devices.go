package agentplatform

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"
)

type runtimeDevice struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Type      string `json:"type"`
	Endpoint  string `json:"endpoint"`
	Namespace string `json:"namespace,omitempty"`
	Mode      string `json:"mode"`
	Source    string `json:"source"`
}

type runtimeDeviceInput struct {
	Kind           string                `json:"kind,omitempty"`
	Namespace      string                `json:"namespace,omitempty"`
	Limit          int                   `json:"limit,omitempty"`
	PodName        string                `json:"podName,omitempty"`
	Container      string                `json:"container,omitempty"`
	TailLines      *int64                `json:"tailLines,omitempty"`
	Command        string                `json:"command,omitempty"`
	Argv           []string              `json:"argv,omitempty"`
	TimeoutSeconds int                   `json:"timeoutSeconds,omitempty"`
	Action         string                `json:"action,omitempty"`
	Target         *RemoteWorkloadTarget `json:"target,omitempty"`
	Replicas       *int32                `json:"replicas,omitempty"`
	Method         string                `json:"method,omitempty"`
	Path           string                `json:"path,omitempty"`
	Body           string                `json:"body,omitempty"`
}

type devicePermissionWaiter struct {
	sessionID string
	machineID string
	result    chan bool
}

func (s *Server) runtimeDeviceRoutes() {
	s.mux.HandleFunc("GET /api/v1/runtime/devices", s.runtimeDevicesHTTP)
	for _, action := range []string{"query", "logs", "exec"} {
		s.mux.HandleFunc("POST /api/v1/runtime/devices/{id}/"+action, s.runtimeDevicesHTTP)
	}
}

// Callers hold store.mu and resources.mu. Project bindings take precedence over
// temporary references, and a reference never borrows another user's device.
func (s *Server) runtimeDeviceLocked(st *state, r *http.Request, id string) (personalResource, runtimeDevice, error) {
	d := s.resources.state.Records[id]
	view := runtimeDevice{ID: id, Name: d.Name}
	if d.Kind != "device_resource" || d.Connection == nil {
		return d, view, missing()
	}
	view.Type, view.Endpoint, view.Namespace = d.Connection.Type, d.Connection.Endpoint, d.Connection.Namespace
	if view.Type != "ssh" && view.Type != "kubernetes" && view.Type != "http" {
		return d, view, missing()
	}
	source := runtimeSource(st, r)
	if source == nil {
		if d.OwnerID != actor(r).UserID {
			return d, view, missing()
		}
		view.Mode, view.Source = "allow", "owner"
		return d, view, nil
	}
	if terminal(source.Session.Status) || source.Session.Status == "closing" || source.Session.ArchivedAt != nil || source.WorktreeCleaned {
		return d, view, missing()
	}
	readOnly := source.Session.CaseRole == "reviewer" || source.CasePhase == "diagnose" &&
		(source.CaseProtocol == incidentProtocol || source.CaseProtocol == batchProtocol)
	for ancestor, seen := st.Sessions[source.Session.ParentSessionID], map[string]bool{source.Session.ID: true}; ancestor != nil && !seen[ancestor.Session.ID]; ancestor = st.Sessions[ancestor.Session.ParentSessionID] {
		seen[ancestor.Session.ID] = true
		readOnly = readOnly || ancestor.Session.CaseRole == "reviewer" || ancestor.CasePhase == "diagnose" &&
			(ancestor.CaseProtocol == incidentProtocol || ancestor.CaseProtocol == batchProtocol)
	}
	if agent := owningResidentAgent(st, source); agent != nil &&
		(source.Session.CaseID != "" || agent.ActiveSessionID == source.Session.ID) {
		for _, binding := range agent.BoundDevices {
			if binding.DeviceID != id {
				continue
			}
			if binding.OwnerID != d.OwnerID || !residentBindingAuthority(st, agent, binding.OwnerID) {
				return d, view, missing()
			}
			view.Mode, view.Source = binding.Mode, "resident_agent"
			if p := st.Projects[source.Session.ProjectID]; p != nil && source.Session.ResidentAgentID == "" {
				for _, b := range p.BoundDevices {
					if b.DeviceID == id && (b.Mode == "read_only" || view.Mode == "allow" && (b.Mode == "ask" || b.Mode == "")) {
						view.Mode = b.Mode
						if view.Mode == "" {
							view.Mode = "ask"
						}
					}
				}
			}
			if readOnly {
				view.Mode = "read_only"
			}
			return d, view, nil
		}
	}
	if p := st.Projects[source.Session.ProjectID]; p != nil && manageable(projectRole(st, d.OwnerID, p.Project.ID)) {
		for _, b := range p.BoundDevices {
			if b.DeviceID == id {
				view.Mode, view.Source = b.Mode, "project"
				if view.Mode == "" {
					view.Mode = "ask"
				}
				if readOnly {
					view.Mode = "read_only"
				}
				return d, view, nil
			}
		}
	}
	if source.TempDeviceGrants[id] == "ask" && source.Session.OwnerID == d.OwnerID {
		view.Mode, view.Source = "ask", "session_grant"
		if readOnly {
			view.Mode = "read_only"
		}
		return d, view, nil
	}
	return d, view, missing()
}

func (s *Server) runtimeDeviceSnapshotLocked(d personalResource, source *sessionRecord) (remoteSnapshot, RemoteGrant, error) {
	st := &s.store.state
	settings := remoteSettingsFor(st, d.ID)
	connected := func(id string) bool {
		m := st.Machines[id]
		return m != nil && m.Machine.OwnerID == d.OwnerID && machineOnline(m.Machine, s.now()) && s.remote.connected(id, m.Machine.InstanceID)
	}
	machine := settings.ExecutorMachineID
	if machine == "" {
		if source != nil && connected(executionMachineID(source)) {
			machine = executionMachineID(source)
		} else {
			for _, id := range sortedKeys(st.Machines) {
				if connected(id) {
					machine = id
					break
				}
			}
		}
	}
	if !connected(machine) {
		return remoteSnapshot{}, RemoteGrant{}, problem(409, "RELAY_OFFLINE", remoteErrorMessage("RELAY_OFFLINE"))
	}
	return s.remoteSnapshotLocked(d.OwnerID, d.ID, remoteExecutionInput{ExpectedDeviceVersion: d.Version, ExpectedSettingsVersion: &settings.Version, ExecutorMachineID: machine, ExpectedInstanceID: st.Machines[machine].Machine.InstanceID})
}

func deviceRequest(view runtimeDevice, action string, in runtimeDeviceInput) (*RemoteRequest, bool, string, error) {
	q := &RemoteRequest{TimeoutSeconds: in.TimeoutSeconds, Namespace: in.Namespace}
	if q.Namespace == "" {
		q.Namespace = view.Namespace
	}
	if q.TimeoutSeconds == 0 {
		q.TimeoutSeconds = 30
	}
	if q.TimeoutSeconds < 1 || q.TimeoutSeconds > 60 {
		return nil, false, "", invalid("timeoutSeconds must be between 1 and 60.")
	}
	gated := action == "exec" || action == "logs" && view.Type == "ssh"
	if view.Mode == "read_only" && gated {
		return nil, false, "", problem(403, "DEVICE_READ_ONLY", "This device binding only permits read-only queries and Kubernetes logs.")
	}
	tail := int64(200)
	if in.TailLines != nil {
		tail = *in.TailLines
	}
	if action == "logs" && (tail < 1 || tail > 2000) {
		return nil, false, "", invalid("tailLines must be between 1 and 2000.")
	}
	summary := action
	switch view.Type {
	case "ssh":
		q.Kind, q.Command = "ssh_exec", in.Command
		if action == "logs" {
			if !strings.HasPrefix(in.Path, "/") || strings.ContainsAny(in.Path, "\x00\r\n") || len(in.Path) > 4096 {
				return nil, false, "", invalid("SSH logs require an absolute file path.")
			}
			q.Command = "tail -n " + strconv.FormatInt(tail, 10) + " -- '" + strings.ReplaceAll(in.Path, "'", "'\\''") + "'"
		}
		if strings.TrimSpace(q.Command) == "" || len(q.Command) > 32768 || strings.ContainsRune(q.Command, 0) {
			return nil, false, "", invalid("SSH exec requires a command of at most 32 KiB without NUL.")
		}
		summary = q.Command
	case "http":
		q.Kind, q.Method, q.Path, q.Body = "http_request", strings.ToUpper(in.Method), in.Path, in.Body
		if action == "logs" {
			return nil, false, "", invalid("HTTP devices support query and exec.")
		}
		if q.Method == "" && action == "query" {
			q.Method = "GET"
		}
		if action == "query" && q.Method != "GET" && q.Method != "HEAD" || action == "exec" && q.Method != "POST" && q.Method != "PUT" && q.Method != "PATCH" && q.Method != "DELETE" {
			return nil, false, "", invalid("Use GET/HEAD for query or POST/PUT/PATCH/DELETE for exec.")
		}
		if q.Path != "" && (!strings.HasPrefix(q.Path, "/") || strings.HasPrefix(q.Path, "//")) || strings.ContainsAny(q.Path, "\x00\r\n\\#") || len(q.Path) > 4096 || len(q.Body) > 128<<10 || action == "query" && q.Body != "" {
			return nil, false, "", invalid("Use a device-relative HTTP path and body of at most 128 KiB.")
		}
		if q.TimeoutSeconds > 30 {
			q.TimeoutSeconds = 30
		}
		summary = q.Method + " " + q.Path
	case "kubernetes":
		switch action {
		case "query":
			q.Kind, q.Limit = in.Kind, in.Limit
			if q.Kind == "" {
				q.Kind = "namespaces"
			}
			switch q.Kind {
			case "namespaces", "workloads", "pods", "services", "nodes":
			default:
				return nil, false, "", invalid("Unsupported Kubernetes query kind.")
			}
			if q.Limit < 0 || q.Limit > 200 {
				return nil, false, "", invalid("limit must be between 1 and 200, or omitted.")
			}
		case "logs", "exec":
			if in.Action != "" {
				if action != "exec" || in.Target == nil || in.Action != "restart" && in.Action != "scale" || in.Action == "scale" && (in.Replicas == nil || *in.Replicas < 0 || *in.Replicas > 1000) {
					return nil, false, "", invalid("Kubernetes actions require restart/scale, a target and valid replicas for scale.")
				}
				q.Kind, q.Action, q.Target, q.Replicas = "kubernetes_action", in.Action, in.Target, in.Replicas
				if q.Target.Namespace == "" {
					target := *q.Target
					target.Namespace = q.Namespace
					q.Target = &target
				}
				q.ConfirmScaleToZero = true // The runtime binding/approval gates this exact action.
				summary = in.Action + " " + q.Target.Kind + "/" + q.Target.Namespace + "/" + q.Target.Name
				if in.Replicas != nil {
					summary += " replicas=" + strconv.Itoa(int(*in.Replicas))
				}
			} else {
				if in.PodName == "" || action == "exec" && len(in.Argv) == 0 {
					return nil, false, "", invalid("Kubernetes logs/exec require podName; exec also requires argv.")
				}
				q.Kind, q.Argv = "kubernetes_"+action, in.Argv
				q.Pod = &RemotePodTarget{Namespace: q.Namespace, PodName: in.PodName, Container: in.Container}
				q.Logs = &RemoteLogOptions{TailLines: &tail}
				summary = action + " " + q.Namespace + "/" + in.PodName + " " + strings.Join(in.Argv, " ")
			}
		}
	}
	return q, gated, summary, nil
}

func (s *Server) runtimeDevicesHTTP(w http.ResponseWriter, r *http.Request) {
	var input runtimeDeviceInput
	if r.Method == "POST" {
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 256<<10))
		if err != nil {
			writeError(w, invalid("Device request exceeds 256 KiB."))
			return
		}
		if err := decodeBody(raw, &input); err != nil {
			writeError(w, err)
			return
		}
	}
	action, id := path.Base(r.URL.Path), r.PathValue("id")
	var snapshot remoteSnapshot
	var settings RemoteSettings
	var request *RemoteRequest
	var sourceID, mode, deviceOwner string
	var cause healthEvent
	var approval <-chan bool
	var permissionID string
	err := func() error {
		s.store.mu.Lock()
		defer s.store.mu.Unlock()
		st := &s.store.state
		var view runtimeDevice
		var source *sessionRecord
		var gated bool
		var summary string
		err := func() error {
			s.resources.mu.Lock()
			defer s.resources.mu.Unlock()
			if err := s.authorize(st, r, "runtime"); err != nil {
				return err
			}
			if r.Method == "GET" {
				devices := []runtimeDevice{}
				for _, key := range sortedKeys(s.resources.state.Records) {
					if _, view, err := s.runtimeDeviceLocked(st, r, key); err == nil {
						devices = append(devices, view)
					}
				}
				writeJSON(w, 200, map[string]any{"devices": devices})
				return nil
			}
			d, resolvedView, err := s.runtimeDeviceLocked(st, r, id)
			view = resolvedView
			if err != nil {
				return err
			}
			if action == "query" && view.Type == "ssh" {
				writeJSON(w, 200, map[string]any{"device": view, "hostKeyReady": remoteSettingsFor(st, id).SSHHostKeyFingerprint != ""})
				return nil
			}
			deviceOwner = d.OwnerID
			request, gated, summary, err = deviceRequest(view, action, input)
			if err != nil {
				return err
			}
			source = runtimeSource(st, r)
			cause = (healthEvent{}).causedBy(source)
			if source != nil {
				sourceID = source.Session.ID
				if gated && source.Session.ProjectID != "" && !editable(projectRole(st, source.Session.OwnerID, source.Session.ProjectID)) {
					return problem(403, "PROJECT_READ_ONLY", "This project role cannot execute device commands.")
				}
			}
			snapshot, request.RemoteGrant, err = s.runtimeDeviceSnapshotLocked(d, source)
			if err != nil {
				return err
			}
			settings, mode = remoteSettingsFor(st, id), view.Mode
			if view.Type == "ssh" && request.SSHHostKeyFingerprint == "" {
				return problem(409, "HOST_KEY_UNKNOWN", "Confirm this device's SSH host key before executing commands.")
			}
			return nil
		}()
		if err != nil || request == nil {
			return err
		}
		if mode == "ask" && gated && source != nil {
			permissionID, err = newID("devperm_")
			if err != nil {
				return err
			}
			next, err := cloneState(*st)
			if err != nil {
				return err
			}
			record := next.Sessions[sourceID]
			if record.PendingPermissions == nil {
				record.PendingPermissions = map[string][]string{}
			}
			record.PendingPermissions[permissionID] = []string{"allow", "deny"}
			if request.Credential.Secret != "" {
				summary = strings.ReplaceAll(summary, request.Credential.Secret, "[redacted]")
			}
			titleSummary := summary
			if len([]rune(titleSummary)) > 512 {
				titleSummary = string([]rune(titleSummary)[:512]) + "…"
			}
			title := "设备 " + view.Name + ": " + titleSummary
			details := map[string]any{"deviceId": id, "deviceName": view.Name, "deviceType": view.Type, "commandSummary": summary}
			options := []map[string]string{{"id": "allow", "name": "允许本次"}, {"id": "deny", "name": "拒绝"}}
			if err := s.systemEvent(record, "permission_request", "", map[string]any{"requestId": permissionID, "title": title, "options": options, "details": details}); err != nil {
				return err
			}
			s.appendSessionOutbox(record, SessionMessageOutbox{Key: "session:" + record.Session.ID + ":perm:" + permissionID + ":open",
				Kind: "permission_open", RequestID: permissionID, Title: title, Details: details,
				Options:   []PermissionOptionMeta{{ID: "allow", Name: "允许本次"}, {ID: "deny", Name: "拒绝"}},
				CreatedAt: s.now().UTC(), AllowedScopes: sessionAutomationScopes(record),
				HopCount: sessionMessageHop(record), RootEventID: record.AutoRootEventID})
			s.markSessionOutboxDirty()
			if record.Session.Status != "waiting_permission" {
				record.UnderlyingStatus = record.Session.Status
			}
			record.Session.Status, record.Session.UpdatedAt = "waiting_permission", s.now().UTC()
			if err = s.deliverSessionWatches(&next); err != nil {
				return err
			}
			if err = s.saveRuntimeState(next); err != nil {
				return err
			}
			ch := make(chan bool, 1)
			if s.devicePermissions == nil {
				s.devicePermissions = map[string]devicePermissionWaiter{}
			}
			s.devicePermissions[permissionID] = devicePermissionWaiter{sessionID: sourceID, machineID: snapshot.MachineID, result: ch}
			approval = ch
		}
		return nil
	}()
	if err != nil {
		if deviceOwner != "" && deviceConnectionFailure(err) {
			s.deviceHealth(deviceOwner, id, "device.connection.failed", cause)
		}
		writeError(w, err)
		return
	}
	if request == nil {
		return // list or SSH metadata already written.
	}
	if approval != nil {
		allowed := false
		timer := time.NewTimer(5 * time.Minute)
		select {
		case allowed = <-approval:
		case <-timer.C:
		case <-r.Context().Done():
		case <-s.remote.ctx.Done():
		}
		timer.Stop()
		if r.Context().Err() != nil {
			allowed = false
		}
		if err := s.finishDevicePermission(sourceID, permissionID); err != nil {
			writeError(w, err)
			return
		}
		if !allowed {
			writeError(w, problem(403, "PERMISSION_DENIED", "Device operation was denied, canceled or expired."))
			return
		}
	}
	result, err := s.runRuntimeDevice(r, id, sourceID, mode, settings, snapshot, request)
	if err != nil {
		var api *apiError
		if deviceConnectionFailure(err) {
			s.deviceHealth(deviceOwner, id, "device.connection.failed", cause)
		} else if errors.As(err, &api) && api.status == 422 && action == "exec" {
			s.deviceHealth(deviceOwner, id, "device.exec.failed", cause)
		}
		writeError(w, err)
		return
	}
	w.WriteHeader(200)
	_, _ = w.Write(result)
}

func hasPendingDevicePermission(record *sessionRecord) bool {
	if record == nil {
		return false
	}
	for id, opts := range record.PendingPermissions {
		if strings.HasPrefix(id, "devperm_") && len(opts) > 0 {
			return true
		}
	}
	return false
}

func (s *Server) resolveDevicePermission(st *state, record *sessionRecord, id, option string) error {
	if record == nil {
		return missing()
	}
	found := false
	for _, value := range record.PendingPermissions[id] {
		if value == option && (option == "allow" || option == "deny") {
			found = true
		}
	}
	if !found {
		return conflict("This device permission is no longer awaiting that option.")
	}
	delete(record.PendingPermissions, id)
	if err := s.systemEvent(record, "permission_resolved", "", map[string]any{"requestId": id, "optionId": option}); err != nil {
		return err
	}
	s.appendSessionOutbox(record, SessionMessageOutbox{Key: "session:" + record.Session.ID + ":perm:" + id + ":resolved",
		Kind: "permission_resolved", RequestID: id, OptionID: option, Via: "system", CreatedAt: s.now().UTC()})
	s.markSessionOutboxDirty()
	if !hasPendingDevicePermission(record) {
		restored := record.UnderlyingStatus
		record.UnderlyingStatus = ""
		if len(record.PendingPermissions) == 0 && record.Session.Status == "waiting_permission" {
			if restored == "" || restored == "waiting_permission" {
				restored = "running"
			}
			record.Session.Status = restored
			if st != nil && restored == "idle" {
				if _, err := s.pumpSessionInbox(st, record); err != nil {
					return err
				}
			}
		}
	}
	record.Session.UpdatedAt = s.now().UTC()
	return nil
}

// Called only after a successful state commit, while holding store.mu.
func (s *Server) notifyDevicePermissions() {
	for id, waiter := range s.devicePermissions {
		record := s.store.state.Sessions[waiter.sessionID]
		if record != nil {
			if _, pending := record.PendingPermissions[id]; pending {
				continue
			}
		}
		allowed := false
		if record != nil {
			for i := len(record.Events) - 1; i >= 0; i-- {
				e := record.Events[i]
				if e.Type == "permission_resolved" && e.Data["requestId"] == id {
					allowed = e.Data["optionId"] == "allow"
					break
				}
			}
		}
		waiter.result <- allowed
		delete(s.devicePermissions, id)
	}
}

func (s *Server) denyDevicePermissions(st *state, record *sessionRecord) error {
	for _, id := range sortedKeys(record.PendingPermissions) {
		if strings.HasPrefix(id, "devperm_") {
			if err := s.resolveDevicePermission(st, record, id, "deny"); err != nil {
				return err
			}
		}
	}
	record.UnderlyingStatus = ""
	return nil
}

func (s *Server) denyUnboundDevicePermissions(st *state, projectID string, devices map[string]bool) error {
	for _, record := range st.Sessions {
		if record.Session.ProjectID != projectID || !hasPendingDevicePermission(record) {
			continue
		}
		for _, event := range record.Events {
			if event.Type != "permission_request" {
				continue
			}
			id, _ := event.Data["requestId"].(string)
			if !strings.HasPrefix(id, "devperm_") || len(record.PendingPermissions[id]) == 0 {
				continue
			}
			details, _ := event.Data["details"].(map[string]any)
			deviceID, _ := details["deviceId"].(string)
			if devices[deviceID] {
				if err := s.resolveDevicePermission(st, record, id, "deny"); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (s *Server) denyMachineDevicePermissions(st *state, machineID string) error {
	for id, waiter := range s.devicePermissions {
		if waiter.machineID == machineID {
			if record := st.Sessions[waiter.sessionID]; record != nil {
				if _, pending := record.PendingPermissions[id]; pending {
					if err := s.resolveDevicePermission(st, record, id, "deny"); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

func (s *Server) finishDevicePermission(session, id string) error {
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	delete(s.devicePermissions, id)
	if record := s.store.state.Sessions[session]; record != nil {
		if _, pending := record.PendingPermissions[id]; pending {
			next, err := cloneState(s.store.state)
			if err != nil {
				return err
			}
			if err = s.resolveDevicePermission(&next, next.Sessions[session], id, "deny"); err != nil {
				return err
			}
			if err = s.deliverSessionWatches(&next); err != nil {
				return err
			}
			return s.saveRuntimeState(next)
		}
	}
	return nil
}

type runtimeRemoteOperation struct {
	snapshot remoteSnapshot
	result   chan RemoteEnvelope
}

func (broker *remoteBroker) runtimeResultLocked(peer *remotePeer, frame RemoteEnvelope) error {
	broker.mu.Lock()
	defer broker.mu.Unlock()
	op, exists := broker.runtimeOperations[frame.OperationID]
	if !exists {
		return nil // A canceled HTTP waiter may receive a late Node reply.
	}
	if op.snapshot.MachineID != peer.machineID || op.snapshot.InstanceID != peer.instanceID || op.snapshot.RelayGeneration != peer.generation || frame.SessionID != "" || frame.Session != nil || frame.Data != "" || frame.HostKeyChallenge != nil && frame.ErrorCode == "" || frame.ExitCode != nil || frame.Epoch != 0 || frame.Sequence != 0 {
		return errors.New("invalid runtime device result identity")
	}
	if len(frame.Result) > remoteResultLimit || frame.ErrorCode == "" && (len(frame.Result) == 0 || frame.Result[0] != '{' || !json.Valid(frame.Result)) {
		return errors.New("invalid runtime device result")
	}
	select {
	case op.result <- frame:
	default:
	}
	return nil
}

func (s *Server) validateRuntimeDeviceLocked(r *http.Request, id, sessionID, mode string, settings RemoteSettings, snapshot remoteSnapshot) error {
	st := &s.store.state
	if err := s.authorize(st, r, "runtime"); err != nil {
		return err
	}
	_, view, err := s.runtimeDeviceLocked(st, r, id)
	if err != nil {
		return err
	}
	if view.Mode != mode || remoteSettingsFor(st, id) != settings || !s.remoteSnapshotFreshLocked(snapshot) || !machineOnline(st.Machines[snapshot.MachineID].Machine, s.now()) {
		return problem(409, "RESOURCE_CHANGED", "The device, binding or relay changed; submit a new request.")
	}
	if sessionID != "" {
		record := runtimeSource(st, r)
		if record == nil || record.Session.ID != sessionID || record.Session.Status == "closing" || terminal(record.Session.Status) {
			return problem(403, "PERMISSION_DENIED", "The calling session is no longer active.")
		}
		gated := path.Base(r.URL.Path) == "exec" || path.Base(r.URL.Path) == "logs" && view.Type == "ssh"
		if gated && record.Session.ProjectID != "" && !editable(projectRole(st, record.Session.OwnerID, record.Session.ProjectID)) {
			return problem(403, "PROJECT_READ_ONLY", "This project role cannot execute device commands.")
		}
	}
	return nil
}

func (s *Server) runRuntimeDevice(r *http.Request, id, sessionID, mode string, settings RemoteSettings, snapshot remoteSnapshot, request *RemoteRequest) (json.RawMessage, error) {
	ctx, cancel := context.WithTimeout(r.Context(), 65*time.Second)
	defer cancel()
	operationID, err := newID("devop_")
	if err != nil {
		return nil, err
	}
	waiter := make(chan RemoteEnvelope, 1)
	s.store.mu.Lock()
	s.resources.mu.Lock()
	if ctx.Err() != nil {
		err = problem(403, "PERMISSION_DENIED", "Device request was canceled before execution.")
	} else {
		err = s.validateRuntimeDeviceLocked(r, id, sessionID, mode, settings, snapshot)
	}
	peer := s.remote.peer(snapshot.MachineID, snapshot.InstanceID)
	if err == nil {
		s.remote.mu.Lock()
		if s.remote.runtimeOperations == nil {
			s.remote.runtimeOperations = map[string]runtimeRemoteOperation{}
		}
		if len(s.remote.runtimeOperations) >= 128 {
			err = problem(429, "LIMIT", "Wait for existing device requests to finish.")
		} else {
			s.remote.runtimeOperations[operationID] = runtimeRemoteOperation{snapshot, waiter}
		}
		s.remote.mu.Unlock()
	}
	if err == nil && (peer == nil || !peer.send(RemoteEnvelope{Type: "run_operation", OperationID: operationID, Request: request})) {
		err = problem(409, "RELAY_OFFLINE", remoteErrorMessage("RELAY_OFFLINE"))
	}
	changed := s.runtimeChangeChannel()
	s.resources.mu.Unlock()
	s.store.mu.Unlock()
	defer func() {
		s.remote.mu.Lock()
		delete(s.remote.runtimeOperations, operationID)
		s.remote.mu.Unlock()
		if peer != nil {
			peer.send(RemoteEnvelope{Type: "cancel_operation", OperationID: operationID})
		}
	}()
	if err != nil {
		return nil, err
	}
	for {
		var result *RemoteEnvelope
		select {
		case value := <-waiter:
			result = &value
		case <-changed:
		case <-ctx.Done():
			return nil, problem(504, "TIMEOUT", "Device request timed out or was canceled; verify its outcome before retrying.")
		case <-peer.ctx.Done():
			return nil, problem(409, "RELAY_OFFLINE", remoteErrorMessage("RELAY_OFFLINE"))
		}
		s.store.mu.Lock()
		s.resources.mu.Lock()
		err = s.validateRuntimeDeviceLocked(r, id, sessionID, mode, settings, snapshot)
		changed = s.runtimeChangeChannel()
		s.resources.mu.Unlock()
		s.store.mu.Unlock()
		if err != nil {
			return nil, err
		}
		if result != nil {
			if result.ErrorCode != "" {
				return nil, problem(422, result.ErrorCode, remoteErrorMessage(result.ErrorCode))
			}
			if result.ExitCode != nil && *result.ExitCode != 0 {
				return nil, problem(422, "REMOTE_EXIT", "The device command exited unsuccessfully.")
			}
			return result.Result, nil
		}
	}
}

func deviceConnectionFailure(err error) bool {
	var api *apiError
	if !errors.As(err, &api) {
		return false
	}
	switch api.code {
	case "RELAY_OFFLINE", "HOST_KEY_UNKNOWN", "HOST_KEY_CHANGED", "HOST_KEY_UNAVAILABLE", "AUTH_FAILED",
		"TIMEOUT", "CONNECTION_FAILED", "SSH_UNREACHABLE", "SSH_SESSION_FAILED", "SSH_CONNECTION_LOST":
		return true
	default:
		return false
	}
}
