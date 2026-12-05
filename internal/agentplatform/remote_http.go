package agentplatform

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

type remoteExecutionInput struct {
	ExpectedDeviceVersion   int    `json:"expectedDeviceVersion"`
	ExpectedSettingsVersion *int64 `json:"expectedSettingsVersion"`
	ExecutorMachineID       string `json:"executorMachineId"`
	ExpectedInstanceID      string `json:"expectedInstanceId"`
}
type remoteSessionInput struct {
	remoteExecutionInput
	Kind    string            `json:"kind"`
	Cols    int               `json:"cols,omitempty"`
	Rows    int               `json:"rows,omitempty"`
	Target  *RemotePodTarget  `json:"target,omitempty"`
	Command []string          `json:"command,omitempty"`
	Logs    *RemoteLogOptions `json:"logs,omitempty"`
}
type remoteQueryInput struct {
	remoteExecutionInput
	Kind          string                `json:"kind"`
	Namespace     string                `json:"namespace,omitempty"`
	Target        *RemoteWorkloadTarget `json:"target,omitempty"`
	Limit         int                   `json:"limit,omitempty"`
	ContinueToken string                `json:"continueToken,omitempty"`
}
type remoteActionInput struct {
	remoteExecutionInput
	Action             string                `json:"action"`
	Target             *RemoteWorkloadTarget `json:"target"`
	Replicas           *int32                `json:"replicas,omitempty"`
	ConfirmScaleToZero bool                  `json:"confirmScaleToZero,omitempty"`
}

func (s *Server) remoteRoutes() {
	for _, pattern := range []string{
		"GET /api/v1/device-resources/{id}/remote-settings", "POST /api/v1/device-resources/{id}/remote-settings", "POST /api/v1/device-resources/{id}/ssh-trust",
		"POST /api/v1/device-resources/{id}/remote-sessions", "GET /api/v1/remote-sessions", "GET /api/v1/remote-sessions/{id}", "POST /api/v1/remote-sessions/{id}/attach", "POST /api/v1/remote-sessions/{id}/close", "POST /api/v1/remote-sessions/{id}/delete",
		"POST /api/v1/device-resources/{id}/kubernetes/query", "POST /api/v1/device-resources/{id}/kubernetes/actions", "GET /api/v1/remote-operations/{id}",
	} {
		s.mux.HandleFunc(pattern, s.remoteHTTP)
	}
	s.mux.HandleFunc("GET /api/v1/machines/{id}/remote-relay", s.remoteRelayHTTP)
	s.mux.HandleFunc("GET /api/v1/remote-sessions/{id}/stream", s.remoteBrowserHTTP)
}
func (s *Server) remoteTransport(r *http.Request) error {
	if r.TLS != nil {
		return nil
	}
	host := r.Host
	if parsed, err := url.Parse("http://" + host); err == nil {
		host = parsed.Hostname()
	}
	peer, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || !loopbackHost(peer) || !loopbackHost(host) {
		return problem(400, "HTTPS_REQUIRED", "Remote-resource credentials and streams require HTTPS/WSS outside loopback.")
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		parsed, err := url.Parse(origin)
		if err != nil || parsed.Scheme != "https" && !loopbackHost(parsed.Hostname()) {
			return problem(400, "HTTPS_REQUIRED", "Remote-resource browser transport requires HTTPS outside loopback.")
		}
	}
	return nil
}
func (s *Server) remotePrincipalLocked(r *http.Request) (principal, error) {
	p, err := s.authenticate(&s.store.state, r)
	if err != nil {
		return p, err
	}
	if p.Legacy || p.CookieToken == "" {
		return p, problem(403, "ACCOUNT_REQUIRED", "Remote resources require a personal account sign-in.")
	}
	if r.Method == "POST" && r.Header.Get("X-AIBuilder-Request") != "1" {
		return p, problem(403, "BROWSER_HEADER_REQUIRED", "Send X-AIBuilder-Request: 1.")
	}
	return p, nil
}

// Callers hold store.mu then resources.mu. All target networking runs elsewhere.
func (s *Server) remoteDeviceLocked(owner, id string) (personalResource, error) {
	record := s.resources.state.Records[id]
	if !safeID(id) || record.Kind != "device_resource" || record.OwnerID != owner {
		return personalResource{}, missing()
	}
	return record, nil
}
func remoteSettingsFor(st *state, id string) RemoteSettings {
	if st.Remote != nil {
		if value, ok := st.Remote.Settings[id]; ok {
			return value
		}
	}
	return RemoteSettings{DeviceID: id}
}
func (s *Server) remoteSnapshotLocked(owner, id string, input remoteExecutionInput) (remoteSnapshot, RemoteGrant, error) {
	var empty remoteSnapshot
	var grant RemoteGrant
	device, err := s.remoteDeviceLocked(owner, id)
	if err != nil {
		return empty, grant, err
	}
	settings := remoteSettingsFor(&s.store.state, id)
	if input.ExpectedDeviceVersion != device.Version || input.ExpectedSettingsVersion == nil || *input.ExpectedSettingsVersion != settings.Version {
		return empty, grant, problem(409, "RESOURCE_CHANGED", "Reload the connection profile and relay settings.")
	}
	if settings.ExecutorMachineID != "" && settings.ExecutorMachineID != input.ExecutorMachineID {
		return empty, grant, problem(409, "SETTINGS_CHANGED", "Use the configured executor Node or explicitly change relay settings.")
	}
	machine := s.store.state.Machines[input.ExecutorMachineID]
	if machine == nil || machine.Machine.OwnerID != owner {
		return empty, grant, missing()
	}
	if !safeID(input.ExpectedInstanceID) || machine.Machine.InstanceID != input.ExpectedInstanceID {
		return empty, grant, problem(409, "INSTANCE_CHANGED", "The executor Node restarted; reload its current instance.")
	}
	if !machineOnline(machine.Machine, s.now()) || !s.remote.connected(input.ExecutorMachineID, input.ExpectedInstanceID) {
		return empty, grant, problem(409, "RELAY_OFFLINE", remoteErrorMessage("RELAY_OFFLINE"))
	}
	credential := s.resources.state.Records[device.Connection.CredentialID]
	if credential.Kind != "credential" || credential.OwnerID != owner {
		return empty, grant, problem(400, "INVALID_CREDENTIAL", "Select a private connection credential before opening a remote resource.")
	}
	if device.Connection.Type == "ssh" && credential.CredentialType != "password" && credential.CredentialType != "ssh_key" || device.Connection.Type == "kubernetes" && credential.CredentialType != "kubeconfig" && credential.CredentialType != "api_key" || device.Connection.Type == "http" && credential.CredentialType != "api_key" && credential.CredentialType != "password" || device.Connection.Type != "ssh" && device.Connection.Type != "kubernetes" && device.Connection.Type != "http" {
		return empty, grant, problem(400, "UNSUPPORTED_DEVICE", "Use a credential matching the SSH, Kubernetes or HTTP connection type.")
	}
	content, err := s.readInventoryContent(credential)
	if err != nil {
		return empty, grant, err
	}
	grant = RemoteGrant{Endpoint: device.Connection.Endpoint, Username: device.Connection.Username, Context: device.Connection.Context, Credential: RemoteCredential{Type: credential.CredentialType, Secret: content.Secret}, SSHHostKeyFingerprint: settings.SSHHostKeyFingerprint}
	if grant.Username == "" {
		grant.Username = credential.Username
	}
	return remoteSnapshot{RelayGeneration: s.remote.generation(input.ExecutorMachineID, input.ExpectedInstanceID), OwnerID: owner, DeviceID: id, DeviceVersion: device.Version, CredentialID: credential.ID, CredentialVersion: credential.Version, MachineID: input.ExecutorMachineID, InstanceID: input.ExpectedInstanceID}, grant, nil
}
func (s *Server) remoteSnapshotFreshLocked(snapshot remoteSnapshot) bool {
	return s.remoteSnapshotAuthorizedLocked(snapshot) && snapshot.RelayGeneration != "" && s.remote.generation(snapshot.MachineID, snapshot.InstanceID) == snapshot.RelayGeneration
}
func (s *Server) remoteSnapshotAuthorizedLocked(snapshot remoteSnapshot) bool {
	device := s.resources.state.Records[snapshot.DeviceID]
	credential := s.resources.state.Records[snapshot.CredentialID]
	machine := s.store.state.Machines[snapshot.MachineID]
	return s.store.state.Users[snapshot.OwnerID] != nil && device.Kind == "device_resource" && device.OwnerID == snapshot.OwnerID && device.Version == snapshot.DeviceVersion && device.Connection.CredentialID == snapshot.CredentialID && credential.Kind == "credential" && credential.OwnerID == snapshot.OwnerID && credential.Version == snapshot.CredentialVersion && machine != nil && machine.Machine.OwnerID == snapshot.OwnerID && !machine.Machine.Revoked && machine.Machine.InstanceID == snapshot.InstanceID
}
func (s *Server) remoteCommitLocked(change func(*state) error) error {
	next, err := cloneState(s.store.state)
	if err != nil {
		return err
	}
	if next.Remote == nil {
		next.Remote = &remoteState{Settings: map[string]RemoteSettings{}, Sessions: map[string]*remoteSessionRecord{}, Operations: map[string]*remoteOperationRecord{}}
	}
	if err = change(&next); err != nil {
		return err
	}
	if err = validateRemoteState(next); err != nil {
		return err
	}
	raw, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if len(raw) > 60<<20 {
		return errStateLimit
	}
	return s.store.save(next, raw)
}
func (s *Server) remoteHTTP(w http.ResponseWriter, r *http.Request) {
	if err := s.remoteTransport(r); err != nil {
		writeError(w, err)
		return
	}
	var raw []byte
	if r.Method == "POST" {
		var err error
		raw, err = io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
		if err != nil {
			writeError(w, problem(413, "BODY_TOO_LARGE", "Remote-resource requests must be at most 64KiB."))
			return
		}
		if !validUUID(r.Header.Get("Idempotency-Key")) {
			writeError(w, invalid("Use a stable UUID Idempotency-Key."))
			return
		}
	}
	s.store.mu.Lock()
	s.resources.mu.Lock()
	var status int
	var response any
	var after func()
	var err error
	p, err := s.remotePrincipalLocked(r)
	if err == nil {
		if len(r.URL.Query()) > 0 && !(r.Method == "GET" && r.URL.Path == "/api/v1/remote-sessions" && len(r.URL.Query()) == 1 && len(r.URL.Query()["deviceId"]) == 1 && safeID(r.URL.Query().Get("deviceId"))) {
			err = invalid("Unsupported remote-resource query.")
		} else {
			status, response, after, err = s.remoteRequestLocked(r, raw, p)
		}
	}
	s.resources.mu.Unlock()
	s.store.mu.Unlock()
	if err != nil {
		writeError(w, err)
		return
	}
	if after != nil {
		after()
	}
	writeJSON(w, status, response)
}
func (s *Server) remoteRequestLocked(r *http.Request, raw []byte, p principal) (int, any, func(), error) {
	id := r.PathValue("id")
	path := r.URL.Path
	devicePath := strings.HasPrefix(path, "/api/v1/device-resources/")
	if devicePath {
		if _, err := s.remoteDeviceLocked(p.UserID, id); err != nil {
			return 0, nil, nil, err
		}
		if r.Method == "POST" && (strings.HasSuffix(path, "/remote-sessions") || strings.Contains(path, "/kubernetes/")) {
			var authority struct {
				ExecutorMachineID string `json:"executorMachineId"`
			}
			if json.Unmarshal(raw, &authority) != nil {
				return 0, nil, nil, invalid("Invalid remote-resource JSON.")
			}
			machine := s.store.state.Machines[authority.ExecutorMachineID]
			device := s.resources.state.Records[id]
			credential := s.resources.state.Records[device.Connection.CredentialID]
			if machine == nil || machine.Machine.OwnerID != p.UserID || credential.Kind != "credential" || credential.OwnerID != p.UserID {
				return 0, nil, nil, missing()
			}
		}
	}
	var session *remoteSessionRecord
	var operation *remoteOperationRecord
	if s.store.state.Remote != nil {
		session = s.store.state.Remote.Sessions[id]
		operation = s.store.state.Remote.Operations[id]
	}
	if strings.HasPrefix(path, "/api/v1/remote-sessions/") && (session == nil || session.Snapshot.OwnerID != p.UserID) {
		return 0, nil, nil, missing()
	}
	deleting := r.Method == "POST" && strings.HasSuffix(path, "/delete")
	if session != nil && session.DeletedAt != nil && !deleting {
		return 0, nil, nil, missing()
	}
	if strings.HasPrefix(path, "/api/v1/remote-operations/") && (operation == nil || operation.Snapshot.OwnerID != p.UserID) {
		return 0, nil, nil, missing()
	}
	if r.Method == "GET" {
		switch {
		case strings.HasSuffix(path, "/remote-settings"):
			return 200, map[string]any{"settings": remoteSettingsFor(&s.store.state, id)}, nil, nil
		case path == "/api/v1/remote-sessions":
			items := []RemoteSession{}
			if s.store.state.Remote != nil {
				for _, rec := range s.store.state.Remote.Sessions {
					if rec.DeletedAt == nil && rec.Snapshot.OwnerID == p.UserID && (r.URL.Query().Get("deviceId") == "" || rec.Session.DeviceID == r.URL.Query().Get("deviceId")) {
						items = append(items, s.remote.publicSession(rec.Session))
					}
				}
			}
			sort.Slice(items, func(i, j int) bool { return items[i].CreatedAt.After(items[j].CreatedAt) })
			return 200, map[string]any{"sessions": items}, nil, nil
		case session != nil:
			return 200, map[string]any{"session": s.remote.publicSession(session.Session)}, nil, nil
		case operation != nil:
			value := s.remote.publicOperation(operation.Operation)
			if value.Status == "pending" && !s.now().Before(operation.ExpiresAt) {
				value.Status = "expired"
				value.ErrorCode = "EXPIRED"
				if remoteMutation(value.Kind) {
					value.Status = "unknown"
					value.ErrorCode = "UNKNOWN_OUTCOME"
				}
				value.Error = remoteErrorMessage(value.ErrorCode)
				s.remote.invalidate()
			}
			return 200, map[string]any{"operation": value}, nil, nil
		}
		return 0, nil, nil, missing()
	}
	attach := strings.HasSuffix(path, "/attach")
	key := p.UserID + ":" + r.Header.Get("Idempotency-Key")
	hash := digest(append([]byte(r.Method+" "+path+"\n"), raw...))
	if !attach {
		if previous, ok := s.store.state.Replays[key]; ok && previous.OwnerID == p.UserID {
			if previous.RequestHash != hash {
				return 0, nil, nil, problem(409, "IDEMPOTENCY_CONFLICT", "This key was used for another request.")
			}
			data, err := s.store.unseal(previous.Response)
			return previous.Status, json.RawMessage(data), nil, err
		}
	}
	if attach {
		var input struct {
			ExpectedEpoch int64 `json:"expectedEpoch"`
		}
		if err := decodeBody(raw, &input); err != nil {
			return 0, nil, nil, err
		}
		if input.ExpectedEpoch != session.Session.Epoch {
			return 0, nil, nil, problem(409, "EPOCH_CHANGED", "远程会话已更新，请重新读取。")
		}
		if !s.remote.attachAllowedLocked(session) {
			return 0, nil, nil, problem(409, "SESSION_UNAVAILABLE", "此远程会话已结束或不可连接。")
		}
		ticket, expires, err := s.remote.issueTicket(p, session.Session)
		if err != nil {
			return 0, nil, nil, err
		}
		return 200, map[string]any{"ticket": ticket, "expiresAt": expires, "epoch": session.Session.Epoch}, nil, nil
	}
	var result any
	var after func()
	status := 200
	err := s.remoteCommitLocked(func(next *state) error {
		switch {
		case strings.HasSuffix(path, "/remote-settings"):
			var input struct {
				ExecutorMachineID     string `json:"executorMachineId"`
				ExpectedVersion       *int64 `json:"expectedVersion"`
				ExpectedDeviceVersion int    `json:"expectedDeviceVersion"`
			}
			if err := decodeBody(raw, &input); err != nil {
				return err
			}
			device := s.resources.state.Records[id]
			settings := remoteSettingsFor(next, id)
			if input.ExpectedVersion == nil || *input.ExpectedVersion != settings.Version || input.ExpectedDeviceVersion != device.Version {
				return problem(409, "RESOURCE_CHANGED", "Reload the connection profile and relay settings.")
			}
			if input.ExecutorMachineID != "" {
				m := next.Machines[input.ExecutorMachineID]
				if m == nil || m.Machine.OwnerID != p.UserID || m.Machine.Revoked {
					return missing()
				}
				if !s.remote.connected(input.ExecutorMachineID, m.Machine.InstanceID) {
					return problem(409, "RELAY_OFFLINE", remoteErrorMessage("RELAY_OFFLINE"))
				}
			}
			if settings.ExecutorMachineID != input.ExecutorMachineID {
				if settings.Version >= maximumMachineMetadataVersion {
					return conflict("Remote settings version cannot be incremented.")
				}
				settings.Version++
				settings.ExecutorMachineID = input.ExecutorMachineID
				next.Remote.Settings[id] = settings
			}
			result = map[string]any{"settings": settings}
		case strings.HasSuffix(path, "/ssh-trust"):
			var input struct {
				ChallengeID             string `json:"challengeId"`
				ExpectedSettingsVersion *int64 `json:"expectedSettingsVersion"`
				ExpectedDeviceVersion   int    `json:"expectedDeviceVersion"`
			}
			if err := decodeBody(raw, &input); err != nil {
				return err
			}
			settings := remoteSettingsFor(next, id)
			challenge, ok := s.remote.challenge(input.ChallengeID)
			if !ok || challenge.snapshot.OwnerID != p.UserID || challenge.snapshot.DeviceID != id || input.ExpectedSettingsVersion == nil || *input.ExpectedSettingsVersion != settings.Version || settings.Version != challenge.settingsVersion || settings.ExecutorMachineID != challenge.settingsExecutor || settings.ExecutorMachineID != "" && settings.ExecutorMachineID != challenge.snapshot.MachineID || input.ExpectedDeviceVersion != challenge.snapshot.DeviceVersion || !s.remoteSnapshotFreshLocked(challenge.snapshot) || !s.now().Before(challenge.value.ExpiresAt) {
				return problem(409, "CHALLENGE_EXPIRED", "Refresh the connection and approve its current observed host key.")
			}
			if settings.Version >= maximumMachineMetadataVersion {
				return conflict("Remote settings version cannot be incremented.")
			}
			settings.Version++
			settings.SSHHostKeyFingerprint = challenge.value.Fingerprint
			next.Remote.Settings[id] = settings
			result = map[string]any{"settings": settings}
			after = func() { s.remote.removeChallenge(input.ChallengeID) }
		case deleting:
			var input struct {
				ExpectedEpoch *int64 `json:"expectedEpoch"`
			}
			if err := decodeBody(raw, &input); err != nil {
				return err
			}
			if input.ExpectedEpoch == nil || *input.ExpectedEpoch < 1 || *input.ExpectedEpoch > maximumMachineMetadataVersion {
				return invalid("expectedEpoch must be a positive JavaScript-safe integer.")
			}
			rec := next.Remote.Sessions[id]
			if *input.ExpectedEpoch != rec.Session.Epoch {
				return problem(409, "EPOCH_CHANGED", "Reload the current remote session.")
			}
			if remoteLive(rec.Session.Status) {
				return problem(409, "SESSION_ACTIVE", "End the remote session before deleting its history.")
			}
			if rec.DeletedAt == nil {
				now := s.now().UTC()
				rec.DeletedAt = &now
			}
			result = map[string]any{"deleted": RemoteSessionDeletion{ID: id, Epoch: rec.Session.Epoch, DeletedAt: *rec.DeletedAt}}
			// Retain a small deletion receipt even after the tombstone
			// expires, so retrying the original open can never create a process.
			if previous, ok := next.Replays[rec.ReplayKey]; ok && previous.OwnerID == p.UserID {
				encoded, err := json.Marshal(map[string]any{"error": map[string]string{"code": "REMOTE_SESSION_DELETED", "message": "This remote session record was deleted; explicitly open a new session."}})
				if err != nil {
					return err
				}
				previous.Response, err = s.store.seal(encoded)
				if err != nil {
					return err
				}
				previous.Status = 410
				next.Replays[rec.ReplayKey] = previous
			}
			after = func() { s.remote.discardDeletedSession(id) }
		case strings.HasSuffix(path, "/close"):
			var input struct {
				ExpectedEpoch int64 `json:"expectedEpoch"`
			}
			if err := decodeBody(raw, &input); err != nil {
				return err
			}
			rec := next.Remote.Sessions[id]
			if input.ExpectedEpoch != rec.Session.Epoch {
				return problem(409, "EPOCH_CHANGED", "Reload the current remote session.")
			}
			if remoteLive(rec.Session.Status) {
				rec.Session.Status = "closed"
				rec.Session.UpdatedAt = s.now().UTC()
			}
			result = map[string]any{"session": rec.Session}
			snapshot := rec.Snapshot
			epoch := rec.Session.Epoch
			after = func() { s.remote.endSession(id, snapshot, epoch, "closed") }
		case strings.HasSuffix(path, "/remote-sessions"):
			var input remoteSessionInput
			if err := decodeBody(raw, &input); err != nil {
				return err
			}
			snapshot, grant, err := s.remoteSnapshotLocked(p.UserID, id, input.remoteExecutionInput)
			if err != nil {
				return err
			}
			open := &RemoteOpen{RemoteGrant: grant, Namespace: s.resources.state.Records[id].Connection.Namespace, Kind: input.Kind, Cols: input.Cols, Rows: input.Rows, Target: input.Target, Command: input.Command, Logs: input.Logs}
			if err = validateRemoteOpen(open); err != nil {
				return err
			}
			if (open.Kind == "ssh") != (s.resources.state.Records[id].Connection.Type == "ssh") {
				return invalid("Session kind must match the connection profile.")
			}
			ownerLive, nodeLive, globalLive := 0, 0, 0
			for _, rec := range next.Remote.Sessions {
				if remoteLive(rec.Session.Status) {
					globalLive++
					if rec.Snapshot.OwnerID == p.UserID {
						ownerLive++
					}
					if rec.Snapshot.MachineID == snapshot.MachineID {
						nodeLive++
					}
				}
			}
			if ownerLive >= remoteMaxSessions || nodeLive >= remoteMaxSessions || globalLive >= 256 || len(next.Remote.Sessions) >= 2048 {
				return problem(429, "REMOTE_SESSION_LIMIT", "Close an existing remote session before opening another.")
			}
			newID, err := newID("remote_")
			if err != nil {
				return err
			}
			now := s.now().UTC()
			device := s.resources.state.Records[id]
			value := RemoteSession{ID: newID, DeviceID: id, DeviceName: device.Name, Kind: open.Kind, ExecutorMachineID: snapshot.MachineID, InstanceID: snapshot.InstanceID, Epoch: 1, Title: remoteSessionTitle(next.Remote, device.Name, id, open.Kind, open.Target), Status: "connecting", CreatedAt: now, UpdatedAt: now, Target: open.Target}
			next.Remote.Sessions[newID] = &remoteSessionRecord{Session: value, Snapshot: snapshot, ReplayKey: key}
			result = map[string]any{"session": value}
			status = 202
			after = func() { s.remote.startSession(value, snapshot, open) }
		case strings.HasSuffix(path, "/kubernetes/query") || strings.HasSuffix(path, "/kubernetes/actions"):
			var execution remoteExecutionInput
			request := &RemoteRequest{}
			if strings.HasSuffix(path, "/actions") {
				var input remoteActionInput
				if err := decodeBody(raw, &input); err != nil {
					return err
				}
				execution = input.remoteExecutionInput
				request.Kind = "action"
				request.Action = input.Action
				request.Target = input.Target
				request.Replicas = input.Replicas
				request.ConfirmScaleToZero = input.ConfirmScaleToZero
			} else {
				var input remoteQueryInput
				if err := decodeBody(raw, &input); err != nil {
					return err
				}
				execution = input.remoteExecutionInput
				request.Kind = input.Kind
				request.Namespace = input.Namespace
				request.Target = input.Target
				request.Limit = input.Limit
				request.ContinueToken = input.ContinueToken
			}
			snapshot, grant, err := s.remoteSnapshotLocked(p.UserID, id, execution)
			if err != nil {
				return err
			}
			if s.resources.state.Records[id].Connection.Type != "kubernetes" {
				return invalid("Kubernetes operations require a Kubernetes connection profile.")
			}
			request.RemoteGrant = grant
			if err = validateRemoteRequest(request); err != nil {
				return err
			}
			pending := 0
			for _, rec := range next.Remote.Operations {
				if rec.Operation.Status == "pending" && (rec.Snapshot.OwnerID == p.UserID || rec.Snapshot.MachineID == snapshot.MachineID) {
					pending++
				}
			}
			if pending >= 8 || len(next.Remote.Operations) >= 512 {
				return problem(429, "REMOTE_OPERATION_LIMIT", "Wait for pending remote operations before starting another.")
			}
			newID, err := newID("remoteop_")
			if err != nil {
				return err
			}
			now := s.now().UTC()
			kind := request.Kind
			if kind == "action" {
				kind = request.Action
			}
			if kind == "restart" {
				request.RestartAt = now.Format(time.RFC3339Nano)
			}
			value := RemoteOperation{ID: newID, DeviceID: id, Kind: kind, Status: "pending", CreatedAt: now, UpdatedAt: now}
			next.Remote.Operations[newID] = &remoteOperationRecord{Operation: value, Snapshot: snapshot, ExpiresAt: now.Add(45 * time.Second), Target: request.Target, Replicas: request.Replicas, Namespace: request.Namespace, ReplayKey: key}
			result = map[string]any{"operation": value}
			status = 202
			after = func() { s.remote.runOperation(value, snapshot, request) }
		default:
			return missing()
		}
		if len(next.Replays) >= 100000 {
			return errStateLimit
		}
		encoded, err := json.Marshal(result)
		if err != nil {
			return err
		}
		sealed, err := s.store.seal(encoded)
		if err != nil {
			return err
		}
		next.Replays[key] = replay{OwnerID: p.UserID, RequestHash: hash, Status: status, Response: sealed}
		return nil
	})
	return status, result, after, err
}
func remoteSessionTitle(data *remoteState, name, deviceID, kind string, target *RemotePodTarget) string {
	description := "终端"
	if kind == "kubernetes_logs" {
		description = "日志"
	}
	if target != nil {
		container := []rune(target.Container)
		if len(container) > 64 {
			container = append(container[:64], '…')
		}
		description = string(container) + " · " + description
	}
	base := name + " · " + description + " "
	used := map[string]bool{}
	for _, rec := range data.Sessions {
		if rec.DeletedAt == nil && rec.Session.DeviceID == deviceID && rec.Session.Kind == kind {
			used[rec.Session.Title] = true
		}
	}
	for number := 1; number <= 2049; number++ {
		title := base + strconv.Itoa(number)
		if !used[title] {
			return title
		}
	}
	return base + "新建"
}
