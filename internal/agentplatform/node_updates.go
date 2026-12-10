package agentplatform

import (
	"errors"
	"log/slog"
	"net/http"
)

type nodeBuildReport struct {
	NodeChannel      string `json:"nodeChannel,omitempty"`
	NodeCommit       string `json:"nodeCommit,omitempty"`
	BuildTime        string `json:"buildTime,omitempty"`
	SelfUpdateMode   string `json:"selfUpdateMode,omitempty"`
	SelfUpdate       bool   `json:"selfUpdate,omitempty"`
	SignedSelfUpdate bool   `json:"signedSelfUpdate,omitempty"`
}

func (b nodeBuildReport) valid() bool {
	mode := b.SelfUpdateMode
	return (mode == "" || mode == "binary" || mode == "container" || mode == "disabled") &&
		(b.NodeChannel == "" || label(b.NodeChannel, 32)) && (b.NodeCommit == "" || label(b.NodeCommit, 128)) &&
		(b.BuildTime == "" || label(b.BuildTime, 64))
}

func (b nodeBuildReport) matches(m Machine) bool {
	return b.NodeChannel == m.NodeChannel && b.NodeCommit == m.NodeCommit && b.BuildTime == m.BuildTime &&
		b.SelfUpdateMode == m.SelfUpdateMode && b.SelfUpdate == m.SelfUpdate && b.SignedSelfUpdate == m.SignedSelfUpdate
}

func (b nodeBuildReport) apply(m *Machine) {
	m.NodeChannel, m.NodeCommit, m.BuildTime = b.NodeChannel, b.NodeCommit, b.BuildTime
	m.SelfUpdateMode, m.SelfUpdate, m.SignedSelfUpdate = b.SelfUpdateMode, b.SelfUpdate, b.SignedSelfUpdate
	if m.UpdateStatus == "" {
		m.UpdateStatus = "idle"
	}
}

type nodeUpdateRequest struct {
	Version string `json:"version"`
	Force   bool   `json:"force"`
}

func (in *nodeUpdateRequest) resolve(st *state) error {
	if in.Version == "" {
		in.Version = st.systemSettings().NodeUpdate.TargetVersion
	}
	if !validNodeReleaseVersion(in.Version) {
		return invalid("Select a safe Node release version.")
	}
	return nil
}

func supportsNodeUpdate(m *machineRecord) bool {
	return m.HiddenClusterID == "" && !m.Machine.Revoked && m.Machine.SelfUpdate && m.Machine.SelfUpdateMode == "binary"
}

func nodeUpdateInFlight(m Machine) bool {
	return m.UpdateStatus == "pending" || m.UpdateStatus == "downloading" || m.UpdateStatus == "restarting"
}

func (s *Server) hostedNodeArtifact(version, platform string) (nodeArtifact, error) {
	s.nodeReleaseMu.RLock()
	defer s.nodeReleaseMu.RUnlock()
	file, artifact, err := s.openNodeArtifact(version, platform)
	if err != nil {
		var api *apiError
		if errors.As(err, &api) && api.status == http.StatusNotFound {
			return artifact, problem(409, "NODE_BINARY_MISSING", "No hosted binary for the requested Node version and platform.")
		}
		return artifact, err
	}
	return artifact, file.Close()
}

func (s *Server) queueNodeUpdate(st *state, m *machineRecord, in nodeUpdateRequest) (Command, error) {
	if !supportsNodeUpdate(m) {
		return Command{}, conflict("This machine does not support binary self-update.")
	}
	if nodeUpdateInFlight(m.Machine) {
		return Command{}, conflict("A Node update is already in progress.")
	}
	artifact, err := s.hostedNodeArtifact(in.Version, m.Machine.OS+"/"+m.Machine.Arch)
	if err != nil {
		return Command{}, err
	}
	return s.appendNodeUpdate(st, m, in, artifact)
}

func (s *Server) appendNodeUpdate(st *state, m *machineRecord, in nodeUpdateRequest, artifact nodeArtifact) (Command, error) {
	if len(st.Commands) >= 100000 {
		return Command{}, errStateLimit
	}
	id, err := newID("command_")
	if err != nil {
		return Command{}, err
	}
	payload := map[string]any{
		"version": in.Version, "os": m.Machine.OS, "arch": m.Machine.Arch, "sha256": artifact.SHA256,
		"size": artifact.Size, "requireIdle": st.systemSettings().NodeUpdate.RequireIdle, "force": in.Force,
	}
	if artifact.Signature != "" && m.Machine.SignedSelfUpdate {
		payload["signature"] = artifact.Signature
	}
	command := Command{ID: id, MachineID: m.Machine.ID, Type: "self_update", CreatedAt: s.now().UTC(), Payload: payload}
	st.Commands = append(st.Commands, &commandRecord{Command: command, InstanceID: m.Machine.InstanceID})
	m.Machine.UpdateStatus, m.Machine.UpdateTargetVersion, m.Machine.UpdateError = "pending", in.Version, ""
	return command, nil
}

func (s *Server) updateNode(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input nodeUpdateRequest
	if len(raw) != 0 {
		if err := decodeBody(raw, &input); err != nil {
			return 0, nil, err
		}
	}
	if err := input.resolve(st); err != nil {
		return 0, nil, err
	}
	m := st.Machines[r.PathValue("id")]
	if m == nil {
		return 0, nil, missing()
	}
	command, err := s.queueNodeUpdate(st, m, input)
	if err != nil {
		return 0, nil, err
	}
	return http.StatusAccepted, map[string]any{
		"ok": true, "machine": s.publicMachine(st, actor(r).UserID, m.Machine),
		"commandId": command.ID, "version": input.Version,
	}, nil
}

func (s *Server) updateNodes(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input struct {
		nodeUpdateRequest
		MachineIDs []string `json:"machineIds"`
	}
	if len(raw) != 0 {
		if err := decodeBody(raw, &input); err != nil {
			return 0, nil, err
		}
	}
	if err := input.resolve(st); err != nil {
		return 0, nil, err
	}
	ids := input.MachineIDs
	if ids == nil {
		ids = []string{}
		for _, id := range sortedKeys(st.Machines) {
			m := st.Machines[id]
			if supportsNodeUpdate(m) && s.machineAvailable(st, m.Machine) && m.Machine.Version != input.Version {
				ids = append(ids, id)
			}
		}
	}
	seen := map[string]bool{}
	for _, id := range ids {
		if !safeID(id) || seen[id] {
			return 0, nil, invalid("machineIds must contain unique safe IDs.")
		}
		seen[id] = true
	}
	type update struct {
		MachineID string `json:"machineId"`
		Status    string `json:"status"`
		CommandID string `json:"commandId,omitempty"`
		Error     string `json:"error,omitempty"`
		Reason    string `json:"reason,omitempty"`
	}
	results := make([]update, 0, len(ids))
	queued := []string{}
	skipped, failed := []update{}, []update{}
	for _, id := range ids {
		result := update{MachineID: id, Status: "failed"}
		m := st.Machines[id]
		switch {
		case m == nil:
			result.Error = missing().Error()
		case supportsNodeUpdate(m) && nodeUpdateInFlight(m.Machine):
			result.Status, result.Reason = "skipped", "A Node update is already in progress."
			skipped = append(skipped, result)
		default:
			command, err := s.queueNodeUpdate(st, m, input.nodeUpdateRequest)
			if err == nil {
				result.Status, result.CommandID = "pending", command.ID
				queued = append(queued, id)
			} else {
				var api *apiError
				if !errors.As(err, &api) {
					return 0, nil, err
				}
				result.Error = api.message
			}
		}
		if result.Status == "failed" {
			failed = append(failed, result)
		}
		results = append(results, result)
	}
	return http.StatusAccepted, map[string]any{
		"targetVersion": input.Version, "queued": queued, "skipped": skipped, "failed": failed, "results": results,
	}, nil
}

func (s *Server) autoNodeUpdate(st *state, m *machineRecord, input report) (nodeArtifact, bool) {
	settings := st.systemSettings().NodeUpdate
	target := settings.TargetVersion
	if settings.RolloutMode != "auto_when_idle" || target == "" || target == input.Version || !supportsNodeUpdate(m) ||
		nodeUpdateInFlight(m.Machine) || m.FailedNodeUpdates[target] || len(st.Commands) >= 100000 || s.scriptActiveSlots(m.Machine.ID) != 0 {
		return nodeArtifact{}, false
	}
	for _, id := range input.ActiveSessionIDs {
		if st.Sessions[id].Session.Status != "idle" {
			return nodeArtifact{}, false
		}
	}
	for _, command := range st.Commands {
		if command.Command.MachineID == m.Machine.ID && !command.Retired && command.Result == nil &&
			(command.Command.Type == "open" || command.Command.Type == "message") {
			return nodeArtifact{}, false
		}
	}
	artifact, err := s.hostedNodeArtifact(target, input.OS+"/"+input.Arch)
	if err != nil {
		var api *apiError
		if !errors.As(err, &api) || api.code != "NODE_BINARY_MISSING" {
			slog.Error("read automatic Node update artifact", "error", err)
		}
		return nodeArtifact{}, false
	}
	return artifact, true
}

func failNodeUpdate(m *machineRecord, message string) {
	m.Machine.UpdateStatus, m.Machine.UpdateError = "failed", message
	if m.FailedNodeUpdates == nil {
		m.FailedNodeUpdates = map[string]bool{}
	}
	m.FailedNodeUpdates[m.Machine.UpdateTargetVersion] = true
}

func reconcileNodeUpdate(m *machineRecord, input report) {
	if nodeUpdateInFlight(m.Machine) && input.InstanceID != m.Machine.InstanceID {
		if input.Version == m.Machine.UpdateTargetVersion {
			delete(m.FailedNodeUpdates, input.Version)
			m.Machine.UpdateStatus, m.Machine.UpdateTargetVersion, m.Machine.UpdateError = "idle", "", ""
		} else {
			failNodeUpdate(m, "Node restarted without reporting the requested version.")
		}
	}
	if m.Machine.UpdateStatus == "failed" && input.Version != m.Machine.Version && input.Version == m.Machine.UpdateTargetVersion {
		delete(m.FailedNodeUpdates, input.Version)
		m.Machine.UpdateStatus, m.Machine.UpdateTargetVersion, m.Machine.UpdateError = "idle", "", ""
	}
}
