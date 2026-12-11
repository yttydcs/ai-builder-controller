package agentplatform

import (
	"cmp"
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type residentDeviceBinding struct {
	DeviceID string    `json:"deviceId"`
	Mode     string    `json:"mode"`
	AddedAt  time.Time `json:"addedAt"`
	OwnerID  string    `json:"authorizedBy,omitempty"`
}

type ResidentAgentRecord struct {
	ID                 string                  `json:"id"`
	Scope              string                  `json:"scope"`
	ProjectID          string                  `json:"projectId"`
	OwnerID            string                  `json:"ownerId"`
	ParentAgentID      string                  `json:"parentAgentId"`
	Name               string                  `json:"name"`
	Description        string                  `json:"description"`
	RoleKind           string                  `json:"roleKind"`
	Instructions       string                  `json:"instructions"`
	Enabled            bool                    `json:"enabled"`
	SortOrder          int                     `json:"sortOrder"`
	MachineID          string                  `json:"machineId"`
	Cwd                string                  `json:"cwd"`
	HarnessID          string                  `json:"harnessId"`
	ModelID            string                  `json:"modelId"`
	ConfigOptions      map[string]string       `json:"configOptions"`
	DefaultWorktree    bool                    `json:"defaultWorktree"`
	BoundDevices       []residentDeviceBinding `json:"boundDevices"`
	Mode               *DutyMode               `json:"mode,omitempty"`
	ModeVersion        int64                   `json:"modeVersion,omitempty"`
	AutoErrorRollovers []time.Time             `json:"autoErrorRollovers,omitempty"`
	Epoch              int64                   `json:"epoch"`
	ActiveSessionID    string                  `json:"activeSessionId"`
	CreatedAt          time.Time               `json:"createdAt"`
	UpdatedAt          time.Time               `json:"updatedAt"`
}

type residentAgentView struct {
	ResidentAgentRecord
	ActiveSessionStatus   string      `json:"activeSessionStatus"`
	QueuedInboxCount      int         `json:"queuedInboxCount"`
	OpenCaseCount         int         `json:"openCaseCount"`
	WaitingHumanCaseCount int         `json:"waitingHumanCaseCount"`
	AutoErrorRollovers    []time.Time `json:"-"`
	CircuitBroken         bool        `json:"circuitBroken"`
}

func residentView(st *state, a *ResidentAgentRecord, r *http.Request) residentAgentView {
	view := residentAgentView{ResidentAgentRecord: *a}
	if counts, ok := r.Context().Value(residentCountsKey{}).(map[string]residentCaseCounts); ok {
		view.OpenCaseCount, view.WaitingHumanCaseCount = counts[a.ID].open, counts[a.ID].waiting
	}
	if rec := st.Sessions[a.ActiveSessionID]; rec != nil && rec.Session.ArchivedAt == nil {
		view.ActiveSessionStatus = rec.Session.Status
		if rec.Hibernated && rec.Session.Status == "idle" {
			view.ActiveSessionStatus = "hibernated"
		}
		view.QueuedInboxCount, view.CircuitBroken = len(rec.Inbox), rec.CircuitBroken
	}
	return view
}

type residentAgentSettings struct {
	Mode            json.RawMessage    `json:"mode"`
	ParentAgentID   *string            `json:"parentAgentId"`
	Name            *string            `json:"name"`
	Description     *string            `json:"description"`
	RoleKind        *string            `json:"roleKind"`
	Instructions    *string            `json:"instructions"`
	Enabled         *bool              `json:"enabled"`
	SortOrder       *int               `json:"sortOrder"`
	MachineID       *string            `json:"machineId"`
	Cwd             *string            `json:"cwd"`
	HarnessID       *string            `json:"harnessId"`
	ModelID         *string            `json:"modelId"`
	ConfigOptions   *map[string]string `json:"configOptions"`
	DefaultWorktree *bool              `json:"defaultWorktree"`
	BoundDevices    *[]struct {
		DeviceID string `json:"deviceId"`
		Mode     string `json:"mode"`
	} `json:"boundDevices"`
}

func (s *Server) residentAgentRoutes() {
	s.route("GET /api/v1/resident-agents", "admin", false, s.listResidentAgents)
	s.route("POST /api/v1/resident-agents", "admin", true, s.createResidentAgent)
	s.route("PATCH /api/v1/resident-agents/{id}", "admin", true, s.updateResidentAgent)
	s.route("POST /api/v1/resident-agents/{id}/ensure-session", "admin", true, s.ensureResidentAgent)
	s.route("POST /api/v1/resident-agents/{id}/rollover", "admin", true, s.rolloverResidentAgent)
	s.route("POST /api/v1/resident-agents/{id}/delete", "admin", true, s.deleteResidentAgent)
}

func siteAdminRequired() error {
	return problem(403, "SITE_ADMIN_REQUIRED", "Only site administrators can access system scope.")
}

func residentAccess(st *state, a *ResidentAgentRecord, user string, manage bool) error {
	if a == nil {
		return missing()
	}
	switch a.Scope {
	case "system":
		if !isSiteAdmin(st, user) {
			return siteAdminRequired()
		}
	case "project":
		role := projectRole(st, user, a.ProjectID)
		if role == "" {
			return missing()
		}
		if manage && !manageable(role) {
			return problem(403, "PROJECT_READ_ONLY", "Only project owners and admins can manage resident agents.")
		}
	case "personal":
		if user != a.OwnerID {
			return missing()
		}
	default:
		return invalid("Invalid resident agent scope.")
	}
	return nil
}

func compareResidentAgents(a, b *ResidentAgentRecord) int {
	return cmp.Or(cmp.Compare(a.SortOrder, b.SortOrder), a.CreatedAt.Compare(b.CreatedAt), cmp.Compare(a.ID, b.ID))
}

func (s *Server) listResidentAgents(st *state, r *http.Request, _ []byte) (int, any, error) {
	scope, project, user := r.URL.Query().Get("scope"), r.URL.Query().Get("projectId"), actor(r).UserID
	if scope == "system" && !isSiteAdmin(st, user) {
		return 0, nil, siteAdminRequired()
	}
	if scope != "" || project != "" {
		if project != "" || scope != "project" {
			var err error
			scope, err = messageScope(scope, project)
			if err != nil {
				return 0, nil, err
			}
		}
		if project != "" && projectRole(st, user, project) == "" {
			return 0, nil, missing()
		}
	}
	agents := []*ResidentAgentRecord{}
	for _, a := range st.ResidentAgents {
		if (scope == "" || scope == a.Scope) && (project == "" || project == a.ProjectID) && residentAccess(st, a, user, false) == nil {
			agents = append(agents, a)
		}
	}
	slices.SortFunc(agents, compareResidentAgents)
	views := make([]residentAgentView, 0, len(agents))
	for _, a := range agents {
		views = append(views, residentView(st, a, r))
	}
	return 200, map[string]any{"agents": views}, nil
}

func sameResidentScope(a, b *ResidentAgentRecord) bool {
	return a.Scope == b.Scope && a.ProjectID == b.ProjectID && (a.Scope != "personal" || a.OwnerID == b.OwnerID)
}

func validateResidentTree(st *state, candidate *ResidentAgentRecord) error {
	children := map[string][]*ResidentAgentRecord{}
	for _, a := range st.ResidentAgents {
		if a.ID != candidate.ID && sameResidentScope(a, candidate) && a.ParentAgentID != "" {
			children[a.ParentAgentID] = append(children[a.ParentAgentID], a)
		}
	}
	depth := 1
	for id := candidate.ParentAgentID; id != ""; depth++ {
		parent := st.ResidentAgents[id]
		if id == candidate.ID {
			return invalid("Moving this resident agent would create a cycle.")
		}
		if parent == nil || !sameResidentScope(candidate, parent) {
			return invalid("parentAgentId must identify a resident agent in the same scope.")
		}
		if depth >= 4 {
			return invalid("Resident agent trees support at most four levels.")
		}
		id = parent.ParentAgentID
	}
	var fits func(string, int) bool
	fits = func(id string, level int) bool {
		if level > 4 {
			return false
		}
		for _, child := range children[id] {
			if !fits(child.ID, level+1) {
				return false
			}
		}
		return true
	}
	if !fits(candidate.ID, depth) {
		return invalid("Moving this subtree would exceed four levels.")
	}
	return nil
}

func setResidentSetting[T any](dst *T, value *T) {
	if value != nil {
		*dst = *value
	}
}

func residentBindingAuthority(st *state, a *ResidentAgentRecord, owner string) bool {
	switch a.Scope {
	case "project":
		return manageable(projectRole(st, owner, a.ProjectID))
	case "system":
		return isSiteAdmin(st, owner)
	default:
		return a.OwnerID == owner
	}
}

func (s *Server) configureResidentAgent(st *state, a *ResidentAgentRecord, user string, in residentAgentSettings) error {
	setResidentSetting(&a.ParentAgentID, in.ParentAgentID)
	setResidentSetting(&a.Name, in.Name)
	setResidentSetting(&a.Description, in.Description)
	setResidentSetting(&a.RoleKind, in.RoleKind)
	setResidentSetting(&a.Instructions, in.Instructions)
	setResidentSetting(&a.Enabled, in.Enabled)
	setResidentSetting(&a.SortOrder, in.SortOrder)
	setResidentSetting(&a.MachineID, in.MachineID)
	setResidentSetting(&a.Cwd, in.Cwd)
	setResidentSetting(&a.HarnessID, in.HarnessID)
	setResidentSetting(&a.ModelID, in.ModelID)
	setResidentSetting(&a.ConfigOptions, in.ConfigOptions)
	setResidentSetting(&a.DefaultWorktree, in.DefaultWorktree)
	a.Name = strings.TrimSpace(a.Name)
	if !label(a.Name, 256) || !bounded(a.Description, 4000) || !bounded(a.Instructions, 16000) {
		return invalid("Provide a resident agent name and bounded description and instructions.")
	}
	if a.RoleKind != "router" && a.RoleKind != "specialist" && a.RoleKind != "healer" {
		return invalid("roleKind must be router, specialist or healer.")
	}
	if a.SortOrder < -1000000 || a.SortOrder > 1000000 {
		return invalid("sortOrder must be between -1000000 and 1000000.")
	}
	if err := validateConfigSelection(a.ConfigOptions); err != nil {
		return invalid(err.Error())
	}
	if a.ConfigOptions == nil {
		a.ConfigOptions = map[string]string{}
	}
	if a.HarnessID != "" && !safeID(a.HarnessID) || a.ModelID != "" && !label(a.ModelID, 256) || !bounded(a.Cwd, 4096) {
		return invalid("Invalid resident agent harness, model or directory.")
	}
	if a.MachineID != "" && (in.MachineID != nil || in.Cwd != nil) {
		m := st.Machines[a.MachineID]
		if m == nil || m.Machine.Revoked {
			return missing()
		}
		if a.Cwd != "" {
			if err := s.executionScope(st, a.OwnerID, a.MachineID, a.ProjectID, a.Cwd, true); err != nil {
				return err
			}
		} else if !canReadMachine(st, a.OwnerID, a.MachineID) {
			return missing()
		}
	}
	if in.BoundDevices != nil {
		s.resources.mu.Lock()
		defer s.resources.mu.Unlock()
		seen := map[string]bool{}
		bindings := make([]residentDeviceBinding, 0, len(*in.BoundDevices))
		for _, b := range *in.BoundDevices {
			d := s.resources.state.Records[b.DeviceID]
			if d.Kind != "device_resource" || d.Connection == nil || d.OwnerID != user {
				return invalid("Each bound device must belong to the authorizing account.")
			}
			if seen[b.DeviceID] || b.Mode != "read_only" && b.Mode != "ask" && b.Mode != "allow" {
				return invalid("Use unique device IDs and a mode of read_only, ask or allow.")
			}
			seen[b.DeviceID] = true
			added := s.now().UTC()
			for _, old := range a.BoundDevices {
				if old.DeviceID == b.DeviceID && old.OwnerID == user {
					added = old.AddedAt
				}
			}
			bindings = append(bindings, residentDeviceBinding{DeviceID: b.DeviceID, Mode: b.Mode, AddedAt: added, OwnerID: user})
		}
		a.BoundDevices = bindings
	}
	if in.Mode != nil {
		if string(in.Mode) == "null" && a.Mode == nil && a.ModeVersion == 0 {
			return validateResidentTree(st, a)
		}
		if s.messages == nil {
			return caseStoreUnconfigured()
		}
		var mode *DutyMode
		if string(in.Mode) != "null" {
			mode = &DutyMode{}
			if err := decodeBody(in.Mode, mode); err != nil {
				return err
			}
			if err := mode.normalize(a.Scope, a.ProjectID); err != nil {
				return err
			}
		}
		a.Mode = mode
		a.ModeVersion++
	}
	return validateResidentTree(st, a)
}

func (s *Server) createResidentAgent(st *state, r *http.Request, raw []byte) (int, any, error) {
	var in struct {
		residentAgentSettings
		Scope       string `json:"scope"`
		ProjectID   string `json:"projectId"`
		OpenSession bool   `json:"openSession"`
	}
	if err := decodeBody(raw, &in); err != nil {
		return 0, nil, err
	}
	scope, err := messageScope(in.Scope, in.ProjectID)
	if err != nil {
		return 0, nil, err
	}
	id, err := newID("agt_")
	if err != nil {
		return 0, nil, err
	}
	now := s.now().UTC()
	a := &ResidentAgentRecord{ID: id, Scope: scope, ProjectID: in.ProjectID, OwnerID: actor(r).UserID,
		Enabled: true, RoleKind: "specialist", BoundDevices: []residentDeviceBinding{}, CreatedAt: now, UpdatedAt: now}
	if err := residentAccess(st, a, a.OwnerID, true); err != nil {
		return 0, nil, err
	}
	if err := s.configureResidentAgent(st, a, a.OwnerID, in.residentAgentSettings); err != nil {
		return 0, nil, err
	}
	if st.ResidentAgents == nil {
		st.ResidentAgents = make(map[string]*ResidentAgentRecord)
	}
	st.ResidentAgents[id] = a
	response := map[string]any{}
	if in.OpenSession {
		rec, err := s.ensureResidentSession(st, a)
		if err != nil {
			return 0, nil, err
		}
		response["session"] = s.sessionReadView(rec)
	}
	s.syncResidentProject(st, a.ProjectID)
	s.queueDutyMode(st, a, a.OwnerID)
	response["agent"] = residentView(st, a, r)
	return 201, response, nil
}

func (s *Server) updateResidentAgent(st *state, r *http.Request, raw []byte) (int, any, error) {
	a := st.ResidentAgents[r.PathValue("id")]
	user := actor(r).UserID
	if err := residentAccess(st, a, user, true); err != nil {
		return 0, nil, err
	}
	var in residentAgentSettings
	if err := decodeBody(raw, &in); err != nil {
		return 0, nil, err
	}
	oldName, oldEnabled := a.Name, a.Enabled
	if err := s.configureResidentAgent(st, a, user, in); err != nil {
		return 0, nil, err
	}
	if rec := st.Sessions[a.ActiveSessionID]; rec != nil {
		rec.ResidentRoleKind = a.RoleKind
		if rec.Session.ArchivedAt == nil && rec.Session.Title == oldName && oldName != a.Name {
			rec.Session.Title, rec.Session.UpdatedAt = a.Name, s.now().UTC()
		}
	}
	if in.Mode != nil || oldName != a.Name || oldEnabled != a.Enabled {
		s.queueDutyMode(st, a, user)
	}
	a.UpdatedAt = s.now().UTC()
	s.syncResidentProject(st, a.ProjectID)
	return 200, map[string]any{"agent": residentView(st, a, r)}, nil
}

func (s *Server) syncResidentProject(st *state, projectID string) {
	p := st.Projects[projectID]
	if p == nil {
		return
	}
	var first *ResidentAgentRecord
	for _, a := range st.ResidentAgents {
		if a.ProjectID == projectID && a.ParentAgentID == "" && (first == nil || compareResidentAgents(a, first) < 0) {
			first = a
		}
	}
	id := ""
	if first != nil {
		id = first.ActiveSessionID
	}
	if id == "" && p.Project.SuperAgentSessionID != "" {
		if current := st.Sessions[p.Project.SuperAgentSessionID]; current != nil && current.Session.ResidentAgentID == "" {
			return
		}
	}
	if p.Project.SuperAgentSessionID != id {
		p.Project.SuperAgentSessionID = id
		p.Project.UpdatedAt = s.now().UTC()
	}
}

func (s *Server) ensureResidentAgent(st *state, r *http.Request, raw []byte) (int, any, error) {
	a := st.ResidentAgents[r.PathValue("id")]
	if err := residentAccess(st, a, actor(r).UserID, false); err != nil {
		return 0, nil, err
	}
	if len(raw) != 0 {
		if err := decodeBody(raw, &struct{}{}); err != nil {
			return 0, nil, err
		}
	}
	rec, err := s.ensureResidentSession(st, a)
	if err != nil {
		return 0, nil, err
	}
	return 200, map[string]any{"agent": residentView(st, a, r), "session": s.sessionReadView(rec)}, nil
}

type residentOpenKey struct{}

type residentOpenSeed struct {
	agent       *ResidentAgentRecord
	root        string
	hop         int
	scopes      *[]string
	autoApprove *bool
}

func (s *Server) ensureResidentSession(st *state, a *ResidentAgentRecord) (*sessionRecord, error) {
	return s.ensureResidentSessionWithCause(st, a, "", 0, nil)
}

func (s *Server) ensureResidentSessionWithCause(st *state, a *ResidentAgentRecord, root string, hop int, scopes *[]string) (*sessionRecord, error) {
	seed := &residentOpenSeed{agent: a, root: root, hop: hop, scopes: scopes}
	if rec := st.Sessions[a.ActiveSessionID]; rec != nil && rec.Session.ArchivedAt == nil {
		if rec.Session.Status == "error" || rec.WorktreeCleaned {
			return s.recoverResidentSession(st, a, rec, seed)
		}
		return rec, nil
	}
	return s.openResidentSessionWithSeed(st, a, seed)
}

func (s *Server) openResidentSession(st *state, a *ResidentAgentRecord) (*sessionRecord, error) {
	return s.openResidentSessionWithSeed(st, a, &residentOpenSeed{agent: a})
}

func (s *Server) openResidentSessionWithSeed(st *state, a *ResidentAgentRecord, seed *residentOpenSeed) (*sessionRecord, error) {
	if err := residentAccess(st, a, a.OwnerID, true); err != nil {
		return nil, err
	}
	request, _ := http.NewRequest("POST", "/api/v1/resident-agents", nil)
	if seed != nil {
		request = request.WithContext(context.WithValue(request.Context(), residentOpenKey{}, seed))
	}
	withActor(request, principal{UserID: a.OwnerID})
	machine, cwd, harness := a.MachineID, a.Cwd, a.HarnessID
	if machine == "" || cwd == "" || harness == "" {
		preferred := ""
		if p := st.Projects[a.ProjectID]; p != nil {
			preferred = p.Project.DefaultMachineID
			if harness == "" {
				harness = p.Project.DefaultHarnessID
			}
		}
		targets := s.runtimeTargets(st, request, a.ProjectID)
		slices.SortStableFunc(targets, func(x, y runtimeTarget) int {
			if x.MachineID == y.MachineID {
				return 0
			}
			if x.MachineID == preferred {
				return -1
			}
			if y.MachineID == preferred {
				return 1
			}
			return 0
		})
		targetSelected := false
		for _, target := range targets {
			if machine != "" && target.MachineID != machine {
				continue
			}
			for _, h := range target.Harnesses {
				if h.Available && h.Capabilities.Prompt && (harness == "" || h.ID == harness) {
					machine, harness = target.MachineID, h.ID
					targetSelected = true
					if cwd == "" {
						cwd = target.Cwd
					}
					break
				}
			}
			if targetSelected {
				break
			}
		}
	}
	if machine == "" || cwd == "" || harness == "" {
		return nil, problem(422, "RESIDENT_TARGET_UNAVAILABLE", "Configure a machine, workspace and available Harness for this resident agent.")
	}
	if err := s.executionScope(st, a.OwnerID, machine, a.ProjectID, cwd, true); err != nil {
		return nil, err
	}
	autoApprove := false
	if a.Scope == "project" {
		if p := st.Projects[a.ProjectID]; p != nil {
			autoApprove = p.Project.DefaultAutoApprove
		}
	}
	if seed != nil && seed.autoApprove != nil {
		autoApprove = *seed.autoApprove
	}
	input, err := json.Marshal(map[string]any{"machineId": machine, "projectId": a.ProjectID, "cwd": cwd,
		"harnessId": harness, "modelId": a.ModelID, "title": a.Name, "configOptions": a.ConfigOptions,
		"worktree": a.DefaultWorktree, "autoApprove": autoApprove})
	if err != nil {
		return nil, err
	}
	_, response, err := s.openSession(st, request, input)
	if err != nil {
		return nil, err
	}
	record := st.Sessions[response.(Session).ID]
	a.Epoch++
	a.ActiveSessionID, a.UpdatedAt = record.Session.ID, s.now().UTC()
	record.Session.Role, record.Session.ResidentAgentID, record.Session.ResidentEpoch = "superagent", a.ID, a.Epoch
	record.ResidentRoleKind = a.RoleKind
	if a.Scope == "system" {
		record.Session.ResidentScope = "system"
	}
	s.syncResidentProject(st, a.ProjectID)
	return record, nil
}

func (s *Server) archiveResidentSession(st *state, rec *sessionRecord) error {
	if rec.Session.ArchivedAt == nil {
		for _, command := range st.Commands {
			if command.Command.SessionID == rec.Session.ID && command.Result == nil &&
				(command.Command.Type == "open" || command.Command.Type == "message") {
				// Commands in a prior poll may still be in flight. Never offer
				// them again and let the queued close stop the retired epoch.
				command.Retired = true
			}
		}
		if sessionBusy(rec.Session.Status) {
			if err := s.cancelSessionPoolSwitch(st, rec); err != nil {
				return err
			}
			if err := s.stopUnboundSession(st, rec, rec.Session.Status == "closing", "Resident session was replaced."); err != nil {
				return err
			}
		}
		_, _, err := s.archiveSessionRecord(st, rec)
		return err
	}
	return nil
}

func (s *Server) rolloverResidentAgent(st *state, r *http.Request, raw []byte) (int, any, error) {
	a := st.ResidentAgents[r.PathValue("id")]
	if err := residentAccess(st, a, actor(r).UserID, true); err != nil {
		return 0, nil, err
	}
	var in struct {
		Note          string `json:"note"`
		ExpectedEpoch *int64 `json:"expectedEpoch"`
	}
	if len(raw) != 0 {
		if err := decodeBody(raw, &in); err != nil {
			return 0, nil, err
		}
	}
	if in.ExpectedEpoch != nil && *in.ExpectedEpoch != a.Epoch {
		return 0, nil, problem(409, "EPOCH_CHANGED", "The resident agent already changed generation. Reload it before rolling over.")
	}
	if !bounded(in.Note, 4000) {
		return 0, nil, invalid("Rollover note must be at most 4000 characters.")
	}
	previous := a.ActiveSessionID
	rec, err := s.rolloverResidentSession(st, a, in.Note, &residentOpenSeed{})
	if err != nil {
		return 0, nil, err
	}
	return 200, map[string]any{"agent": residentView(st, a, r), "session": s.sessionReadView(rec), "previousSessionId": previous}, nil
}

func (s *Server) rolloverResidentSession(st *state, a *ResidentAgentRecord, note string, seed *residentOpenSeed) (*sessionRecord, error) {
	previous := a.ActiveSessionID
	old := st.Sessions[previous]
	if old != nil {
		if err := s.archiveResidentSession(st, old); err != nil {
			return nil, err
		}
	}
	seed.agent = a
	if old != nil && (old.Session.AutoApprove || old.EverAutoApproved) {
		aa := old.Session.AutoApprove
		seed.autoApprove = &aa
	}
	rec, err := s.openResidentSessionWithSeed(st, a, seed)
	if err != nil {
		return nil, err
	}
	if old != nil {
		rec.Session.HandoffFromSessionID = previous
		rec.Inbox, old.Inbox = old.Inbox, nil
		rec.IngestReceipts, old.IngestReceipts = old.IngestReceipts, nil
		rec.Watches, old.Watches = old.Watches, nil
		children := []string{}
		for _, id := range sortedKeys(st.Sessions) {
			child := st.Sessions[id]
			if child.Session.ParentSessionID == previous && child.Session.ArchivedAt == nil && !terminal(child.Session.Status) {
				child.Session.ParentSessionID = rec.Session.ID
				children = append(children, id)
			}
			for i := range child.Watches {
				if child.Watches[i].WatcherSessionID == previous {
					child.Watches[i].WatcherSessionID = rec.Session.ID
				}
			}
		}
		pending := make([]string, 0, len(rec.Inbox))
		for _, env := range rec.Inbox {
			pending = append(pending, env.ID)
		}
		detail, err := json.Marshal(map[string]any{"pendingInboxIds": pending, "activeChildSessionIds": children, "note": note})
		if err != nil {
			return nil, err
		}
		if err := s.ensureSessionEventsLoaded(old); err != nil {
			return nil, err
		}
		rec.ResidentHandoff = strings.Replace(handoffPrompt(old, 0), "</handoff_context>", string(detail)+"\n</handoff_context>", 1)
		s.queueResidentMessageChange(st, residentMessageChange{PreviousSessionID: previous, SessionID: rec.Session.ID})
	} else if note != "" {
		detail, _ := json.Marshal(note)
		rec.ResidentHandoff = "<handoff_context>\n" + string(detail) + "\n</handoff_context>\n"
	}
	return rec, nil
}

func (s *Server) recoverResidentSession(st *state, a *ResidentAgentRecord, rec *sessionRecord, seed *residentOpenSeed) (*sessionRecord, error) {
	now := s.now().UTC()
	recent := slices.DeleteFunc(slices.Clone(a.AutoErrorRollovers), func(at time.Time) bool { return !at.Add(15 * time.Minute).After(now) })
	if len(recent) >= 2 {
		return rec, nil
	}
	next, err := s.rolloverResidentSession(st, a, "Automatic recovery from a failed frontdesk session.", seed)
	if err != nil {
		return nil, err
	}
	a.AutoErrorRollovers = append(recent, now)
	return next, nil
}

func (s *Server) deleteResidentAgent(st *state, r *http.Request, raw []byte) (int, any, error) {
	a := st.ResidentAgents[r.PathValue("id")]
	if err := residentAccess(st, a, actor(r).UserID, true); err != nil {
		return 0, nil, err
	}
	in := struct {
		ArchiveSession bool `json:"archiveSession"`
	}{ArchiveSession: true}
	if len(raw) != 0 {
		if err := decodeBody(raw, &in); err != nil {
			return 0, nil, err
		}
	}
	if rec := st.Sessions[a.ActiveSessionID]; in.ArchiveSession && rec != nil {
		if err := s.archiveResidentSession(st, rec); err != nil {
			return 0, nil, err
		}
	}
	for _, child := range st.ResidentAgents {
		if child.ParentAgentID == a.ID {
			child.ParentAgentID, child.UpdatedAt = a.ParentAgentID, s.now().UTC()
		}
	}
	delete(st.ResidentAgents, a.ID)
	s.syncResidentProject(st, a.ProjectID)
	s.queueResidentMessageChange(st, residentMessageChange{DeletedAgentID: a.ID})
	return 200, map[string]bool{"ok": true}, nil
}

func residentRolePrompt(st *state, rec *sessionRecord) string {
	a := st.ResidentAgents[rec.Session.ResidentAgentID]
	if a == nil || slices.ContainsFunc(rec.Events, func(e Event) bool { return e.Type == "user_message" }) {
		return ""
	}
	children, siblings := []string{}, []string{}
	for _, other := range st.ResidentAgents {
		if other.ID != a.ID && sameResidentScope(a, other) {
			switch {
			case other.ParentAgentID == a.ID:
				children = append(children, other.Name)
			case other.ParentAgentID == a.ParentAgentID:
				siblings = append(siblings, other.Name)
			}
		}
	}
	var parent string
	if p := st.ResidentAgents[a.ParentAgentID]; p != nil {
		parent = p.Name
	}
	if a.Instructions == "" && parent == "" && len(children)+len(siblings) == 0 {
		return ""
	}
	slices.Sort(children)
	slices.Sort(siblings)
	raw, _ := json.Marshal(map[string]any{"id": a.ID, "name": a.Name, "roleKind": a.RoleKind, "epoch": rec.Session.ResidentEpoch,
		"instructions": a.Instructions, "parent": parent, "children": children, "siblings": siblings})
	return "<resident_agent_context>\n" + string(raw) + "\nUse aib event route --key <topic> to route work, or aib session start --worktree to delegate isolated execution.\n</resident_agent_context>\n"
}

type residentMessageChange struct {
	ID                string               `json:"id,omitempty"`
	PreviousSessionID string               `json:"previousSessionId,omitempty"`
	SessionID         string               `json:"sessionId,omitempty"`
	DeletedAgentID    string               `json:"deletedAgentId,omitempty"`
	DutyAgent         *ResidentAgentRecord `json:"dutyAgent,omitempty"`
	DutyAuthor        string               `json:"dutyAuthor,omitempty"`
}

func (s *Server) queueDutyMode(st *state, a *ResidentAgentRecord, author string) {
	if a.ModeVersion == 0 {
		return
	}
	copy := *a
	s.queueResidentMessageChange(st, residentMessageChange{ID: a.ID + ":" + strconv.Itoa(len(st.ResidentMessageChanges)) + ":" + strconv.FormatInt(s.now().UnixNano(), 10), DutyAgent: &copy, DutyAuthor: author})
}

func (s *Server) queueResidentMessageChange(st *state, change residentMessageChange) {
	if s.messages != nil {
		change.ID = change.key()
		st.ResidentMessageChanges = append(st.ResidentMessageChanges, change)
		s.markSessionOutboxDirty()
	}
}

// State is authoritative. Project these changes after it commits so a failed
// SQL write can be retried without creating another epoch or losing a thread.
func (change residentMessageChange) key() string {
	if change.ID != "" {
		return change.ID
	}
	if change.DeletedAgentID != "" {
		return change.DeletedAgentID
	}
	return change.SessionID
}

// Called by the serialized outbox worker. The database never sees the state lock.
func (s *Server) flushResidentMessageChanges(ctx context.Context) error {
	s.messages.residentMu.Lock()
	defer s.messages.residentMu.Unlock()
	s.store.mu.Lock()
	changes := slices.Clone(s.store.state.ResidentMessageChanges)
	s.store.mu.Unlock()
	if len(changes) == 0 {
		return nil
	}
	now := s.now().UTC()
	err := pgx.BeginFunc(ctx, s.messages.pg, func(tx pgx.Tx) error {
		for _, change := range changes {
			if change.DutyAgent != nil {
				if err := s.projectDutyMode(ctx, tx, *change.DutyAgent, change.DutyAuthor, now); err != nil {
					return err
				}
				continue
			}
			if change.DeletedAgentID != "" {
				if _, err := tx.Exec(ctx, "DELETE FROM aib_message_routes WHERE managed_by_agent_id=$1", change.DeletedAgentID); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `UPDATE aib_route_targets SET paused_auth=true,updated_at=$2
 WHERE target_kind='resident_agent' AND target_id=$1`, change.DeletedAgentID, now); err != nil {
					return err
				}
				continue
			}
			if _, err := tx.Exec(ctx, "UPDATE aib_conversation_links SET session_id=$2 WHERE session_id=$1", change.PreviousSessionID, change.SessionID); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	s.messages.refreshConsumerIndexAfterWrite(ctx)
	committed := make(map[string]bool, len(changes))
	for _, change := range changes {
		committed[change.key()] = true
	}
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	next := s.store.state
	next.ResidentMessageChanges = slices.DeleteFunc(slices.Clone(next.ResidentMessageChanges), func(change residentMessageChange) bool {
		return committed[change.key()]
	})
	return s.saveRuntimeState(next)
}

func systemSession(st *state, session Session) bool {
	if session.ResidentScope == "system" {
		return true
	}
	if a := st.ResidentAgents[session.ResidentAgentID]; a != nil && a.Scope == "system" {
		return true
	}
	if session.ParentSessionID == "" && session.HandoffFromSessionID == "" {
		return false
	}
	// Follow legacy derivations whose persisted scope predates inheritance.
	seen := map[string]bool{session.ID: true}
	pending := []string{session.ParentSessionID, session.HandoffFromSessionID}
	for len(pending) != 0 {
		id := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if seen[id] || st.Sessions[id] == nil {
			continue
		}
		seen[id] = true
		ancestor := st.Sessions[id].Session
		if ancestor.ResidentScope == "system" {
			return true
		}
		if a := st.ResidentAgents[ancestor.ResidentAgentID]; a != nil && a.Scope == "system" {
			return true
		}
		pending = append(pending, ancestor.ParentSessionID, ancestor.HandoffFromSessionID)
	}
	return false
}

func residentSessionShare(st *state, user string, session Session) *sessionShareRecord {
	a := st.ResidentAgents[session.ResidentAgentID]
	if a == nil || a.Scope != "project" || a.ActiveSessionID != session.ID {
		return nil
	}
	role := projectRole(st, user, a.ProjectID)
	if role == "" {
		return nil
	}
	permission := "read"
	if editable(role) {
		permission = "write"
	}
	return &sessionShareRecord{Share: SessionShare{ID: a.ID, SessionID: session.ID, ProjectID: a.ProjectID,
		OwnerID: session.OwnerID, Scope: "project", Audience: "all", Permission: permission,
		ContentMode: "live", Permanent: true, UnlimitedViews: true}}
}

func residentDeliverySkip(a *ResidentAgentRecord, e PlatformEvent) string {
	if !a.Enabled {
		return "Resident agent is paused."
	}
	if e.EventType == "session.failed" {
		var payload struct {
			ResidentAgentID string `json:"residentAgentId"`
		}
		_ = json.Unmarshal(e.Payload, &payload)
		if a.ActiveSessionID != "" && e.SubjectID == a.ActiveSessionID || payload.ResidentAgentID == a.ID {
			return "Skipped self-referential failure loop."
		}
	}
	return ""
}

func (s *Server) linkResidentConversation(ctx context.Context, channel, app, session, routeTarget string, e PlatformEvent) error {
	var payload struct {
		Meta struct {
			MessageID string `json:"messageId"`
			RootID    string `json:"rootId"`
			ThreadID  string `json:"threadId"`
		} `json:"ai_builder"`
	}
	if err := json.Unmarshal(e.Payload, &payload); err != nil {
		return err
	}
	return pgx.BeginFunc(ctx, s.messages.pg, func(tx pgx.Tx) error {
		for _, key := range []string{payload.Meta.MessageID, payload.Meta.RootID, payload.Meta.ThreadID} {
			if key == "" {
				continue
			}
			if _, err := tx.Exec(ctx, `INSERT INTO aib_conversation_links(channel_id,thread_key,session_id,app_id,created_at,route_target_id)
 VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(channel_id,thread_key) DO NOTHING`, channel, key, session, app, s.now(), routeTarget); err != nil {
				return err
			}
		}
		return nil
	})
}
