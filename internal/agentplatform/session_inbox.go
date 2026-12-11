package agentplatform

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"time"
)

const maxAutoHops = 15

// Leave room for re-encoding the inbox block inside the 1 MiB Node/Harness wire budget.
const maxInboxBytes = 448 << 10

type ResourceReference struct {
	Kind     string `json:"kind"`
	ID       string `json:"id"`
	Label    string `json:"label,omitempty"`
	Sublabel string `json:"sublabel,omitempty"`
}
type MessageInput struct {
	Attachments       []MessageAttachment `json:"attachments,omitempty"`
	AutoApprove       *bool               `json:"autoApprove,omitempty"`
	Text              string              `json:"text"`
	ModelID           string              `json:"modelId,omitempty"`
	SkillIDs          []string            `json:"skillIds,omitempty"`
	CloudSkillIDs     []string            `json:"cloudSkillIds,omitempty"`
	ConfigOptions     map[string]string   `json:"configOptions,omitempty"`
	References        []ResourceReference `json:"references,omitempty"`
	QueueIfBusy       bool                `json:"queueIfBusy,omitempty"`
	cloudSkillSources []cloudSkillSource
}
type InboxEnvelope struct {
	EventID           string `json:"eventId,omitempty"`
	AuthorizedBy      string `json:"authorizedBy,omitempty"`
	SourceScope       string `json:"sourceScope,omitempty"`
	ResidentAgentID   string `json:"residentAgentId,omitempty"`
	RouteID           string `json:"routeId,omitempty"`
	RouteTargetID     string `json:"routeTargetId,omitempty"`
	SubscriptionID    string `json:"subscriptionId,omitempty"`
	DirectThreadReply bool   `json:"directThreadReply,omitempty"`
	ExternalProvider  string `json:"externalProvider,omitempty"`
	ExternalAppID     string `json:"externalAppId,omitempty"`
	ExternalSenderID  string `json:"externalSenderId,omitempty"`

	SenderUserID     string              `json:"senderUserId,omitempty"`
	SenderAvatar     string              `json:"senderAvatar,omitempty"`
	SenderAnonymous  bool                `json:"senderAnonymous,omitempty"`
	Attachments      []MessageAttachment `json:"attachments,omitempty"`
	AutoApprove      *bool               `json:"autoApprove,omitempty"`
	ID               string              `json:"id"`
	Kind             string              `json:"kind"`
	Source           string              `json:"source,omitempty"`
	SenderName       string              `json:"senderName,omitempty"`
	Text             string              `json:"text"`
	References       []ResourceReference `json:"references,omitempty"`
	DedupKey         string              `json:"dedupKey,omitempty"`
	RootEventID      string              `json:"rootEventId,omitempty"`
	AutomationScopes *[]string           `json:"automationScopes,omitempty"`
	AutoHop          int                 `json:"autoHop,omitempty"`
	CreatedAt        time.Time           `json:"createdAt"`
	ModelID          string              `json:"modelId,omitempty"`
	SkillIDs         []string            `json:"skillIds,omitempty"`
	CloudSkillIDs    []string            `json:"cloudSkillIds,omitempty"`
	ConfigOptions    map[string]string   `json:"configOptions,omitempty"`
}
type ingestReceipt struct {
	Hash       string `json:"hash"`
	EnvelopeID string `json:"envelopeId"`
}

func isEventEnvelope(env InboxEnvelope) bool {
	return env.EventID != "" || env.RootEventID != "" && strings.HasPrefix(env.Source, "event:") && (env.Kind == "connector" || env.Kind == "user")
}

func hasMachineInbox(st *state, machineID string) bool {
	for _, r := range st.Sessions {
		if (r.Session.MachineID == machineID || r.WorkerMachineID == machineID) && len(r.Inbox) > 0 && !sessionBusy(r.Session.Status) && r.Session.ArchivedAt == nil {
			return true
		}
	}
	return false
}
func (s *Server) pumpMachineInboxes(st *state, machineID string) error {
	if !hasMachineInbox(st, machineID) {
		return nil
	}
	for _, id := range sortedKeys(st.Sessions) {
		r := st.Sessions[id]
		if r.Session.MachineID == machineID || r.WorkerMachineID == machineID {
			if _, err := s.pumpSessionInbox(st, r); err != nil {
				return err
			}
		}
	}
	return nil
}
func (s *Server) appendInbox(st *state, r *sessionRecord, env InboxEnvelope) (string, bool, error) {
	if m := st.Machines[r.Session.MachineID]; m == nil || (env.Kind != "user" && !m.Machine.AIBRuntime) {
		if m == nil {
			return "", false, missing()
		}
		return "", false, problem(422, "NODE_UPDATE_REQUIRED", "Update this Node before using agent runtime inbox events.")
	}
	id, err := newID("env_")
	if err != nil {
		return "", false, err
	}
	env.ID, env.CreatedAt = id, s.now().UTC()
	if len(r.Inbox) >= 256 {
		return "", false, problem(429, "INBOX_FULL", "The session inbox is full; wait for delivery or remove queued items.")
	}
	batch := append(append([]InboxEnvelope(nil), r.Inbox...), env)
	raw, err := json.Marshal(batch)
	if err != nil {
		return "", false, err
	}
	if len(raw) > maxInboxBytes {
		return "", false, problem(413, "INBOX_FULL", "Queued messages exceed the 448 KiB inbox budget.")
	}
	r.Inbox = batch
	if len(env.Attachments) > 0 {
		if err := s.systemEvent(r, "inbox_received", env.Text, map[string]any{"envelopeId": env.ID, "attachments": env.Attachments}); err != nil {
			return "", false, err
		}
	}
	r.Session.UpdatedAt = s.now().UTC()
	dispatched, err := s.pumpSessionInbox(st, r)
	return id, dispatched, err
}

// Called only inside a Controller transaction. Queue removal, open/message
// ordering, counters and display events commit together with the durable queue.
func (s *Server) pumpSessionInbox(st *state, record *sessionRecord) (bool, error) {
	return s.pumpSessionInboxWithEvents(st, record, nil)
}

func (s *Server) pumpSessionInboxWithEvents(st *state, record *sessionRecord, checked *inboxVerification) (bool, error) {
	if len(record.Inbox) == 0 || sessionBusy(record.Session.Status) || record.Session.ArchivedAt != nil || residentInboxPaused(st, record) {
		return false, nil
	}
	record.Inbox = slices.DeleteFunc(record.Inbox, func(env InboxEnvelope) bool {
		return !s.inboxEnvelopeAuthorized(st, record, env)
	})
	if len(record.Inbox) == 0 {
		return false, nil
	}
	verifiedReferences := map[string]ResourceReference{}
	for _, env := range record.Inbox {
		if needsInboxVerification(env) && (checked == nil || !checked.envelopes[env.ID]) {
			s.markSessionOutboxDirty()
			return false, nil
		}
	}
	record.Inbox = slices.DeleteFunc(record.Inbox, func(env InboxEnvelope) bool {
		if !isEventEnvelope(env) {
			return false
		}
		event := checked.events[inboxEventID(env)]
		if !event.allowed(st, record, env) || !checked.authorized(st, record, env, event) {
			return true
		}
		if event.scope == sessionMessageScope(record) {
			verifiedReferences[event.ref.ID] = event.ref
		}
		return false
	})
	if len(record.Inbox) == 0 {
		return false, nil
	}
	for _, env := range record.Inbox {
		for _, ref := range env.References {
			if ref.Kind != "event" {
				continue
			}
			event := checked.events[ref.ID]
			if event.allowed(st, record, InboxEnvelope{}) && event.scope == sessionMessageScope(record) {
				verifiedReferences[ref.ID] = event.ref
			}
		}
	}
	if a := st.ResidentAgents[record.Session.ResidentAgentID]; a != nil && a.ActiveSessionID == record.Session.ID {
		seed := &residentOpenSeed{agent: a, root: record.AutoRootEventID, hop: record.AutoHopCount, scopes: record.AutomationScopes}
		var next *sessionRecord
		var err error
		switch {
		case record.Session.Status == "error" || record.WorktreeCleaned:
			next, err = s.recoverResidentSession(st, a, record, seed)
		case frontdeskContextFull(record.Session):
			next, err = s.rolloverResidentSession(st, a, "Automatic rollover at 80% context usage.", seed)
		}
		if err != nil {
			return false, err
		}
		if next != nil && next != record {
			return true, nil
		}
	}
	if record.WorktreeCleaned {
		return false, nil
	}
	m := st.Machines[record.Session.MachineID]
	if m == nil || !s.machineAvailable(st, m.Machine) {
		return false, nil
	}
	if err := s.executionScope(st, record.Session.OwnerID, record.Session.MachineID, record.Session.ProjectID, record.Session.Cwd, true); err != nil {
		return false, s.inboxBlocked(record, err)
	}
	h, ok := findHarness(m.Machine, record.Session.HarnessID)
	exec := st.Machines[executionMachineID(record)]
	cluster := m.Machine.Kind == "kubernetes_cluster"
	live := record.Session.Status == "idle" && !record.Hibernated && exec != nil && record.InstanceID == exec.Machine.InstanceID
	if cluster && (exec == nil || exec.Draining || !machineOnline(exec.Machine, s.now())) {
		live = false
	}
	needsRuntime := len(record.Inbox) > 1 || record.Inbox[0].Kind != "user"
	if !ok || !h.Available || !h.Capabilities.Prompt || (needsRuntime && !m.Machine.AIBRuntime) {
		return false, nil
	}
	if !live && !cluster && (!h.Capabilities.Resume || record.Session.NativeSessionID == "" || !(record.Hibernated || record.Session.Status == "closed" || record.Session.Status == "interrupted" || record.InstanceID != m.Machine.InstanceID)) {
		return false, nil
	}
	if !live && !cluster && occupiedSessionSlots(st, m.Machine.ID)+s.scriptActiveSlots(m.Machine.ID) >= m.Machine.Capacity {
		idle := false
		for _, r := range st.Sessions {
			if r.Session.MachineID == m.Machine.ID && r.Session.Status == "idle" && !r.Hibernated {
				idle = true
				break
			}
		}
		if !idle {
			return false, nil
		}
	}
	reset, human := false, false
	maxEnvelopeHop := 0
	nextHop := record.AutoHopCount + 1
	nextRoot := record.AutoRootEventID
	eventHop := -1
	var incomingScopes []string
	for _, env := range record.Inbox {
		human = human || env.Kind == "user"
		if env.AutomationScopes != nil {
			incomingScopes = intersectModuleScopes(incomingScopes, *env.AutomationScopes)
		}
		maxEnvelopeHop = max(maxEnvelopeHop, env.AutoHop)
		if env.Kind == "user" || (env.Kind == "schedule" || env.Kind == "connector") && env.AutoHop == 0 {
			reset = true
		}
		if env.RootEventID != "" && env.AutoHop >= eventHop {
			eventHop, nextRoot = env.AutoHop, env.RootEventID
		}
		if env.AutoHop > nextHop {
			nextHop = env.AutoHop
		}
	}
	if eventHop >= 0 {
		nextHop = maxEnvelopeHop
	}
	if !reset && (record.CircuitBroken || nextHop >= maxAutoHops) {
		if !record.CircuitBroken {
			record.CircuitBroken = true
			if err := s.systemEvent(record, "notice", "Automatic inbox wakeups paused after 15 hops; send a user message to continue.", nil); err != nil {
				return false, err
			}
		}
		return false, nil
	}
	input := MessageInput{}
	data := map[string]any{}
	if len(record.Inbox) == 1 && record.Inbox[0].Kind == "user" {
		e := record.Inbox[0]
		data = senderEventData(e.SenderUserID, e.SenderName, e.SenderAvatar, e.SenderAnonymous)
		input = MessageInput{AutoApprove: e.AutoApprove, Text: e.Text, Attachments: e.Attachments, References: e.References, ModelID: e.ModelID, SkillIDs: e.SkillIDs, ConfigOptions: e.ConfigOptions}
	} else {
		var b strings.Builder
		b.WriteString("<inbox_events>\n")
		for _, env := range record.Inbox {
			// JSON-encode each record so untrusted labels/text cannot forge tags.
			raw, _ := json.Marshal(env)
			b.Write(raw)
			b.WriteByte('\n')
			input.References = append(input.References, env.References...)
			input.Attachments = mergeAttachments(input.Attachments, env.Attachments)
			if env.AutoApprove != nil {
				input.AutoApprove = env.AutoApprove
			}
			if env.Kind == "user" {
				input.ModelID, input.SkillIDs, input.ConfigOptions = env.ModelID, env.SkillIDs, env.ConfigOptions
			}
		}
		b.WriteString("</inbox_events>\nHandle these events together. Read source sessions with aib session read when needed; send only useful follow-ups.")
		input.Text = b.String()
		data["inboxEvents"] = append([]InboxEnvelope(nil), record.Inbox...)
	}
	// Resolve each human message with the sender's own authority. The JSON
	// batch is display/prompt context and may contain untrusted event text.
	input.cloudSkillSources = make([]cloudSkillSource, 0, len(record.Inbox))
	for _, env := range record.Inbox {
		if env.Kind != "user" || env.SenderAnonymous {
			continue
		}
		userID := env.SenderUserID
		if userID == "" && env.Source == "user:"+record.Session.OwnerID {
			// Owner envelopes have historically omitted SenderUserID.
			userID = record.Session.OwnerID
		}
		if userID != "" {
			input.cloudSkillSources = append(input.cloudSkillSources, cloudSkillSource{userID, env.Text, env.CloudSkillIDs})
		}
	}
	// Reference access can change while queued. Never deliver stale grants.
	var refs []ResourceReference
	var err error
	if len(verifiedReferences) > 0 || checked != nil {
		refs, err = s.resolveReferencesWithEvents(st, record.Session.OwnerID, record, input.References, false, verifiedReferences)
	} else {
		refs, err = s.resolveReferences(st, record.Session.OwnerID, record, input.References, false)
	}
	if err != nil {
		return false, s.inboxBlocked(record, err)
	}
	input.References = refs
	priorScopes, priorRoot, priorHop, priorCircuit := record.AutomationScopes, record.AutoRootEventID, record.AutoHopCount, record.CircuitBroken
	if !reset && priorScopes != nil {
		incomingScopes = intersectModuleScopes(incomingScopes, *priorScopes)
	}
	projectAutoApprove := false
	if record.Session.ProjectID != "" && !systemSession(st, record.Session) {
		if p := st.Projects[record.Session.ProjectID]; p != nil {
			projectAutoApprove = p.Project.DefaultAutoApprove
		}
	}
	if incomingScopes != nil && !human && !projectAutoApprove {
		autoApprove := false
		input.AutoApprove = &autoApprove
	}
	record.AutomationScopes = automationScopePointer(incomingScopes)
	record.AutoHopCount, record.AutoRootEventID = nextHop, nextRoot
	if reset {
		record.CircuitBroken = false
		if (human || eventHop < 0) && record.Session.CaseAttempt == 0 {
			record.AutoHopCount, record.AutoRootEventID = 0, ""
		}
	}
	request, _ := http.NewRequest("POST", "/", nil)
	request.SetPathValue("id", record.Session.ID)
	withActor(request, principal{UserID: record.Session.OwnerID})
	_, _, err = s.dispatchMessage(st, request, input, data)
	if err != nil {
		record.AutomationScopes, record.AutoRootEventID, record.AutoHopCount, record.CircuitBroken = priorScopes, priorRoot, priorHop, priorCircuit
		if e, ok := err.(*apiError); ok && (e.status == 409 || e.status == 403 || e.status == 422 || e.code == "CLOUD_SKILL_NOT_FOUND") {
			return false, s.inboxBlocked(record, err)
		}
		return false, err
	}
	record.Inbox = nil
	record.InboxError = ""
	return true, nil
}
func (s *Server) deleteInbox(st *state, r *http.Request, _ []byte) (int, any, error) {
	record := st.Sessions[r.PathValue("id")]
	for i, e := range record.Inbox {
		if e.ID == r.PathValue("envelopeId") {
			record.Inbox = append(record.Inbox[:i], record.Inbox[i+1:]...)
			return 200, map[string]bool{"ok": true}, nil
		}
	}
	return 0, nil, missing()
}
func (s *Server) ingestEvents(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input struct {
		Kind       string `json:"kind"`
		Source     string `json:"source"`
		SenderName string `json:"senderName"`
		Summary    string `json:"summary"`
		DedupKey   string `json:"dedupKey"`
	}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	if (input.Kind != "schedule" && input.Kind != "connector") || !label(input.Source, 256) || !bounded(input.SenderName, 256) || strings.TrimSpace(input.Summary) == "" || !bounded(input.Summary, 100000) || !label(input.DedupKey, 512) {
		return 0, nil, invalid("kind (schedule/connector), source, summary and dedupKey are required.")
	}
	record := st.Sessions[r.PathValue("id")]
	if strings.Contains(r.URL.Path, "/projects/") {
		p := st.Projects[r.PathValue("id")]
		record = st.Sessions[p.Project.SuperAgentSessionID]
		if record == nil || record.Session.ProjectID != p.Project.ID {
			return 0, nil, conflict("Configure a SuperAgent session for this project first.")
		}
	}
	if record.Session.OwnerID != actor(r).UserID {
		share, err := s.sessionRequestShare(st, r, record.Session)
		if err != nil {
			return 0, nil, err
		}
		if !share.Share.writable() {
			return 0, nil, problem(403, "SHARE_READ_ONLY", "This share does not allow messages.")
		}
	}
	if record.Session.ArchivedAt != nil {
		return 0, nil, conflict("Unarchive the session before ingesting events.")
	}
	if err := s.sessionExecutionScope(st, record.Session); err != nil {
		return 0, nil, err
	}
	key := digest([]byte(input.Source + "\n" + input.DedupKey))
	encoded, _ := json.Marshal(input)
	hash := digest(encoded)
	if old, ok := record.IngestReceipts[key]; ok {
		if old.Hash != hash {
			return 0, nil, conflict("dedupKey was already used with different event content.")
		}
		return 200, map[string]any{"ok": true, "envelopeId": old.EnvelopeID, "deduplicated": true}, nil
	}
	if len(record.IngestReceipts) >= 10000 {
		return 0, nil, errStateLimit
	}
	id, dispatched, err := s.appendInbox(st, record, InboxEnvelope{Kind: input.Kind, Source: input.Source, SenderName: input.SenderName, Text: input.Summary, DedupKey: input.DedupKey})
	if err != nil {
		return 0, nil, err
	}
	if record.IngestReceipts == nil {
		record.IngestReceipts = map[string]ingestReceipt{}
	}
	record.IngestReceipts[key] = ingestReceipt{Hash: hash, EnvelopeID: id}
	return inboxResponse(id, dispatched)
}
func inboxResponse(id string, dispatched bool) (int, any, error) {
	delivery := "queued"
	if dispatched {
		delivery = "dispatched"
	}
	return 202, map[string]any{"ok": true, "envelopeId": id, "delivery": delivery}, nil
}

func (s *Server) inboxBlocked(record *sessionRecord, err error) error {
	if record.InboxError == err.Error() {
		return nil
	}
	record.InboxError = err.Error()
	return s.systemEvent(record, "notice", "Inbox delivery is paused: "+err.Error(), nil)
}

func frontdeskContextFull(session Session) bool {
	u := session.ContextUsage
	if session.Status != "idle" || u == nil || u.ContextWindow <= 0 {
		return false
	}
	window := u.ContextWindow
	return u.UsedTokens >= window/5*4+(window%5*4+4)/5
}
