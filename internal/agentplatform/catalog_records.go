package agentplatform

import (
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"
)

const catalogObservationRoute = "POST /api/v1/machines/{id}/sessions/{sessionId}/catalog-observed"

const (
	maxCatalogRecords          = 4096
	maxCatalogBytes            = 16 << 20
	maxCatalogRevision         = 1<<53 - 1
	maxCatalogEventsPerSession = 2048
	maxCatalogModelRefreshes   = 64
)

type catalogRecord struct {
	InvalidationGen uint64                          `json:"invalidationGen,omitempty"`
	LastBaseSeq     uint64                          `json:"lastBaseSeq,omitempty"`
	LastModelSeq    map[string]uint64               `json:"lastModelSeq,omitempty"`
	ModelRefresh    map[string]*InspectCatalogState `json:"modelRefresh,omitempty"`
	Revision        uint64                          `json:"revision"`
	Invalidated     bool                            `json:"invalidated,omitempty"`
	Snapshot        *InspectResult                  `json:"snapshot,omitempty"`
	FetchedAt       string                          `json:"fetchedAt,omitempty"`
	Refresh         *InspectCatalogState            `json:"refresh,omitempty"`
}

func catalogKey(machine, harness string) string { return machine + "\x00" + harness }

func sharedCatalog(result *InspectResult) *InspectResult {
	snapshot := &InspectResult{
		Kind: "catalog", HarnessKey: result.HarnessKey, DefaultModelID: result.DefaultModelID,
		Capabilities: InspectCapabilities{Models: result.Capabilities.Models, ModelSelection: result.Capabilities.ModelSelection},
		Models:       slices.Clone(result.Models), ConfigOptions: result.ConfigOptions,
	}
	isCodex := strings.HasPrefix(result.HarnessKey, "codex-app-server:")
	for i := range snapshot.Models {
		model := &snapshot.Models[i]
		model.IsDefault = model.ID == snapshot.DefaultModelID
		// Pi may derive option lists for other models from generic metadata.
		// Persist their defaults only after observing that specific model.
		if strings.HasPrefix(result.HarnessKey, "pi-rpc:") && result.Catalog != nil && model.ID != result.Catalog.ModelID && !model.ConfigOptionsLoaded {
			model.ConfigOptions = nil
		}
		if !isCodex && result.Catalog != nil && model.ID == result.Catalog.ModelID && model.ConfigOptions == nil && result.ConfigOptions != nil {
			model.ConfigOptions = result.ConfigOptions
		}
		model.ConfigOptionsLoaded = false
	}
	if isCodex {
		snapshot.ConfigOptions = nil
		for _, model := range snapshot.Models {
			if model.IsDefault {
				snapshot.ConfigOptions = model.ConfigOptions
				break
			}
		}
	}
	return snapshot
}

func catalogModelOptions(snapshot *InspectResult, id string) ([]InspectConfigOption, bool) {
	for _, model := range snapshot.Models {
		if model.ID == id {
			return model.ConfigOptions, model.ConfigOptions != nil
		}
	}
	return nil, false
}

func catalogDigest(value any) (string, int) {
	raw, _ := json.Marshal(value)
	return digest(raw), len(raw)
}

func validateCatalogRecords(st state) error {
	for _, machine := range st.Machines {
		if machine == nil {
			continue
		}
		for harness, gen := range machine.CatalogEpochs {
			if !safeID(harness) || gen == 0 || gen > maxCatalogRevision {
				return errors.New("invalid machine catalog generation")
			}
		}
	}
	if len(st.CatalogRecords) > maxCatalogRecords {
		return errStateLimit
	}
	size := 0
	for key, record := range st.CatalogRecords {
		machine, harness, ok := strings.Cut(key, "\x00")
		if !ok || !safeID(machine) || !safeID(harness) || st.Machines[machine] == nil || record == nil || record.Revision > maxCatalogRevision || record.InvalidationGen > maxCatalogRevision || record.LastBaseSeq > st.CatalogSeq {
			return errors.New("invalid catalog record")
		}
		if epoch := st.Machines[machine].CatalogEpochs[harness]; epoch != 0 && epoch != record.InvalidationGen {
			return errors.New("catalog record generation does not match its machine")
		}
		if record.Snapshot != nil {
			snapshot := record.Snapshot
			if record.Revision == 0 || !snapshot.Capabilities.Models || len(snapshot.Models) == 0 || validateInspection("catalog", snapshot) != nil {
				return errors.New("invalid last good catalog")
			}
			actual, _ := catalogDigest(snapshot)
			expected, _ := catalogDigest(sharedCatalog(snapshot))
			if actual != expected {
				return errors.New("non-shared data in last good catalog")
			}
			if _, err := time.Parse(time.RFC3339Nano, record.FetchedAt); err != nil {
				return errors.New("invalid catalog fetch timestamp")
			}
		} else if record.FetchedAt != "" {
			return errors.New("catalog fetch timestamp without a snapshot")
		}
		if (record.Refresh != nil && !validSavedCatalogRefresh(record.Refresh)) || len(record.ModelRefresh) > maxCatalogModelRefreshes {
			return errors.New("invalid catalog refresh state")
		}
		for model, refresh := range record.ModelRefresh {
			if !label(model, 256) || refresh == nil || model != refresh.ModelID || !validSavedCatalogRefresh(refresh) {
				return errors.New("invalid model catalog refresh state")
			}
		}
		if len(record.LastModelSeq) > 4096+maxCatalogModelRefreshes {
			return errors.New("too many catalog model sequence entries")
		}
		for model, seq := range record.LastModelSeq {
			if !label(model, 256) || seq == 0 || seq > st.CatalogSeq {
				return errors.New("invalid catalog model sequence")
			}
		}
		// Bound variable-sized data independently of generation and flag
		// updates made by mandatory ACKs.
		payload := *record
		payload.InvalidationGen, payload.Revision, payload.LastBaseSeq = 0, 0, 0
		payload.Invalidated = false
		_, n := catalogDigest(&payload)
		size += len(key) + n
		if size > maxCatalogBytes {
			return errStateLimit
		}
	}
	return nil
}

func validSavedCatalogRefresh(refresh *InspectCatalogState) bool {
	return refresh.State == "unloaded" && refresh.Activity == "failed" && refresh.Revision == 0 && refresh.FetchedAt == "" &&
		validateCatalogMetadata(&InspectResult{Catalog: refresh}) == nil
}

func machineCatalogRevisions(st *state, machine Machine) Machine {
	machine.Harnesses = slices.Clone(machine.Harnesses)
	for i := range machine.Harnesses {
		h := &machine.Harnesses[i]
		h.CatalogRevision = 0
		if record := st.CatalogRecords[catalogKey(machine.ID, h.ID)]; record != nil {
			h.CatalogRevision = record.Revision
		}
	}
	return machine
}

func catalogGeneration(st *state, machine, harness string) uint64 {
	if m := st.Machines[machine]; m != nil && m.CatalogEpochs[harness] != 0 {
		return m.CatalogEpochs[harness]
	}
	if record := st.CatalogRecords[catalogKey(machine, harness)]; record != nil {
		return record.InvalidationGen
	}
	return 0
}

func invalidateCatalog(st *state, machine, harness string) {
	m := st.Machines[machine]
	if m == nil {
		return
	}
	if harness == "" {
		for _, h := range m.Machine.Harnesses {
			invalidateCatalog(st, machine, h.ID)
		}
		return
	}
	// Keep the environment fence even when there is no room for another snapshot.
	gen := catalogGeneration(st, machine, harness)
	if m.CatalogEpochs == nil {
		m.CatalogEpochs = map[string]uint64{}
	}
	m.CatalogEpochs[harness] = min(gen+1, maxCatalogRevision)
	if record := st.CatalogRecords[catalogKey(machine, harness)]; record != nil {
		record.InvalidationGen = m.CatalogEpochs[harness]
		record.Invalidated = true
		record.LastBaseSeq, record.LastModelSeq = 0, nil
		record.ModelRefresh = nil
		if record.Snapshot != nil {
			record.Revision = min(record.Revision+1, maxCatalogRevision)
		}
	}
}

func invalidateAccountCatalog(st *state, machine, harness string) {
	invalidateCatalog(st, machine, harness)
	if w := st.Machines[machine]; w != nil && w.HiddenClusterID != "" {
		invalidateCatalog(st, w.HiddenClusterID, harness)
	}
}

func catalogReady(data *InspectResult) bool {
	return data != nil && data.Catalog != nil && data.Catalog.State == "ready" && data.Capabilities.Models && len(data.Models) > 0
}

func shouldSaveSessionCatalog(record *catalogRecord, model string, data *InspectResult) bool {
	if record == nil || record.Snapshot == nil || record.Invalidated {
		return true
	}
	if model == "" || !catalogReady(data) {
		return false
	}
	_, loaded := catalogModelOptions(record.Snapshot, model)
	_, incoming := catalogModelOptions(sharedCatalog(data), model)
	return !loaded && incoming
}

func catalogRefreshFor(record *catalogRecord, model string) *InspectCatalogState {
	if record == nil {
		return nil
	}
	if model != "" && record.ModelRefresh[model] != nil {
		return record.ModelRefresh[model]
	}
	// Older state files may contain a model failure in the base slot.
	if record.Refresh != nil && record.Refresh.ModelID == model {
		return record.Refresh
	}
	return nil
}

func (record *catalogRecord) setRefresh(model string, refresh *InspectCatalogState) {
	if model == "" {
		if record.Refresh != nil && record.Refresh.ModelID != "" {
			record.setRefresh(record.Refresh.ModelID, record.Refresh)
		}
		record.Refresh = refresh
		return
	}
	if record.Refresh != nil && record.Refresh.ModelID == model {
		record.Refresh = nil
	}
	if refresh == nil && record.ModelRefresh[model] == nil {
		return
	}
	record.ModelRefresh = maps.Clone(record.ModelRefresh)
	if refresh == nil {
		delete(record.ModelRefresh, model)
		return
	}
	if record.ModelRefresh == nil {
		record.ModelRefresh = map[string]*InspectCatalogState{}
	}
	if len(record.ModelRefresh) == maxCatalogModelRefreshes && record.ModelRefresh[model] == nil {
		oldest := ""
		for _, id := range sortedKeys(record.ModelRefresh) {
			if oldest == "" || newerCatalogAttempt(record.ModelRefresh[oldest].LastAttemptAt, record.ModelRefresh[id].LastAttemptAt) {
				oldest = id
			}
		}
		delete(record.ModelRefresh, oldest)
	}
	record.ModelRefresh[model] = refresh
}

func projectCatalog(record *catalogRecord, model, activity, warning string) *InspectResult {
	result := &InspectResult{Kind: "catalog", Models: []InspectModel{}}
	meta := InspectCatalogState{State: "unloaded", Activity: activity, ModelID: model}
	if record != nil {
		refresh := catalogRefreshFor(record, model)
		failed := refresh != nil && refresh.Activity == "failed"
		if activity == "idle" && failed {
			activity = "failed"
			meta.Activity = activity
		}
		meta.Revision = record.Revision
		if record.Snapshot != nil {
			*result = *record.Snapshot
			meta.State, meta.FetchedAt = "ready", record.FetchedAt
			meta.ModelID = result.DefaultModelID
			if model != "" {
				if options, loaded := catalogModelOptions(result, model); loaded {
					meta.ModelID, result.ConfigOptions = model, options
				} else {
					result.ConfigOptions = nil
				}
			}
			if record.Invalidated || failed || activity == "failed" {
				meta.State = "stale"
			}
		}
		if failed {
			meta.Error, meta.ErrorCode, meta.LastAttemptAt = refresh.Error, refresh.ErrorCode, refresh.LastAttemptAt
		}
	}
	result.Catalog = &meta
	if warning != "" {
		result.Warnings = []string{warning}
	}
	boundCatalogProjection(result)
	return result
}

// The snapshot and native result are each already bounded. Projection can
// add metadata or duplicate a model schema, so check the combined result too.
func boundCatalogProjection(result *InspectResult) {
	if !errors.Is(validateInspection("catalog", result), errInspectionSize) {
		return
	}
	result.Tokens = nil
	result.Capabilities.Skills, result.Capabilities.Commands = false, false
	result.Warnings = []string{"Some catalog details were omitted to keep this result within 128 KiB."}
	if !errors.Is(validateInspection("catalog", result), errInspectionSize) {
		return
	}
	result.Models = slices.Clone(result.Models)
	for i := range result.Models {
		result.Models[i].Description = ""
	}
	if !errors.Is(validateInspection("catalog", result), errInspectionSize) {
		return
	}
	result.ConfigOptions = nil
	if !errors.Is(validateInspection("catalog", result), errInspectionSize) {
		return
	}
	for i := range result.Models {
		result.Models[i].ConfigOptions = nil
	}
	if !errors.Is(validateInspection("catalog", result), errInspectionSize) {
		return
	}
	models := result.Models
	for i := range models {
		if models[i].ID == result.DefaultModelID {
			models[0], models[i] = models[i], models[0]
			break
		}
	}
	// Find the longest prefix that fits when the model list itself is very large.
	count := sort.Search(len(models)+1, func(n int) bool {
		result.Models = models[:n]
		return errors.Is(validateInspection("catalog", result), errInspectionSize)
	})
	result.Models = models[:max(0, count-1)]
}

func (s *Server) saveCatalogResult(st *state, machine, harness, model string, data *InspectResult, seq uint64) error {
	if !validCatalogModelID(model) {
		return nil
	}
	key := catalogKey(machine, harness)
	next := catalogRecord{}
	if previous := st.CatalogRecords[key]; previous != nil {
		next = *previous
	}
	lastSeq := next.LastBaseSeq
	if model != "" {
		lastSeq = next.LastModelSeq[model]
	}
	if catalogReady(data) {
		snapshot := sharedCatalog(data)
		if model != "" {
			if next.Snapshot == nil {
				return nil
			}
			options, loaded := catalogModelOptions(snapshot, model)
			if !loaded {
				return nil
			}
			merged := *next.Snapshot
			merged.Models = slices.Clone(next.Snapshot.Models)
			found := false
			for i := range merged.Models {
				if merged.Models[i].ID == model {
					merged.Models[i].ConfigOptions = options
					found = true
					break
				}
			}
			if !found {
				return nil
			}
			snapshot = &merged
		} else {
			next.mergeBaseModelOptions(snapshot, seq)
		}
		if snapshot.DefaultModelID != "" {
			snapshot.ConfigOptions, _ = catalogModelOptions(snapshot, snapshot.DefaultModelID)
		}
		before, _ := catalogDigest(next.Snapshot)
		after, _ := catalogDigest(snapshot)
		revalidated := model == "" && next.Invalidated
		if model != "" && before == after && catalogRefreshFor(&next, model) == nil && seq <= lastSeq {
			return nil
		}
		if before != after {
			next.Revision = min(next.Revision+1, maxCatalogRevision)
		}
		if before != after || revalidated {
			next.Snapshot = snapshot
			if model == "" {
				next.FetchedAt = data.Catalog.FetchedAt
				if next.FetchedAt == "" {
					next.FetchedAt = s.now().UTC().Format(time.RFC3339Nano)
				}
			}
		}
		if model == "" {
			next.Invalidated = false
		}
		next.setRefresh(model, nil)
	} else {
		refresh := InspectCatalogState{State: "unloaded", Activity: "failed", ModelID: model}
		if data.Catalog != nil {
			refresh = *data.Catalog
		}
		refresh.State, refresh.Activity, refresh.ModelID = "unloaded", "failed", model
		refresh.FetchedAt, refresh.Revision = "", 0
		if refresh.LastAttemptAt == "" {
			refresh.LastAttemptAt = s.now().UTC().Format(time.RFC3339Nano)
		}
		if refresh.ErrorCode == "" {
			refresh.ErrorCode = "startup_failed"
		}
		if refresh.Error == "" {
			refresh.Error = "The Harness did not provide a fresh model catalog."
		}
		next.setRefresh(model, &refresh)
	}
	if seq != 0 {
		if model == "" {
			next.LastBaseSeq = seq
		} else {
			next.LastModelSeq = maps.Clone(next.LastModelSeq)
			if next.LastModelSeq == nil {
				next.LastModelSeq = map[string]uint64{}
			}
			next.LastModelSeq[model] = seq
		}
	}
	if len(next.LastModelSeq) > 0 {
		// Keep fences for the published models and bounded refresh history.
		// Arbitrary unsuccessful model IDs cannot grow durable state.
		known := map[string]bool{}
		if next.Snapshot != nil {
			for _, item := range next.Snapshot.Models {
				known[item.ID] = true
			}
		}
		for id := range next.ModelRefresh {
			known[id] = true
		}
		for id := range next.LastModelSeq {
			if !known[id] {
				next.LastModelSeq = maps.Clone(next.LastModelSeq)
				for candidate := range next.LastModelSeq {
					if !known[candidate] {
						delete(next.LastModelSeq, candidate)
					}
				}
				break
			}
		}
	}
	next.InvalidationGen = catalogGeneration(st, machine, harness)
	return commitCatalogRecord(st, key, &next)
}

func (record *catalogRecord) mergeBaseModelOptions(snapshot *InspectResult, seq uint64) {
	var previousOptions map[string][]InspectConfigOption
	if record.Snapshot != nil {
		previousOptions = make(map[string][]InspectConfigOption, len(record.Snapshot.Models))
		for _, model := range record.Snapshot.Models {
			previousOptions[model.ID] = model.ConfigOptions
		}
	}
	carryMissing := record.Snapshot != nil && !record.Invalidated && snapshot.HarnessKey == record.Snapshot.HarnessKey
	var updated map[string]uint64
	for i := range snapshot.Models {
		model := &snapshot.Models[i]
		if seq < record.LastModelSeq[model.ID] || model.ConfigOptions == nil && carryMissing {
			model.ConfigOptions = previousOptions[model.ID]
		} else if seq != 0 && model.ConfigOptions != nil {
			if updated == nil {
				updated = maps.Clone(record.LastModelSeq)
				if updated == nil {
					updated = map[string]uint64{}
				}
			}
			updated[model.ID] = seq
		}
	}
	if updated != nil {
		record.LastModelSeq = updated
	}
}

func commitCatalogRecord(st *state, key string, next *catalogRecord) error {
	if next.Snapshot != nil && errors.Is(validateInspection("catalog", next.Snapshot), errInspectionSize) {
		return errStateLimit
	}
	previous := st.CatalogRecords[key]
	if previous == nil && len(st.CatalogRecords) >= maxCatalogRecords {
		return errStateLimit
	}
	if st.CatalogRecords == nil {
		st.CatalogRecords = map[string]*catalogRecord{}
	}
	st.CatalogRecords[key] = next
	if err := validateCatalogRecords(*st); err != nil {
		if previous == nil {
			delete(st.CatalogRecords, key)
		} else {
			st.CatalogRecords[key] = previous
		}
		return err
	}
	return nil
}

func (s *Server) receiveCatalogObservation(st *state, r *http.Request, raw []byte) (int, any, error) {
	reply := func(dropped bool) (int, any, error) { return 200, map[string]bool{"ok": true, "dropped": dropped}, nil }
	session := st.Sessions[r.PathValue("sessionId")]
	if session == nil || !sessionRunsOn(session, r.PathValue("id")) {
		return reply(true)
	}
	if err := s.ensureSessionEventsLoaded(session); err != nil {
		return reply(true)
	}
	var event IncomingEvent
	if len(raw) > 128<<10 || strictDecode(raw, &event) != nil || event.Type != "catalog_observed" || !safeID(event.EventID) {
		return reply(true)
	}
	hash := digest(raw)
	if previous, ok := session.EventHashes[event.EventID]; ok {
		return reply(previous != hash)
	}
	if len(session.EventHashes)-len(session.Events) >= maxCatalogEventsPerSession {
		return reply(true)
	}
	key := catalogKey(session.Session.MachineID, session.Session.HarnessID)
	old := st.CatalogRecords[key]
	if err := s.observeSessionCatalog(st, session, event); err != nil {
		if old != nil {
			st.CatalogRecords[key] = old
		} else {
			delete(st.CatalogRecords, key)
		}
		return reply(true)
	}
	session.EventHashes[event.EventID] = hash
	return reply(false)
}

func (s *Server) observeSessionCatalog(st *state, session *sessionRecord, event IncomingEvent) error {
	if !safeID(event.EventID) || event.Text != "" {
		return invalid("Invalid catalog observation event.")
	}
	if event.CreatedAt != "" {
		if _, err := time.Parse(time.RFC3339Nano, event.CreatedAt); err != nil {
			return invalid("Event createdAt must be an RFC3339 timestamp.")
		}
	}
	var observation struct {
		OpenID         string                `json:"openId"`
		DefaultModelID string                `json:"defaultModelId,omitempty"`
		HarnessKey     string                `json:"harnessKey"`
		Capabilities   *InspectCapabilities  `json:"capabilities"`
		Models         []InspectModel        `json:"models"`
		ConfigOptions  []InspectConfigOption `json:"configOptions,omitempty"`
		ModelID        string                `json:"modelId,omitempty"`
		FetchedAt      string                `json:"fetchedAt"`
	}
	if decodeMap(event.Data, &observation) != nil || observation.Capabilities == nil || !observation.Capabilities.Models || len(observation.Models) == 0 {
		return invalid("A catalog observation requires a bounded model catalog.")
	}
	if session.CatalogOpenID == "" || observation.OpenID != session.CatalogOpenID ||
		session.CatalogGen != catalogGeneration(st, session.Session.MachineID, session.Session.HarnessID) {
		return invalid("Catalog observation belongs to a retired native session environment.")
	}
	if _, err := time.Parse(time.RFC3339Nano, observation.FetchedAt); err != nil {
		return invalid("A catalog observation requires an RFC3339 fetchedAt.")
	}
	data := &InspectResult{Kind: "catalog", HarnessKey: observation.HarnessKey, DefaultModelID: observation.DefaultModelID, Capabilities: *observation.Capabilities,
		Models: observation.Models, ConfigOptions: observation.ConfigOptions,
		Catalog: &InspectCatalogState{State: "ready", ModelID: observation.ModelID, FetchedAt: observation.FetchedAt}}
	if err := validateInspection("catalog", data); err != nil {
		return invalid(err.Error())
	}
	worker := st.Machines[executionMachineID(session)]
	machine := st.Machines[session.Session.MachineID]
	if worker == nil || machine == nil || worker.Machine.Revoked || machine.Machine.Revoked || worker.Draining ||
		session.InstanceID != worker.Machine.InstanceID || terminal(session.Session.Status) || session.Hibernated || session.Session.ArchivedAt != nil {
		return invalid("Catalog observation is from an inactive session.")
	}
	if err := s.sessionExecutionScope(st, session.Session); err != nil {
		return err
	}
	h, ok := findHarness(worker.Machine, session.Session.HarnessID)
	if !ok || data.HarnessKey != "" && !strings.HasPrefix(data.HarnessKey, h.Protocol+":") {
		return invalid("Catalog observation does not match the session Harness.")
	}
	machineID, harnessID := session.Session.MachineID, session.Session.HarnessID
	current := st.CatalogRecords[catalogKey(machineID, harnessID)]
	if current == nil || current.Snapshot == nil || current.Invalidated {
		return s.saveCatalogResult(st, machineID, harnessID, "", data, 0)
	}
	// A second live account may advertise a different set. Keep the shared
	// base stable and fill only previously unobserved schemas in one write.
	incoming := sharedCatalog(data)
	options := make(map[string][]InspectConfigOption, len(incoming.Models))
	for _, model := range incoming.Models {
		if model.ConfigOptions != nil {
			options[model.ID] = model.ConfigOptions
		}
	}
	merged := *current.Snapshot
	merged.Models = slices.Clone(merged.Models)
	changed := false
	for i := range merged.Models {
		model := &merged.Models[i]
		if model.ConfigOptions == nil && options[model.ID] != nil {
			model.ConfigOptions = options[model.ID]
			changed = true
		}
	}
	next := *current
	refresh := catalogRefreshFor(current, "")
	if refresh != nil && newerCatalogAttempt(observation.FetchedAt, refresh.LastAttemptAt) {
		next.setRefresh("", nil)
	} else if !changed {
		return nil
	}
	if changed {
		merged.ConfigOptions, _ = catalogModelOptions(&merged, merged.DefaultModelID)
		next.Snapshot = &merged
		next.Revision = min(next.Revision+1, maxCatalogRevision)
	}
	return commitCatalogRecord(st, catalogKey(machineID, harnessID), &next)
}
