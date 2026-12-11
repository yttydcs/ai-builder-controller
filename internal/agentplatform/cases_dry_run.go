package agentplatform

import (
	"context"
	"sort"
	"time"
)

type caseReplaySample struct {
	ActiveKey      string `json:"activeKey"`
	Title          string `json:"title"`
	Occurrences    int    `json:"occurrences"`
	EstimatedWakes int    `json:"estimatedWakes"`
	Severity       string `json:"severity"`
	history        []time.Time
	pending        *time.Time
}

type caseReplayResult struct {
	SinceHours        int                `json:"sinceHours"`
	ScannedEvents     int                `json:"scannedEvents"`
	MatchedEvents     int                `json:"matchedEvents"`
	CasesCreated      int                `json:"casesCreated"`
	MergedOccurrences int                `json:"mergedOccurrences"`
	EstimatedWakes    int                `json:"estimatedWakes"`
	HumanInterrupts   int                `json:"humanInterrupts"`
	SampleCases       []caseReplaySample `json:"sampleCases"`
}

func (s *Server) dryRunCases(ctx context.Context, a caseIdentity, raw []byte) (int, any, error) {
	var in struct {
		Scope      string    `json:"scope"`
		ProjectID  string    `json:"projectId"`
		AgentID    string    `json:"agentId"`
		SinceHours int       `json:"sinceHours"`
		Mode       *DutyMode `json:"mode"`
	}
	if err := decodeBody(raw, &in); err != nil {
		return 0, nil, err
	}
	scope, err := messageScope(in.Scope, in.ProjectID)
	if err != nil {
		return 0, nil, err
	}
	if err = a.access(scope, in.ProjectID, a.user, false); err != nil {
		return 0, nil, err
	}
	if in.AgentID != "" {
		s.store.mu.Lock()
		resident := s.store.state.ResidentAgents[in.AgentID]
		allowed := resident != nil && resident.Scope == scope && resident.ProjectID == in.ProjectID &&
			residentAccess(&s.store.state, resident, a.user, false) == nil
		s.store.mu.Unlock()
		if !allowed {
			return 0, nil, missing()
		}
	}
	if in.Mode == nil {
		return 0, nil, invalid("mode is required for a dry run.")
	}
	if err = in.Mode.normalize(scope, in.ProjectID); err != nil {
		return 0, nil, err
	}
	if in.SinceHours == 0 {
		in.SinceHours = 168
	}
	if in.SinceHours < 1 || in.SinceHours > 24*365 {
		return 0, nil, invalid("sinceHours must be between 1 and 8760.")
	}
	now := s.now().UTC()
	rows, err := s.messages.pg.Query(ctx, `SELECT e.id,e.source_id,e.event_type,e.subject_kind,e.subject_id,e.summary,e.severity,e.circuit_broken,e.created_at,s.origin_kind,s.origin_ref
FROM aib_events e JOIN aib_event_sources s ON s.id=e.source_id
WHERE e.scope=$1 AND e.project_id=$2 AND ($1<>'personal' OR s.owner_id=$3) AND e.created_at BETWEEN $4 AND $5
AND e.subject_kind<>'case' ORDER BY e.created_at,e.id`, scope, in.ProjectID, a.user, now.Add(-time.Duration(in.SinceHours)*time.Hour), now)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	result := caseReplayResult{SinceHours: in.SinceHours, SampleCases: []caseReplaySample{}}
	cases := map[string]*caseReplaySample{}
	for rows.Next() {
		var e PlatformEvent
		var src EventSource
		if err = rows.Scan(&e.ID, &src.ID, &e.EventType, &e.SubjectKind, &e.SubjectID, &e.Summary, &e.Severity, &e.CircuitBroken, &e.CreatedAt, &src.originKind, &src.originRef); err != nil {
			return 0, nil, err
		}
		result.ScannedEvents++
		if dutyIntakeMatches(*in.Mode, src, e) {
			result.count(e, *in.Mode, cases)
		}
	}
	if err = rows.Err(); err != nil {
		return 0, nil, err
	}
	for _, c := range cases {
		c.flush(now)
		result.EstimatedWakes += c.EstimatedWakes
		result.SampleCases = append(result.SampleCases, *c)
	}
	sort.Slice(result.SampleCases, func(i, j int) bool {
		a, b := result.SampleCases[i], result.SampleCases[j]
		if a.Occurrences != b.Occurrences {
			return a.Occurrences > b.Occurrences
		}
		return a.ActiveKey < b.ActiveKey
	})
	result.SampleCases = result.SampleCases[:min(20, len(result.SampleCases))]
	if in.Mode.Acceptance.AutonomyLevel != "L2" {
		result.HumanInterrupts = result.CasesCreated
	}
	return 200, result, nil
}

func (r *caseReplayResult) count(e PlatformEvent, m DutyMode, cases map[string]*caseReplaySample) {
	r.MatchedEvents++
	key := caseActiveKey(m, e)
	c := cases[key]
	if c == nil {
		c = &caseReplaySample{ActiveKey: key, Title: caseSignalTitle(e)}
		cases[key] = c
		r.CasesCreated++
	} else {
		r.MergedOccurrences++
	}
	if c.pending != nil && c.pending.Before(e.CreatedAt) {
		c.flush(e.CreatedAt)
	}
	c.Occurrences++
	if severityRank(e.Severity) > severityRank(c.Severity) {
		c.Severity = e.Severity
	}
	if c.pending == nil && (len(c.history) == 0 || !c.history[len(c.history)-1].Equal(e.CreatedAt)) {
		projection := Case{mode: m, wakeHistory: c.history}
		due := projection.wakeTime(e.CreatedAt)
		c.history, c.pending = projection.wakeHistory, &due
	}
	c.flush(e.CreatedAt)
}

func (c *caseReplaySample) flush(until time.Time) {
	if c.pending != nil && !c.pending.After(until) {
		c.history = append(c.history, *c.pending)
		c.EstimatedWakes++
		c.pending = nil
	}
}
