package messaging

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type ProtocolConfig struct {
	ActiveKey struct {
		Fields []string `json:"fields"`
	} `json:"activeKey"`
	CoalesceSeconds int `json:"coalesceSeconds"`
	CooldownSeconds int `json:"cooldownSeconds"`
}
type ProtocolTarget struct {
	TargetKind string         `json:"targetKind"`
	TargetID   string         `json:"targetId"`
	Enabled    bool           `json:"enabled"`
	Config     ProtocolConfig `json:"targetConfig"`
}
type ProtocolSource struct {
	SourceKind string   `json:"sourceKind"`
	SourceRef  string   `json:"sourceRef"`
	EventTypes []string `json:"eventTypes"`
	Severities []string `json:"severities"`
}
type ProtocolRoute struct {
	ID        string           `json:"id"`
	Scope     string           `json:"scope"`
	ProjectID string           `json:"projectId,omitempty"`
	Name      string           `json:"name"`
	Enabled   bool             `json:"enabled"`
	Sources   []ProtocolSource `json:"sources"`
	Targets   []ProtocolTarget `json:"targets"`
}

func automationOnly() error {
	return problem(422, "USE_AUTOMATION_CONFIG", "Publish protocol routes through an automation draft.")
}
func routeInvalid() error {
	return problem(422, "INVALID_PROTOCOL", "Invalid protocol route or source binding.")
}
func ParseProtocolRoute(raw json.RawMessage) (ProtocolRoute, error) {
	var r ProtocolRoute
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if !json.Valid(raw) || d.Decode(&r) != nil || !safeID(r.ID) || strings.TrimSpace(r.Name) == "" || len(r.Sources) == 0 || len(r.Targets) == 0 {
		return r, routeInvalid()
	}
	for _, s := range r.Sources {
		for _, severity := range s.Severities {
			if !ValidEventSeverity(severity) || severity == "" {
				return r, routeInvalid()
			}
		}
		for _, event := range s.EventTypes {
			if strings.TrimSpace(event) == "" {
				return r, routeInvalid()
			}
		}
		if s.SourceKind != "event_source" || !safeID(s.SourceRef) {
			return r, routeInvalid()
		}
	}
	seen := map[string]bool{}
	for _, t := range r.Targets {
		c := t.Config
		f := c.ActiveKey.Fields
		if t.TargetKind != "protocol" || t.TargetID == "" || seen[t.TargetID] || len(f) < 1 || len(f) > 4 || c.CoalesceSeconds < 0 || c.CoalesceSeconds > 86400 || c.CooldownSeconds < 0 || c.CooldownSeconds > 86400 {
			return r, routeInvalid()
		}
		seen[t.TargetID] = true
		for i, k := range f {
			if !slices.Contains([]string{"sourceId", "eventType", "subjectId", "originRef"}, k) || slices.Contains(f[:i], k) {
				return r, routeInvalid()
			}
		}
	}
	return r, nil
}
func digestFields(fields ...string) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(fields); err != nil {
		panic(err)
	}
	sum := sha256.Sum256(bytes.TrimSuffix(buf.Bytes(), []byte("\n")))
	return hex.EncodeToString(sum[:])
}
func (r ProtocolRoute) routeID(owner string) string {
	if r.Scope != "personal" {
		owner = ""
	}
	return "route_" + digestFields(r.Scope, r.ProjectID, owner, r.ID)
}
func (t ProtocolTarget) BindingID(route string) string {
	return "rtgt_" + digestFields(append([]string{route, t.TargetID}, t.Config.ActiveKey.Fields...)...)
}
func (c ProtocolConfig) Key(source, event, subject, origin string) string {
	values := map[string]string{"sourceId": source, "eventType": event, "subjectId": subject, "originRef": origin}
	var fields []string
	for _, k := range c.ActiveKey.Fields {
		if values[k] == "" {
			return ""
		}
		fields = append(fields, values[k])
	}
	return digestFields(fields...)
}
func (r ProtocolRoute) Matches(source, event, severity string) bool {
	for _, s := range r.Sources {
		if r.Enabled && s.SourceRef == source && (len(s.EventTypes) == 0 || slices.Contains(s.EventTypes, event)) && (len(s.Severities) == 0 || slices.Contains(s.Severities, severity)) {
			return true
		}
	}
	return false
}
func (r ProtocolRoute) ValidateTx(ctx context.Context, tx pgx.Tx, scope, project, owner string) error {
	if r.Scope != scope || r.ProjectID != project {
		return routeInvalid()
	}
	for _, s := range r.Sources {
		var ok bool
		if e := tx.QueryRow(ctx, "select exists(select from aib_event_sources where id=$1 and scope=$2 and project_id=$3 and ($2<>'personal' or owner_id=$4) and deleted_at is null)", s.SourceRef, scope, project, owner).Scan(&ok); e != nil {
			return e
		}
		if !ok {
			return routeInvalid()
		}
	}
	return nil
}
func (r ProtocolRoute) PublishTx(ctx context.Context, tx pgx.Tx, user string, version int64, now time.Time) error {
	id := r.routeID(user)
	_, e := tx.Exec(ctx, `insert into aib_message_routes(id,scope,project_id,owner_id,name,enabled,version,config_version,created_at,updated_at) values($1,$2,$3,$4,$5,$6,$7,$7,$8,$8)`, id, r.Scope, r.ProjectID, user, r.Name, r.Enabled, version, now)
	if e != nil {
		return e
	}
	for i, s := range r.Sources {
		_, e = tx.Exec(ctx, `insert into aib_route_sources(id,route_id,source_kind,source_ref,event_types,severities,created_at) values($1,$2,$3,$4,$5,$6,$7)`, fmt.Sprintf("%s_%d", id, i), id, s.SourceKind, s.SourceRef, nonnilStrings(s.EventTypes), nonnilStrings(s.Severities), now)
		if e != nil {
			return e
		}
	}
	for _, t := range r.Targets {
		_, e = tx.Exec(ctx, `insert into aib_route_targets(id,route_id,target_kind,target_id,target_config,authorized_by,enabled,created_at,updated_at) values($1,$2,'protocol',$3,$4,$5,$6,$7,$7)`, t.BindingID(id), id, t.TargetID, t.Config, user, t.Enabled, now)
		if e != nil {
			return e
		}
	}
	return nil
}
