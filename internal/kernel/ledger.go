package kernel

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

//go:embed schema.sql
var Schema string

func MigrateTx(ctx context.Context, tx pgx.Tx) error {
	if _, e := tx.Exec(ctx, Schema); e != nil {
		return e
	}
	for _, p := range Templates() {
		slots := []string{}
		for _, n := range p.Nodes {
			for _, r := range []*Ref{n.Profile, n.Script} {
				if r != nil {
					slots = append(slots, r.ID)
				}
			}
		}
		slices.Sort(slots)
		if _, e := tx.Exec(ctx, "insert into aib_protocol_templates values($1,$2,$3) on conflict do nothing", p.ID, p, slots); e != nil {
			return e
		}
	}
	return nil
}

func Load(ctx context.Context, db pgutil.DB, id string, lock bool) (Case, error) {
	q := "select projection,protocol_id,config_version,protocol_snapshot,created_by from aib_cases where id=$1"
	if lock {
		q += " for update"
	}
	var c Case
	e := db.QueryRow(ctx, q, id).Scan(&c.State, &c.ProtocolID, &c.ConfigVersion, &c.Snapshot, &c.CreatedBy)
	if errors.Is(e, pgx.ErrNoRows) {
		return c, missing()
	}
	if e == nil {
		c.ChildCount = len(c.Children)
		if c.ProtocolNodes == nil {
			c.ProtocolNodes = c.Snapshot.Protocol.summary()
		}
		if c.CandidateCommit == "" && c.Candidate != "" {
			c.CandidateCommit = c.Candidate
		} else if c.Candidate == "" && c.CandidateCommit != "" {
			c.Candidate = c.CandidateCommit
		}
	}
	return c, e
}

const eventColumns = "case_id,seq,type,attempt,lease_epoch,idempotency_key,payload_hash,actor,payload,recorded_at"

func scanEvent(row pgx.Row) (Event, error) {
	var v Event
	e := row.Scan(&v.CaseID, &v.Seq, &v.Type, &v.Attempt, &v.LeaseEpoch, &v.IdempotencyKey, &v.PayloadHash, &v.Actor, &v.Payload, &v.RecordedAt)
	v.RecordedAt = v.RecordedAt.UTC()
	return v, e
}

func (s *Store) ListEvents(ctx context.Context, id string, after int64, limit int) ([]Event, error) {
	return events(ctx, pgutil.Executor(ctx, s.Pool), id, after, limit)
}

func events(ctx context.Context, db pgutil.DB, id string, after int64, limit int) ([]Event, error) {
	if after < 0 || limit < 1 || limit > 200 {
		return nil, invalid("Bad event cursor or limit")
	}
	rows, e := db.Query(ctx, "select "+eventColumns+" from aib_case_events where case_id=$1 and seq>$2 order by seq limit $3", id, after, limit)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []Event{}
	for rows.Next() {
		x, e := scanEvent(rows)
		if e != nil {
			return nil, e
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

func eventHash(v Event) string {
	var epoch int64
	if v.LeaseEpoch != nil {
		epoch = *v.LeaseEpoch
	}
	return hash(object{"actor": v.Actor, "type": v.Type, "payload": v.Payload, "attempt": v.Attempt, "leaseEpoch": epoch})
}

func key(k string) string {
	if len(k) > 200 {
		return hash(k)
	}
	return k
}

func prior(ctx context.Context, tx pgx.Tx, id, k string) (Event, error) {
	return scanEvent(tx.QueryRow(ctx, "select "+eventColumns+" from aib_case_events where case_id=$1 and idempotency_key=$2", id, key(k)))
}

func idConflict() error {
	return problem(409, "IDEMPOTENCY_CONFLICT", "Key reused with different input")
}

func system(id, typ, k string, payload any) AppendEvent {
	return AppendEvent{id, "case." + typ, key(k), ActorRef{"kernel", "kernel"}, payload, nil}
}

func (s *Store) AppendTx(ctx context.Context, tx pgx.Tx, cmd AppendEvent) (AppendResult, error) {
	c, e := Load(ctx, tx, cmd.CaseID, false)
	if e != nil {
		return AppendResult{}, e
	}
	if e = s.Access.AuthorizeEventTx(ctx, tx, c, cmd); e != nil {
		return AppendResult{}, e
	}
	c, e = Load(ctx, tx, cmd.CaseID, true)
	if e != nil {
		return AppendResult{}, e
	}
	if cmd.Actor.Kind == "session" && cmd.Type != "case.claim_recorded" && cmd.Type != "case.merged_back" {
		return AppendResult{}, forbidden()
	}
	return s.append(ctx, tx, c, cmd)
}

func (s *Store) append(ctx context.Context, tx pgx.Tx, c Case, cmd AppendEvent) (AppendResult, error) {
	var out AppendResult
	if cmd.IdempotencyKey == "" || cmd.Actor.ID == "" || cmd.Actor.Kind == "" || strings.ContainsRune(cmd.Actor.ID+cmd.Actor.Kind+cmd.IdempotencyKey+cmd.Type, 0) {
		return out, invalid("Missing actor or event key")
	}
	b, err := json.Marshal(cmd.Payload)
	if err != nil {
		return out, invalid("Invalid event payload")
	}
	b, err = CanonicalJSON(b)
	if err != nil {
		return out, err
	}
	now := s.now()
	if now.Before(c.UpdatedAt) {
		now = c.UpdatedAt
	}
	v := Event{cmd.CaseID, c.LastSeq + 1, max(1, c.Attempt), nil, cmd.Type, key(cmd.IdempotencyKey), "", cmd.Actor, b, now}
	if r := cmd.Execution; r != nil {
		v.LeaseEpoch = &r.LeaseEpoch
		v.Attempt = r.Attempt
	}
	if v.Type == "case.lease_granted" {
		epoch := c.LeaseEpoch + 1
		v.LeaseEpoch = &epoch
	}
	if c.LastSeq > 0 {
		old, e := prior(ctx, tx, c.ID, v.IdempotencyKey)
		if e == nil {
			if cmd.Execution == nil {
				v.Attempt = old.Attempt
				v.LeaseEpoch = old.LeaseEpoch
			}
			if old.PayloadHash != eventHash(v) {
				return out, idConflict()
			}
			return AppendResult{c, old, true}, nil
		}
		if !errors.Is(e, pgx.ErrNoRows) {
			return out, e
		}
	}
	if cmd.Execution == nil && (cmd.Type == "case.claim_recorded" || cmd.Type == "case.execution_finished" || cmd.Type == "case.lease_renewed") {
		return out, stale()
	}
	if cmd.Execution != nil && (c.Execution == nil || *cmd.Execution != *c.Execution) {
		return out, stale()
	}
	v.PayloadHash = eventHash(v)
	prev := c.State
	next, e := Reduce(c.Snapshot, prev, v)
	if e != nil {
		return out, e
	}
	c.State = next
	_, e = tx.Exec(ctx, "insert into aib_case_events("+eventColumns+") values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)", v.CaseID, v.Seq, v.Type, v.Attempt, v.LeaseEpoch, v.IdempotencyKey, v.PayloadHash, v.Actor, v.Payload, v.RecordedAt)
	if e != nil {
		return out, e
	}
	if v.Seq == 1 {
		_, e = tx.Exec(ctx, `insert into aib_cases(id,scope,scope_id,created_by,parent_case_id,integration_branch,protocol_id,config_version,protocol_hash,protocol_snapshot,status,node_id,last_seq,attempt,lease_epoch,lease_until,next_due_at,projection,updated_at) values($1,$2,$3,$4,nullif($5,''),nullif($6,''),$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)`, c.ID, c.Scope.Scope, c.Scope.ID, c.CreatedBy, c.ParentCaseID, c.IntegrationBranch, c.ProtocolID, c.ConfigVersion, c.ProtocolHash, c.Snapshot, c.Status, c.NodeID, c.LastSeq, c.Attempt, c.LeaseEpoch, c.LeaseUntil, c.NextDueAt, c.State, now)
	} else {
		_, e = tx.Exec(ctx, `update aib_cases set status=$2,node_id=$3,last_seq=$4,attempt=$5,lease_epoch=$6,lease_until=$7,next_due_at=$8,projection=$9,updated_at=$10 where id=$1`, c.ID, c.Status, c.NodeID, c.LastSeq, c.Attempt, c.LeaseEpoch, c.LeaseUntil, c.NextDueAt, c.State, now)
	}
	if e != nil {
		return out, e
	}
	if _, e = tx.Exec(ctx, "update aib_case_inbox set last_seq=$2,updated_at=$3 where case_id=$1", c.ID, c.LastSeq, now); e != nil {
		return out, e
	}
	if e = s.effects(ctx, tx, c, prev, v); e != nil {
		return out, e
	}
	if c.needsPacket(c.Snapshot) {
		d := c.packet(c.Snapshot)
		res, err := s.append(ctx, tx, c, system(c.ID, "decision_requested", "packet:"+d.ID, d))
		if err != nil {
			return out, err
		}
		c = res.Case
	}
	return AppendResult{c, v, false}, nil
}

func (s *Store) RecordDecisionTx(ctx context.Context, tx pgx.Tx, a Actor, id string, in DecisionInput, _ string) (AppendResult, error) {
	var out AppendResult
	c, e := Load(ctx, tx, id, false)
	if e != nil {
		return out, e
	}
	if e = s.AuthorizeTx(ctx, tx, a, c.Scope, "decision"); e != nil {
		return out, e
	}
	c, e = Load(ctx, tx, id, true)
	if e != nil {
		return out, e
	}
	k := "decision:" + in.PacketID
	if in.PacketID != fmt.Sprintf("%s:%d", id, in.ExpectedSeq) {
		return out, conflict("Packet sequence mismatch")
	}
	v, e := prior(ctx, tx, id, k)
	if e == nil {
		var d Decision
		if e = json.Unmarshal(v.Payload, &d); e != nil {
			return out, e
		}
		if d.OptionID != in.OptionID {
			return out, problem(409, "DECISION_ALREADY_RECORDED", "A different option was already recorded")
		}
		return AppendResult{c, v, true}, nil
	}
	if !errors.Is(e, pgx.ErrNoRows) {
		return out, e
	}
	if c.Packet == nil || c.Packet.ID != in.PacketID {
		return out, conflict("Packet expired")
	}
	return s.append(ctx, tx, c, AppendEvent{id, "case.decision_recorded", k, ActorRef{"user", a.UserID}, Decision{in.PacketID, in.OptionID, in.Comment, a.Via}, nil})
}

func validateCaseText(cmd CreateCase) error {
	if strings.TrimSpace(cmd.Title) == "" || len(cmd.Title) > 512 || strings.TrimSpace(cmd.Objective) == "" || len(cmd.Objective) > 65536 {
		return invalid("Expected bounded title and objective")
	}
	return nil
}
func (s *Store) CreateTx(ctx context.Context, tx pgx.Tx, cmd CreateCase) (Case, error) {
	var c Case
	a := cmd.Actor
	r := cmd.Scope
	if e := s.AuthorizeTx(ctx, tx, a, r, "write"); e != nil {
		return c, e
	}
	if err := validateCaseText(cmd); err != nil {
		return c, err
	}
	v, e := head(ctx, tx, r, false)
	if e != nil {
		return c, e
	}

	var parent Case
	var ceiling Settings
	if cmd.ParentCaseID != "" {
		parent, e = Load(ctx, tx, cmd.ParentCaseID, true)
		if e != nil {
			return c, e
		}
		if a.Runtime && (a.Execution == nil || parent.Execution == nil || *a.Execution != *parent.Execution || !parent.Dispatched || !s.now().Before(*parent.LeaseUntil)) {
			return c, stale()
		}
		if parent.Scope != r || cmd.ChildKey == "" {
			return c, forbidden()
		}
		k := "spawn:" + cmd.ChildKey
		priorEvent, err := prior(ctx, tx, parent.ID, k)
		if err == nil {
			var x ChildCreated
			if err = json.Unmarshal(priorEvent.Payload, &x); err != nil {
				return c, err
			}
			child, err := Load(ctx, tx, x.ChildID, false)
			if err != nil {
				return c, err
			}
			if child.Origin.OriginKey != childHash(cmd) {
				return c, idConflict()
			}
			return child, nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return c, err
		}
		ceiling = parent.Snapshot.Profiles[parent.NodeID]
		if parent.Status != "running" || parent.Frozen || !ceiling.CanSpawnChild || !parent.Dispatched {
			return c, forbidden()
		}
		cmd.WorkspaceID = parent.WorkspaceID
		cmd.Origin = Origin{Kind: "child", OriginKey: childHash(cmd)}
		v = parent.ConfigVersion
		seen := map[string]bool{}
		for _, dep := range cmd.DependsOn {
			if seen[dep] || parent.Children[dep].ChildID == "" {
				return c, bad("Dependencies must be distinct existing siblings")
			}
			seen[dep] = true
		}
	} else if len(cmd.DependsOn) > 0 {
		return c, bad("Root cannot depend on siblings")
	}
	cfg, e := loadConfig(ctx, tx, r, v)
	if e != nil {
		return c, e
	}
	snap, e := s.compile(ctx, tx, a, cfg, cmd.ProtocolID, cmd.Overrides)
	if e != nil {
		return c, e
	}
	snap.WorkspaceID = cmd.WorkspaceID
	workspace := snap.Code
	for _, n := range snap.Protocol.Nodes {
		workspace = workspace || n.RunOn == "workspace"
	}
	if workspace || cmd.WorkspaceID != "" {
		if cmd.WorkspaceID == "" {
			return c, bad("Workspace required")
		}
		snap.Repo, e = s.Assets.WorkspaceTx(ctx, tx, a, r, cmd.WorkspaceID)
		if e != nil {
			return c, e
		}
	}
	if parent.ID != "" {
		if snap.Code && (parent.BaseCommit == "" || parent.IntegrationHead == "") {
			return c, conflict("Pin the parent base and integration branch first")
		}
		if snap.Repo != parent.Snapshot.Repo || snap.Code && !ceiling.CanWriteCode {
			return c, forbidden()
		}
		for _, profile := range snap.Profiles {
			if !within(profile, ceiling) {
				return c, forbidden()
			}
		}
	}
	return s.insertCase(ctx, tx, cmd, snap, v, parent)
}
func (s *Store) insertCase(ctx context.Context, tx pgx.Tx, cmd CreateCase, snap ProtocolSnapshot, v int64, parent Case) (Case, error) {
	var c Case
	id := newID("case_")
	a, r := cmd.Actor, cmd.Scope
	branch := ""
	if snap.Code {
		branch = "aib/case-" + id
	}
	if cmd.Origin.Kind != "route" && cmd.RunAs != "" && cmd.RunAs != a.UserID {
		return c, forbidden()
	}
	if cmd.RunAs == "" {
		cmd.RunAs = a.UserID
	}
	if cmd.Origin.Kind == "" {
		cmd.Origin.Kind = "direct"
	}
	x := Created{cmd.Title, cmd.Objective, cmd.RunAs, cmd.Origin, hash(snap), r, cmd.ParentCaseID, append([]string{}, cmd.DependsOn...), branch}
	c = Case{ProtocolID: cmd.ProtocolID, ConfigVersion: v, CreatedBy: a.UserID, Snapshot: snap}
	res, e := s.append(ctx, tx, c, AppendEvent{id, "case.created", "create", ActorRef{"user", a.UserID}, x, nil})
	if e != nil {
		return c, e
	}
	c = res.Case
	if parent.ID != "" {
		for _, dep := range cmd.DependsOn {
			if _, e = tx.Exec(ctx, "insert into aib_case_dependencies values($1,$2,$3)", parent.ID, id, dep); e != nil {
				return c, e
			}
		}
		if _, e = s.append(ctx, tx, parent, system(parent.ID, "child_created", "spawn:"+cmd.ChildKey, ChildCreated{id})); e != nil {
			return c, e
		}
		if snap.Code && !snap.WaitParent {
			pinned, err := s.append(ctx, tx, c, system(c.ID, "base_pinned", "parent-base:"+parent.ID, Base{snap.Repo, c.WorkspaceID, parent.BaseCommit, branch}))
			if err != nil {
				return c, err
			}
			c = pinned.Case
		}
		if len(cmd.DependsOn) > 0 || snap.WaitParent {
			e = addEffect(ctx, tx, c, "dependencies", object{})
		}
	}
	if e == nil && snap.SeedCount > 0 && snap.Code && c.QueueReason != "dependencies" {
		e = addEffect(ctx, tx, c, "case_prepare", object{})
	}
	return c, e
}

func childHash(x CreateCase) string {
	return hash([]any{x.Actor.UserID, x.ProtocolID, x.Title, x.Objective, append([]string{}, x.DependsOn...), cloneOverrides(x.Overrides)})
}

func cloneOverrides(x map[string]Override) map[string]Override {
	if x == nil {
		return map[string]Override{}
	}
	return x
}

func Replay(p ProtocolSnapshot, events []Event) (State, error) {
	var s State
	for _, v := range events {
		if _, err := parse(v.Payload); err != nil {
			return s, err
		}
		if v.PayloadHash != eventHash(v) {
			return s, conflict("Event hash mismatch")
		}
		next, e := Reduce(p, s, v)
		if e != nil {
			return s, e
		}
		s = next
	}
	return s, nil
}
