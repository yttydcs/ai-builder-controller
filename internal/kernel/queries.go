package kernel

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
	"golang.org/x/text/unicode/norm"
)

type Query struct {
	AllLevels                              bool
	Scope                                  ScopeRef
	Kind, ID, Cursor, Status, ParentCaseID string
	Limit                                  int
	AfterSeq                               int64
}

func cursor(t time.Time, id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(t.Format(time.RFC3339Nano) + " " + id))
}

func (s *Store) Query(ctx context.Context, a Actor, q Query) (any, error) {
	var value any
	e := s.read(ctx, func(tx pgx.Tx) error {
		r := q.Scope
		var c Case
		var e error
		if q.ID != "" {
			if q.Kind == "draft" {
				r, e = DraftScopeTx(ctx, tx, q.ID)
			} else {
				c, e = Load(ctx, tx, q.ID, false)
				r = c.Scope
			}
			if e != nil {
				return e
			}
		}
		if q.Kind != "inbox" {
			if e = s.AuthorizeTx(ctx, tx, a, r, "read"); e != nil {
				return e
			}
		}
		if q.Limit < 1 || q.Limit > 200 {
			return invalid("Limit must be 1–200")
		}
		switch q.Kind {
		case "protocols":
			value, e = s.protocols(ctx, tx, r)
			return e
		case "events":
			items, e := events(ctx, tx, c.ID, q.AfterSeq, q.Limit)
			if e != nil {
				return e
			}
			after := q.AfterSeq
			for i, v := range items {
				after = v.Seq
				if a.Runtime {
					switch v.Type {
					case "case.lease_granted", "case.agent_dispatched":
						items[i].Payload = raw(object{"redacted": true})
					}
				}
			}
			value = object{"items": items, "nextAfterSeq": after}
			return nil
		case "detail":
			children := []CaseCard{}
			for _, id := range sorted(c.Children) {
				child, e := Load(ctx, tx, id, false)
				if e != nil {
					return e
				}
				children = append(children, child.CaseCard)
			}
			m := object{"case": c.CaseCard, "protocolId": c.ProtocolID, "protocolHash": c.ProtocolHash, "configVersion": c.ConfigVersion, "children": children, "dependsOn": c.DependsOn}
			if c.Packet != nil {
				m["decisionPacket"] = c.Packet
			}
			if c.Candidate != "" {
				m["candidate"] = c.Candidate
				m["candidateCommit"] = c.Candidate
			}
			if c.CompletionReason != "" {
				m["completionReason"] = c.CompletionReason
			}
			if c.IntegrationBranch != "" {
				m["integrationBranch"] = c.IntegrationBranch
			}
			if c.MergedBackCommit != "" {
				m["mergedBackCommit"] = c.MergedBackCommit
			}
			if c.MergedBackBranch != "" {
				m["mergedBackBranch"] = c.MergedBackBranch
			}
			if s.Metrics != nil {
				metrics, err := s.Metrics.CaseMetricsTx(ctx, tx, c.ID, s.now())
				if err != nil {
					return err
				}
				m["metrics"] = metrics
			}
			value = m
			return nil
		case "draft":
			var d Draft
			var candidate json.RawMessage
			e = tx.QueryRow(ctx, "select id,base_version,candidate_hash,status,summary,candidate from aib_automation_drafts where id=$1", q.ID).Scan(&d.DraftID, &d.BaseVersion, &d.CandidateHash, &d.Status, &d.SummaryCard, &candidate)
			value = struct {
				Draft
				Candidate json.RawMessage `json:"candidate"`
			}{d, candidate}
			return e
		}
		var at *time.Time
		id := ""
		if q.Cursor != "" && q.Kind != "releases" {
			b, e := base64.RawURLEncoding.DecodeString(q.Cursor)
			stamp, k, ok := strings.Cut(string(b), " ")
			t, err := time.Parse(time.RFC3339Nano, stamp)
			if e != nil || !ok || err != nil || k == "" {
				return invalid("Invalid cursor")
			}
			id = k
			at = &t
		}
		var rows pgx.Rows
		switch q.Kind {
		case "cases":
			rows, e = tx.Query(ctx, `select updated_at,id,case when projection ? 'protocolNodes' then projection else projection || jsonb_build_object('protocol',protocol_snapshot->'protocol') end from aib_cases where scope=$1 and scope_id=$2 and ($3='' or status=$3) and ($8 or coalesce(parent_case_id,'')=$4) and ($5::timestamptz is null or (updated_at,id)<($5,$6)) order by updated_at desc,id desc limit $7`, r.Scope, r.ID, q.Status, q.ParentCaseID, at, id, q.Limit+1, q.AllLevels)
		case "inbox":
			rows, e = tx.Query(ctx, `select i.updated_at,i.case_id,jsonb_build_object('caseId',i.case_id,'lastSeq',i.last_seq,'readSeq',i.read_seq,'case',c.projection) from aib_case_inbox i join aib_cases c on c.id=i.case_id where user_id=$1 and ($2::timestamptz is null or (i.updated_at,i.case_id)<($2,$3)) order by i.updated_at desc,i.case_id desc limit $4`, a.UserID, at, id, q.Limit+1)
		case "drafts":
			rows, e = tx.Query(ctx, `select recorded_at,id,jsonb_build_object('draftId',id,'status',status,'summaryCard',summary,'baseVersion',base_version,'candidateHash',candidate_hash) from aib_automation_drafts where scope=$1 and scope_id=$2 and ($3='' or status=$3) and ($4::timestamptz is null or (recorded_at,id)<($4,$5)) order by recorded_at desc,id desc limit $6`, r.Scope, r.ID, q.Status, at, id, q.Limit+1)
		case "releases":
			var v *int64
			if q.Cursor != "" {
				n, err := strconv.ParseInt(q.Cursor, 10, 64)
				if err != nil {
					return invalid("Invalid cursor")
				}
				v = &n
			}
			rows, e = tx.Query(ctx, `select recorded_at,version::text,jsonb_build_object('version',version,'rollbackOf',rollback_of,'approvedBy',approved_by,'recordedAt',recorded_at,'manifest',manifest) from aib_automation_releases where scope=$1 and scope_id=$2 and ($3::bigint is null or version<$3) order by version desc limit $4`, r.Scope, r.ID, v, q.Limit+1)
		default:
			return invalid("Unknown query")
		}
		if e != nil {
			return e
		}
		defer rows.Close()
		items := []any{}
		next := ""
		last := ""
		type entry struct {
			CaseID  string   `json:"caseId"`
			LastSeq int64    `json:"lastSeq"`
			ReadSeq int64    `json:"readSeq"`
			Case    CaseCard `json:"case"`
		}
		for rows.Next() {
			if len(items) == q.Limit {
				next = last
				break
			}
			var t time.Time
			var data json.RawMessage
			if e = rows.Scan(&t, &id, &data); e != nil {
				return e
			}
			last = cursor(t, id)
			switch q.Kind {
			case "cases":
				var card struct {
					CaseCard
					Candidate string `json:"candidate"`
					Protocol  Protocol
					Children  map[string]json.RawMessage
				}
				if e = json.Unmarshal(data, &card); e != nil {
					return e
				}
				card.ChildCount = len(card.Children)
				if card.ProtocolNodes == nil {
					card.ProtocolNodes = card.Protocol.summary()
				}
				if card.CandidateCommit == "" && card.Candidate != "" {
					card.CandidateCommit = card.Candidate
				}
				items = append(items, card.CaseCard)
			case "inbox":
				var v entry
				if e = json.Unmarshal(data, &v); e != nil {
					return e
				}
				if v.Case.CandidateCommit == "" {
					var legacy struct {
						Case struct {
							Candidate string `json:"candidate"`
						} `json:"case"`
					}
					if json.Unmarshal(data, &legacy) == nil && legacy.Case.Candidate != "" {
						v.Case.CandidateCommit = legacy.Case.Candidate
					}
				}
				items = append(items, v)
			default:
				if q.Kind == "releases" {
					last = id
				}
				items = append(items, data)
			}
		}
		rows.Close()
		if e = rows.Err(); e != nil {
			return e
		}
		if q.Kind == "inbox" {
			visible := []any{}
			for _, v := range items {
				err := s.AuthorizeTx(ctx, tx, a, v.(entry).Case.Scope, "read")
				var p *contract.Problem
				if errors.As(err, &p) && (p.Status == 403 || p.Status == 404) {
					continue
				}
				if err != nil {
					return err
				}
				visible = append(visible, v)
			}
			items = visible
		}
		value = object{"items": items, "nextCursor": next}
		return nil
	})
	return value, e
}

func (s *Store) ReadInboxTx(ctx context.Context, tx pgx.Tx, a Actor, id string, seq int64) error {
	c, e := Load(ctx, tx, id, false)
	if e != nil {
		return e
	}
	if e = s.AuthorizeTx(ctx, tx, a, c.Scope, "read"); e != nil {
		return e
	}
	tag, e := tx.Exec(ctx, "update aib_case_inbox set read_seq=greatest(read_seq,$3) where user_id=$1 and case_id=$2 and $3 between 0 and last_seq", a.UserID, id, seq)
	if e != nil {
		return e
	}
	if tag.RowsAffected() == 0 {
		return missing()
	}
	return nil
}

func ResolveProject(projects []VisibleProject, query string, byID bool) (VisibleProject, error) {
	name := norm.NFC.String(strings.TrimSpace(query))
	matches := []VisibleProject{}
	for _, p := range projects {
		if name == "" {
			continue
		}
		ok := p.ProjectID == name
		if !byID {
			for _, v := range append([]string{p.Name, p.ProjectID}, p.Aliases...) {
				ok = ok || strings.EqualFold(norm.NFC.String(strings.TrimSpace(v)), name)
			}
		}
		if ok {
			p.Aliases = nil
			matches = append(matches, p)
		}
	}
	if len(matches) == 0 && byID {
		return VisibleProject{}, missing()
	}
	if len(matches) != 1 {
		return VisibleProject{}, &contract.Problem{Status: 409, Code: "PROJECT_CONFIRMATION_REQUIRED", Message: "Choose a project", Details: object{"candidates": matches}}
	}
	if !matches[0].Writable {
		return VisibleProject{}, problem(403, "PROJECT_WRITE_REQUIRED", "Project write access is required")
	}
	return matches[0], nil
}

func (s *Store) DelegateTx(ctx context.Context, tx pgx.Tx, p PersonalPrincipal, in DelegateInput) (any, error) {
	if p.OriginKey == "" || p.Runtime && (!p.Resident || !p.ProjectDelegate || p.Scope.Scope != "personal" || p.Execution != nil) {
		return nil, forbidden()
	}
	if e := s.Delegation.AuthorizeProjectWriteTx(ctx, tx, p, in.ProjectID); e != nil {
		return nil, e
	}
	if e := pgutil.LockTransactionKey(ctx, tx, "delegate", hash([]string{p.UserID, p.OriginKey})); e != nil {
		return nil, e
	}
	var id string
	e := tx.QueryRow(ctx, "select case_id from aib_case_inbox where user_id=$1 and origin_key=$2", p.UserID, p.OriginKey).Scan(&id)
	if errors.Is(e, pgx.ErrNoRows) {
		cmd, err := s.Delegation.ProjectCaseInputTx(ctx, tx, p, in)
		if err != nil {
			return nil, err
		}
		if cmd.Scope != (ScopeRef{"project", in.ProjectID}) || cmd.ProtocolID == "" {
			return nil, bad("Specify a published project protocol")
		}
		cmd.Actor = Actor{UserID: p.UserID}
		cmd.RunAs = p.UserID
		cmd.Title = in.Title
		cmd.Objective = in.Objective
		cmd.Origin = Origin{Kind: "delegation", OriginKey: hash(in)}
		c, err := s.CreateTx(ctx, tx, cmd)
		if err != nil {
			return nil, err
		}
		id = c.ID
		_, e = tx.Exec(ctx, "insert into aib_case_inbox values($1,$2,$3,$4,0,$5)", p.UserID, id, p.OriginKey, c.LastSeq, c.UpdatedAt)
	} else if e == nil {
		c, err := Load(ctx, tx, id, false)
		if err != nil {
			return nil, err
		}
		if c.Origin.OriginKey != hash(in) {
			return nil, idConflict()
		}
	}
	return object{"caseId": id, "projectId": in.ProjectID, "inboxRef": fmt.Sprintf("/api/v1/my/case-inbox/%s", id)}, e
}
