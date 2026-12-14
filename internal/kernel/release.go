package kernel

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
)

func (s *Store) ApplyTx(ctx context.Context, tx pgx.Tx, a Actor, in DraftInput) (Draft, error) {
	var d Draft
	r := in.Scope
	if e := s.AuthorizeTx(ctx, tx, a, r, "config"); e != nil {
		return d, e
	}
	v, e := head(ctx, tx, r, false)
	if e != nil {
		return d, e
	}
	if v != in.BaseVersion {
		return d, configStale()
	}
	c, sum, e := s.build(ctx, tx, a, in)
	if e != nil {
		return d, e
	}
	v, e = head(ctx, tx, r, true)
	if e != nil {
		return d, e
	}
	if v != in.BaseVersion {
		return d, configStale()
	}
	d = Draft{newID("draft_"), v, hash(c), "pending", sum}
	_, e = tx.Exec(ctx, `insert into aib_automation_drafts(id,scope,scope_id,base_version,status,candidate,candidate_hash,summary,created_by,recorded_at) values($1,$2,$3,$4,'pending',$5,$6,$7,$8,$9)`, d.DraftID, r.Scope, r.ID, v, c, d.CandidateHash, sum, a.UserID, s.now())
	if e == nil && s.Notifications != nil {
		e = s.Notifications.DraftTx(ctx, tx, r, d)
	}
	return d, e
}

func (s *Store) publish(ctx context.Context, tx pgx.Tx, a Actor, c candidate, rollback *int64) (Release, error) {
	r := c.Scope
	out := Release{c.BaseVersion + 1, rollback, hash(c)}
	now := s.now()
	if rollback == nil {
		for id, v := range c.Profiles {
			_, e := tx.Exec(ctx, `insert into aib_agent_profiles values($1,$2,$3,$4,$5,$6,$7) on conflict do nothing`, r.Scope, r.ID, id, c.Manifest.Profiles[id], v, a.UserID, now)
			if e != nil {
				return out, e
			}
		}
		for id, p := range c.Protocols {
			_, e := tx.Exec(ctx, `insert into aib_protocols values($1,$2,$3,$4,$5,$6,$7,$8) on conflict do nothing`, r.Scope, r.ID, id, c.Manifest.Protocols[id], p, c.Origins[id], now, a.UserID)
			if e != nil {
				return out, e
			}
		}
	}
	_, e := tx.Exec(ctx, `insert into aib_automation_releases values($1,$2,$3,$4,$5,$6,$7)`, r.Scope, r.ID, out.Version, c.Manifest, a.UserID, now, rollback)
	if e != nil {
		return out, e
	}
	if s.Routes != nil || len(c.Manifest.Routes) > 0 {
		if e = s.Routes.ActivateTx(ctx, tx, a, r, c.Manifest.Routes); e != nil {
			return out, e
		}
	}
	_, e = tx.Exec(ctx, "update aib_automation_heads set version=$3 where scope=$1 and scope_id=$2", r.Scope, r.ID, out.Version)
	return out, e
}

func (s *Store) PublishDirectTx(ctx context.Context, tx pgx.Tx, a Actor, in DraftInput) (Release, error) {
	var out Release
	r := in.Scope
	if e := s.AuthorizeTx(ctx, tx, a, r, "publish"); e != nil {
		return out, e
	}
	v, e := head(ctx, tx, r, true)
	if e != nil {
		return out, e
	}
	if v != in.BaseVersion {
		return out, configStale()
	}
	c, _, e := s.build(ctx, tx, a, in)
	if e != nil {
		return out, e
	}
	return s.publish(ctx, tx, a, c, nil)
}

func DraftScopeTx(ctx context.Context, tx pgx.Tx, id string) (ScopeRef, error) {
	var r ScopeRef
	e := tx.QueryRow(ctx, "select scope,scope_id from aib_automation_drafts where id=$1", id).Scan(&r.Scope, &r.ID)
	if errors.Is(e, pgx.ErrNoRows) {
		return r, missing()
	}
	return r, e
}

func (s *Store) DecideDraftTx(ctx context.Context, tx pgx.Tx, a Actor, in DraftDecision) (Release, error) {
	var out Release
	r, e := DraftScopeTx(ctx, tx, in.DraftID)
	if e != nil {
		return out, e
	}
	if e = s.AuthorizeTx(ctx, tx, a, r, "publish"); e != nil {
		return out, e
	}
	v, e := head(ctx, tx, r, true)
	if e != nil {
		return out, e
	}
	var c candidate
	var status, h string
	var base int64
	e = tx.QueryRow(ctx, "select status,base_version,candidate_hash,candidate from aib_automation_drafts where id=$1 for update", in.DraftID).Scan(&status, &base, &h, &c)
	if e != nil {
		return out, e
	}
	if status != "pending" && h == in.CandidateHash && base == in.ExpectedVersion {
		return out, problem(409, "DECISION_ALREADY_RECORDED", "The draft has already been decided")
	}
	if v != in.ExpectedVersion || v != base || v != c.BaseVersion || c.Scope != r || h != in.CandidateHash || hash(c) != h || status != "pending" {
		return out, configStale()
	}
	var release *int64
	switch in.OptionID {
	case "approve":
		if e = s.check(ctx, tx, a, c, nil); e != nil {
			return out, e
		}
		out, e = s.publish(ctx, tx, a, c, nil)
		if e != nil {
			return out, e
		}
		release = &out.Version
		status = "approved"
	case "reject":
		status = "rejected"
		out = Release{v, nil, h}
	default:
		return out, invalid("Expected approve or reject")
	}
	_, e = tx.Exec(ctx, "update aib_automation_drafts set status=$2,release_version=$3 where id=$1", in.DraftID, status, release)
	if notify, ok := s.Notifications.(interface {
		DraftDecidedTx(context.Context, pgx.Tx, string, string) error
	}); ok && e == nil {
		e = notify.DraftDecidedTx(ctx, tx, in.DraftID, a.Via)
	}
	return out, e
}

func (s *Store) RollbackTx(ctx context.Context, tx pgx.Tx, a Actor, in RollbackInput) (Release, error) {
	var out Release
	r := in.Scope
	if e := s.AuthorizeTx(ctx, tx, a, r, "publish"); e != nil {
		return out, e
	}
	v, e := head(ctx, tx, r, true)
	if e != nil {
		return out, e
	}
	if in.ExpectedVersion != v {
		return out, configStale()
	}
	if in.TargetVersion < 0 || in.TargetVersion >= v {
		return out, invalid("Expected earlier release")
	}
	c, e := loadConfig(ctx, tx, r, in.TargetVersion)
	if e != nil {
		return out, e
	}
	if e = s.check(ctx, tx, a, c, nil); e != nil {
		return out, e
	}
	c.BaseVersion = v
	return s.publish(ctx, tx, a, c, &in.TargetVersion)
}

func (s *Store) Discover(ctx context.Context, a Actor, in DiscoverInput) (Inventory, error) {
	r := in.Scope
	out := Inventory{Scope: r, Items: []InventoryItem{}, DisabledKinds: []string{"skills", "mcp"}}
	err := s.read(ctx, func(tx pgx.Tx) error {
		if a.Runtime && !a.AutomationConfig {
			return forbidden()
		}
		if e := s.AuthorizeTx(ctx, tx, a, r, "read"); e != nil {
			return e
		}
		v, e := head(ctx, tx, r, false)
		if e != nil {
			return e
		}
		switch in.Kind {
		case "profiles", "protocols", "routes":
			c, e := loadConfig(ctx, tx, r, v)
			if e != nil {
				return e
			}
			ids := c.Manifest.Profiles
			if in.Kind == "protocols" {
				ids = c.Manifest.Protocols
			}
			if in.Kind == "routes" {
				ids = map[string]int64{}
				for id := range c.Manifest.Routes {
					ids[id] = v
				}
			}
			for _, id := range slices.Sorted(maps.Keys(ids)) {
				if strings.Compare(id, in.Cursor) <= 0 {
					continue
				}
				if in.Limit > 0 && len(out.Items) == in.Limit {
					out.NextCursor = out.Items[len(out.Items)-1].ID
					break
				}
				name := id
				if in.Kind == "profiles" {
					name = c.Profiles[id].Name
				}
				attrs := object{}
				if in.Kind == "protocols" {
					protocol := c.Protocols[id]
					code, _, err := c.protocolRequirements(protocol)
					if err != nil {
						return err
					}
					attrs = object{"autonomy": protocol.Autonomy, "requiresCode": code, "requiresWorkspace": code}
				}
				out.Items = append(out.Items, InventoryItem{id, name, ids[id], attrs})
			}
		case "machines", "harnesses", "models", "workspaces", "account_pools", "accountPools", "scripts", "skills", "mcp", "knowledge", "tables", "storage", "channels", "projects", "":
			out, e = s.Inventory.DiscoverTx(ctx, tx, a, in)
		default:
			return invalid("Unknown discovery kind")
		}
		out.Scope = r
		out.ConfigVersion = v
		return e
	})
	return out, err
}
