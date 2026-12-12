package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/ai-builder/controller/internal/capabilities/messaging"
	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/kernel"
	"github.com/ai-builder/controller/internal/pgutil"

	"github.com/jackc/pgx/v5"
)

func (a *App) wakeCases() {
	select {
	case a.caseWake <- struct{}{}:
	default:
	}
}
func disabledMessaging() error {
	return contract.NewProblem(422, "CAPABILITY_DISABLED", "Enable Messaging to publish protocol routes.")
}
func (p *casePorts) ValidateRouteTx(ctx context.Context, tx pgx.Tx, a kernel.Actor, s kernel.ScopeRef, raw json.RawMessage, versions map[string]int64) error {
	if p.app.messageStore == nil {
		return disabledMessaging()
	}
	r, e := messaging.ParseProtocolRoute(raw)
	if e != nil {
		return e
	}
	for _, t := range r.Targets {
		if versions[t.TargetID] < 1 {
			return pinnedAsset()
		}
	}
	return r.ValidateTx(ctx, tx, s.Scope, projectID(s), a.UserID)
}
func (p *casePorts) ActivateTx(ctx context.Context, tx pgx.Tx, a kernel.Actor, s kernel.ScopeRef, routes map[string]json.RawMessage) error {
	db := p.app.messageStore
	if db == nil {
		if len(routes) > 0 {
			return disabledMessaging()
		}
		return nil
	}
	var version int64
	if e := tx.QueryRow(ctx, "select version+1 from aib_automation_heads where scope=$1 and scope_id=$2", s.Scope, s.ID).Scan(&version); e != nil {
		return e
	}
	_, e := tx.Exec(ctx, `delete from aib_message_routes where config_version>0 and scope=$1 and project_id=$2 and ($1<>'personal' or owner_id=$3)`, s.Scope, projectID(s), a.UserID)
	if e != nil {
		return e
	}
	for _, raw := range routes {
		r, e := messaging.ParseProtocolRoute(raw)
		if e != nil {
			return e
		}
		if e = r.ValidateTx(ctx, tx, s.Scope, projectID(s), a.UserID); e != nil {
			return e
		}
		if e = r.PublishTx(ctx, tx, a.UserID, version, p.cfg.Now()); e != nil {
			return e
		}
	}
	rows, e := tx.Query(ctx, `update aib_route_case_keys k set pending_until=null where scope=$1 and scope_id=$2 and pending_until is not null and not exists(select from aib_route_targets t join aib_message_routes r on r.id=t.route_id where t.id=k.target_id and r.enabled and t.enabled) returning case_id`, s.Scope, s.ID)
	if e != nil {
		return e
	}
	ids, e := pgx.CollectRows(rows, pgx.RowTo[string])
	if e != nil {
		return e
	}
	for _, id := range ids {
		c, e := kernel.Load(ctx, tx, id, true)
		if e != nil {
			return e
		}
		if c.QueueReason == "route" {
			_, e = p.store.AppendTx(ctx, tx, kernel.AppendEvent{CaseID: id, Type: "case.blocked", Actor: kernel.ActorRef{Kind: "user", ID: a.UserID}, IdempotencyKey: fmt.Sprintf("disabled:%d", version), Payload: kernel.Reason{Reason: "route_disabled"}})
			if e != nil {
				return e
			}
		}
	}
	pgutil.AfterCommit(ctx, func() { db.RefreshConsumerIndexAfterWrite(context.Background()) })
	return nil
}
func (p *casePorts) HistoryTx(ctx context.Context, tx pgx.Tx, a kernel.Actor, s kernel.ScopeRef, h kernel.History, n int) ([]kernel.Trigger, error) {
	if p.app.messageStore == nil {
		return nil, disabledMessaging()
	}
	rows, e := tx.Query(ctx, `select e.id,e.event_type,e.created_at,e.source_id,e.subject_id,s.origin_ref,e.severity from aib_events e join aib_event_sources s on s.id=e.source_id where e.scope=$1 and e.project_id=$2 and ($1<>'personal' or s.owner_id=$3) and e.source_id=$4 and e.created_at between $5 and $6 and e.subject_kind<>'case' and not e.circuit_broken and s.deleted_at is null order by e.created_at,e.id limit $7`, s.Scope, projectID(s), a.UserID, h.SourceID, h.From, h.To, n)
	if e != nil {
		return nil, e
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[kernel.Trigger])
}
func (p *casePorts) Match(raw json.RawMessage, e kernel.Trigger) ([]kernel.Match, error) {
	r, err := messaging.ParseProtocolRoute(raw)
	if err != nil || !r.Matches(e.SourceID, e.EventType, e.Severity) {
		return nil, err
	}
	var out []kernel.Match
	for _, t := range r.Targets {
		key := t.Config.Key(e.SourceID, e.EventType, e.SubjectID, e.OriginRef)
		if t.Enabled && key != "" {
			out = append(out, kernel.Match{TargetID: t.BindingID(r.ID), ProtocolID: t.TargetID, ActiveKey: key, CoalesceSeconds: t.Config.CoalesceSeconds, CooldownSeconds: t.Config.CooldownSeconds})
		}
	}
	return out, nil
}
func routeScope(src messaging.EventSource) kernel.ScopeRef {
	s := kernel.ScopeRef{Scope: src.Scope, ID: src.ProjectID}
	if src.Scope == "personal" {
		s.ID = src.OwnerID
	}
	return s
}
func routeSignal(ctx context.Context, tx pgx.Tx, k *kernel.Store, c kernel.Case, d messaging.EventDelivery, e messaging.PlatformEvent) error {
	_, err := k.AppendTx(ctx, tx, kernel.AppendEvent{CaseID: c.ID, Type: "case.signal_received", IdempotencyKey: "signal:" + e.ID, Actor: kernel.ActorRef{Kind: "route", ID: c.Origin.RouteTargetID}, Payload: kernel.Signal{EventID: e.ID, SourceID: e.SourceID, RouteTargetID: c.Origin.RouteTargetID, RootEventID: e.RootEventID, HopCount: e.HopCount, Summary: e.Summary}})
	return err
}
func (m *messagePorts) deliverCase(ctx context.Context, d messaging.EventDelivery, e messaging.PlatformEvent, src messaging.EventSource) (string, bool, error) {
	if !d.IngressWSVerified || e.CircuitBroken || e.SubjectKind == "case" {
		return "", false, messagingDenied()
	}
	err := pgutil.WithTransaction(ctx, m.app.state, func(ctx context.Context, tx pgx.Tx) error {
		c, err := kernel.Load(ctx, tx, d.TargetID, false)
		if err != nil {
			return err
		}
		if c.Scope != routeScope(src) || c.Origin.RouteTargetID == "" {
			return messagingDenied()
		}
		if err = routeSignal(ctx, tx, m.kernel, c, d, e); err != nil {
			return err
		}
		return messaging.FinishDeliveryTx(ctx, tx, d, c.ID, m.config.Now())
	})
	return "", true, err
}
func (m *messagePorts) deliverProtocol(ctx context.Context, in messaging.DeliveryInput) (string, bool, error) {
	d, e, src := in.Delivery, in.Event, in.Source
	scope := routeScope(src)
	actor := kernel.Actor{UserID: in.Subscription.AuthorizedBy}
	err := pgutil.WithTransaction(ctx, m.app.state, func(ctx context.Context, tx pgx.Tx) error {
		if err := m.kernel.AuthorizeTx(ctx, tx, actor, scope, "publish"); err != nil {
			return err
		}
		var config messaging.ProtocolConfig
		err := tx.QueryRow(ctx, `select t.target_config from aib_automation_heads h join aib_message_routes r on r.config_version=h.version and r.scope=h.scope join aib_route_targets t on r.id=t.route_id join aib_route_sources rs on rs.route_id=r.id join aib_event_sources s on s.id=rs.source_ref where h.scope=$1 and h.scope_id=$2 and t.id=$3 and t.target_id=$4 and t.authorized_by=$5 and s.id=$6 and s.deleted_at is null and r.enabled and t.enabled and not t.paused_auth and (cardinality(rs.event_types)=0 or $7=any(rs.event_types)) and (cardinality(rs.severities)=0 or $8=any(rs.severities)) for share of h,r,t,s`, scope.Scope, scope.ID, d.RouteTargetID, d.TargetID, actor.UserID, e.SourceID, e.EventType, e.Severity).Scan(&config)
		if err != nil {
			return err
		}
		key := config.Key(e.SourceID, e.EventType, e.SubjectID, src.OriginRef)
		if key == "" || e.CircuitBroken || e.SubjectKind == "case" {
			return messagingDenied()
		}
		args := []any{scope.Scope, scope.ID, d.RouteTargetID, key}
		_, err = tx.Exec(ctx, "insert into aib_route_case_keys(scope,scope_id,target_id,active_key,generation) values($1,$2,$3,$4,0) on conflict do nothing", args...)
		if err != nil {
			return err
		}
		var id string
		var gen int64
		var last, due *time.Time
		err = tx.QueryRow(ctx, "select coalesce(case_id,''),generation,last_wake_at,pending_until from aib_route_case_keys where scope=$1 and scope_id=$2 and target_id=$3 and active_key=$4 for update", args...).Scan(&id, &gen, &last, &due)
		if err != nil {
			return err
		}
		var c kernel.Case
		if id != "" {
			c, err = kernel.Load(ctx, tx, id, true)
			if err != nil {
				return err
			}
		}
		now := m.config.Now()
		fresh := id == "" || c.Status == "succeeded" || c.Status == "canceled" || c.Status == "failed" || c.Status == "observing" && !now.Before(*c.ObserveUntil)
		if fresh {
			gen++
			due = nil
			title := e.Summary
			if title == "" || len(title) > 512 {
				title = e.EventType
			}
			c, err = m.kernel.CreateTx(ctx, tx, kernel.CreateCase{Actor: actor, Scope: scope, RunAs: actor.UserID, ProtocolID: d.TargetID, Title: title, Objective: title, Origin: kernel.Origin{Kind: "route", RouteTargetID: d.RouteTargetID, OriginKey: e.ID}})
			if err != nil {
				return err
			}
		}
		if err = routeSignal(ctx, tx, m.kernel, c, d, e); err != nil {
			return err
		}
		if due == nil {
			t := now.Add(time.Duration(config.CoalesceSeconds) * time.Second)
			if last != nil {
				if cooldown := last.Add(time.Duration(config.CooldownSeconds) * time.Second); cooldown.After(t) {
					t = cooldown
				}
			}
			due = &t
		}
		_, err = tx.Exec(ctx, "update aib_route_case_keys set case_id=$5,generation=$6,pending_until=$7 where scope=$1 and scope_id=$2 and target_id=$3 and active_key=$4", append(args, c.ID, gen, due)...)
		if err != nil {
			return err
		}
		pgutil.AfterCommit(ctx, m.app.wakeCases)
		return messaging.CompleteCaseDelivery(ctx, tx, d, e, src.ChannelID, d.OriginalSessionID, c.ID, now, fresh)
	})
	return "", true, err
}
func (p *casePorts) wakeRoutes(ctx context.Context) error {
	if p.app.messageStore == nil {
		return nil
	}
	return pgutil.WithTransaction(ctx, p.app.state, func(ctx context.Context, tx pgx.Tx) error {
		var id, user, target string
		var gen int64
		var due time.Time
		now := p.cfg.Now()
		err := tx.QueryRow(ctx, `select k.case_id,t.authorized_by,k.target_id,k.generation,k.pending_until from aib_route_case_keys k join aib_route_targets t on t.id=k.target_id where k.pending_until<=$1 order by k.pending_until limit 1 for update of k skip locked`, now).Scan(&id, &user, &target, &gen, &due)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		c, err := kernel.Load(ctx, tx, id, false)
		if err != nil {
			return err
		}
		if c.Status != "succeeded" && c.Status != "failed" && c.Status != "canceled" {
			auth := p.store.AuthorizeTx(ctx, tx, kernel.Actor{UserID: user}, c.Scope, "publish")
			var valid bool
			if err = tx.QueryRow(ctx, `select exists(select from aib_route_targets t join aib_message_routes r on r.id=t.route_id join aib_route_sources rs on rs.route_id=r.id join aib_event_sources s on s.id=rs.source_ref where t.id=$1 and r.enabled and t.enabled and not t.paused_auth and s.deleted_at is null)`, target).Scan(&valid); err != nil {
				return err
			}
			if auth != nil || !valid {
				var prob *contract.Problem
				if auth != nil && (!errors.As(auth, &prob) || prob.Status != 403 && prob.Status != 404) {
					return auth
				}
				if c.QueueReason == "route" {
					if _, err = p.store.AppendTx(ctx, tx, kernel.AppendEvent{CaseID: id, Type: "case.blocked", Actor: kernel.ActorRef{Kind: "route", ID: target}, IdempotencyKey: fmt.Sprintf("revoked:%d", gen), Payload: kernel.Reason{Reason: "route_revoked"}}); err != nil {
						return err
					}
				}
				_, err = tx.Exec(ctx, "update aib_route_case_keys set pending_until=null where case_id=$1", id)
				return err
			}
			_, err = p.store.AppendTx(ctx, tx, kernel.AppendEvent{CaseID: id, Type: "case.route_woken", Actor: kernel.ActorRef{Kind: "route", ID: target}, IdempotencyKey: fmt.Sprintf("wake:%d:%d", gen, due.UnixMicro()), Payload: kernel.Wake{RouteTargetID: target, Generation: gen, DueAt: due}})
			if err != nil {
				return err
			}
		}
		pgutil.AfterCommit(ctx, p.app.wakeCases)
		_, err = tx.Exec(ctx, "update aib_route_case_keys set pending_until=null,last_wake_at=$2 where case_id=$1 and pending_until=$3", id, now, due)
		return err
	})
}
