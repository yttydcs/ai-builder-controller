// Package control connects the row-level control plane at use-case boundaries.
package control

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/ai-builder/controller/internal/api/stream"
	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/control/fleet"
	"github.com/ai-builder/controller/internal/control/identity"
	"github.com/ai-builder/controller/internal/control/remote"
	"github.com/ai-builder/controller/internal/control/sessions"
	"github.com/ai-builder/controller/internal/control/workspaces"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type RemoteExecution interface {
	RetireInstance(context.Context, string, string, time.Time) error
}

type Service struct {
	pool       *pgxpool.Pool
	Identity   *identity.Repository
	Fleet      *fleet.Repository
	Sessions   *sessions.Repository
	Workspaces *workspaces.Repository
	remote     RemoteExecution
	Stream     *stream.Hub
	Runtime    *Runtime
	now        func() time.Time
}

var _ RemoteExecution = (*remote.Broker)(nil)
var _ RemoteExecution = (*remote.Repository)(nil)

func New(pool *pgxpool.Pool, ids *identity.Repository, fl *fleet.Repository, ss *sessions.Repository, ws *workspaces.Repository, re RemoteExecution, now func() time.Time) *Service {
	s := &Service{pool: pool, Identity: ids, Fleet: fl, Sessions: ss, Workspaces: ws, remote: re, Runtime: NewRuntime(), now: now}
	s.Stream = stream.NewHub(s)
	return s
}

func (s *Service) Publish(changes contract.CommittedChanges) {
	s.Runtime.Publish(changes)
	s.Stream.Publish(changes)
}

func (s *Service) publishAfter(ctx context.Context, changes contract.CommittedChanges) {
	pgutil.AfterCommit(ctx, func() { s.Publish(changes) })
}

func sessionInstance(i fleet.Instance) sessions.Instance {
	return sessions.Instance{MachineID: i.MachineID, InstanceID: i.InstanceID}
}
func sessionNode(n fleet.Node) sessions.Node {
	return sessions.Node{Instance: sessionInstance(n.Instance), Token: n.Token}
}

func (s *Service) Heartbeat(ctx context.Context, machine, token string, report fleet.NodeReport, now time.Time) (fleet.Heartbeat, error) {
	out, err := s.Fleet.Heartbeat(ctx, machine, token, report, now)
	if err != nil {
		return fleet.Heartbeat{}, err
	}
	s.publishAfter(ctx, out.Changes)
	// Durable retired instances are retried even when the next heartbeat has
	// the current instance and produces no new transition.
	return out, s.RecoverInstances(ctx, machine, now)
}

func (s *Service) RevokeMachine(ctx context.Context, owner, machine string, now time.Time) (fleet.Heartbeat, error) {
	out, err := s.Fleet.Revoke(ctx, owner, machine, now)
	if err != nil {
		return fleet.Heartbeat{}, err
	}
	s.publishAfter(ctx, out.Changes)
	return out, s.RecoverInstances(ctx, machine, now)
}

// RecoverInstances may also be called by startup with an empty machine filter.
func (s *Service) RecoverInstances(ctx context.Context, machine string, now time.Time) error {
	rows, err := s.pool.Query(ctx, `SELECT machine_id,instance_id FROM aib_cp_instance_recovery
        WHERE recovered_at IS NULL AND ($1='' OR machine_id=$1) ORDER BY retired_at,machine_id,instance_id`, machine)
	if err != nil {
		return err
	}
	pending, err := pgx.CollectRows(rows, pgx.RowToStructByPos[fleet.Instance])
	if err != nil {
		return err
	}
	for _, old := range pending {
		changes, err := s.Sessions.RetireInstance(ctx, sessionInstance(old), now)
		if err != nil {
			return err
		}
		s.publishAfter(ctx, changes)
		workspaceChanges, err := s.Workspaces.ReconcileNodeWithChanges(ctx, workspaces.Node{MachineID: old.MachineID, InstanceID: old.InstanceID}, now)
		if err != nil {
			return err
		}
		s.Publish(workspaceChanges)
		if err := s.remote.RetireInstance(ctx, old.MachineID, old.InstanceID, now); err != nil {
			return err
		}
		if _, err := s.pool.Exec(ctx, `UPDATE aib_cp_instance_recovery SET recovered_at=$3
            WHERE machine_id=$1 AND instance_id=$2 AND recovered_at IS NULL`, old.MachineID, old.InstanceID, now); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) StartSession(ctx context.Context, user identity.Principal, in sessions.Start, now time.Time) (sessions.Session, error) {
	var session sessions.Session
	var changes contract.CommittedChanges
	if in.OwnerID != user.UserID {
		return sessions.Session{}, contract.NewProblem(403, "FORBIDDEN", "This session owner does not match the account.")
	}
	err := pgutil.Transact(ctx, s.pool, func(tx pgx.Tx) error {
		if in.ProjectID != "" {
			if _, err := s.Identity.AuthorizeProjectWrite(ctx, tx, user, in.ProjectID, identity.Editor, now); err != nil {
				return err
			}
		} else {
			auth, err := s.Identity.BrowserTx(ctx, tx, user.CredentialID(), now)
			if err != nil {
				return err
			}
			if auth.UserID != user.UserID {
				return contract.NewProblem(401, "UNAUTHORIZED", "This account credential is no longer current.")
			}
		}
		if err := authorizeSessionTarget(ctx, tx, in); err != nil {
			return err
		}
		var err error
		session, changes, err = s.Sessions.StartTx(ctx, tx, in, now)
		return err
	})
	if err != nil {
		return sessions.Session{}, err
	}
	s.publishAfter(ctx, changes)
	return session, nil
}

func authorizeSessionTarget(ctx context.Context, tx pgx.Tx, in sessions.Start) error {
	candidates, err := tx.Query(ctx, `SELECT id FROM aib_cp_machines WHERE id=ANY($1) ORDER BY id FOR SHARE`, []string{in.MachineID, in.Target.MachineID})
	if err != nil {
		return err
	}
	if _, err := pgx.CollectRows(candidates, pgx.RowTo[string]); err != nil {
		return err
	}
	var owner, os string
	var roots []string
	err = tx.QueryRow(ctx, `SELECT owner_id,coalesce(record#>>'{machine,os}',''),ARRAY(
            SELECT jsonb_array_elements_text(nullif(record#>'{machine,roots}','null'::jsonb)))
        FROM aib_cp_machines WHERE id=$1 AND NOT revoked`, in.MachineID).Scan(&owner, &os, &roots)
	if errors.Is(err, pgx.ErrNoRows) {
		return contract.NewProblem(404, "NOT_FOUND", "The session machine was not found.")
	}
	if err != nil {
		return err
	}
	// Workspace-less configuration runs under the owner's Node roots.
	configDirectory := in.WorkspaceID == "" && in.Details.AutomationTargetScope == "project" &&
		in.Details.AutomationScopes != nil && slices.Contains(*in.Details.AutomationScopes, "automation_config")
	if in.ProjectID != "" && !configDirectory {
		var cwd string
		err = tx.QueryRow(ctx, `SELECT path FROM aib_cp_workspaces WHERE id=$1 AND project_id=$2 AND machine_id=$3
            AND status='ready' AND NOT deleted FOR SHARE`, in.WorkspaceID, in.ProjectID, in.MachineID).Scan(&cwd)
		windows := os == "windows"
		if err == nil && contract.MachinePathWithin(in.Details.Cwd, cwd, windows) && contract.MachinePathWithin(cwd, in.Details.Cwd, windows) {
			if in.OpenPayload != nil {
				in.OpenPayload["projectId"] = in.ProjectID
				in.OpenPayload["scopeCwd"] = cwd
			}
			return nil
		}
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		return contract.NewProblem(403, "PROJECT_DIRECTORY_DENIED", "Use an authorized project workspace.")
	}
	if owner == in.OwnerID {
		for _, root := range roots {
			if contract.MachinePathWithin(in.Details.Cwd, root, os == "windows") {
				delete(in.OpenPayload, "projectId")
				delete(in.OpenPayload, "scopeCwd")
				return nil
			}
		}
	}
	return contract.NewProblem(403, "ROOT_DENIED", "Use a directory within the owned Node roots.")
}

func (s *Service) PendingCommands(ctx context.Context, node fleet.Node, limit int, now time.Time) ([]sessions.Command, error) {
	return s.Sessions.Pending(ctx, sessionNode(node), limit, now)
}

func (s *Service) AppendEvents(ctx context.Context, node fleet.Node, id string, in sessions.Ingest, now time.Time) (sessions.AppendResult, error) {
	out, err := s.Sessions.Append(ctx, sessionNode(node), id, in, now)
	if err == nil {
		s.publishAfter(ctx, out.Changes)
	}
	return out, err
}

func (s *Service) RemoveMember(ctx context.Context, p identity.Principal, project, user string, now time.Time) error {
	var changes contract.CommittedChanges
	err := s.Identity.RemoveMember(ctx, p, project, user, now, func(ctx context.Context, tx pgx.Tx, v identity.MemberRemoval) error {
		var err error
		changes, err = s.Sessions.StopRevokedMemberTx(ctx, tx, v.ProjectID, v.UserID, v.Machines, now)
		return err
	})
	if err != nil {
		return err
	}
	pgutil.AfterCommit(ctx, func() { s.Stream.RevokeUser(user) })
	s.publishAfter(ctx, changes)
	return nil
}

func (s *Service) RevokeBrowser(ctx context.Context, p identity.Principal) error {
	if err := s.Identity.RevokeCookie(ctx, p); err != nil {
		return err
	}
	pgutil.AfterCommit(ctx, func() { s.Stream.RevokeCredential(p.CredentialID()) })
	return nil
}

func (s *Service) RevokeShare(ctx context.Context, p identity.Principal, id string, now time.Time) error {
	changes, err := s.Sessions.RevokeShare(ctx, p.UserID, id, now)
	if err != nil {
		return err
	}
	s.publishAfter(ctx, changes)
	return nil
}

type SessionACK struct {
	ACK          sessions.ACK
	NativeConfig *fleet.NativeConfigResult
}

func (s *Service) AcknowledgeSession(ctx context.Context, node fleet.Node, in SessionACK, now time.Time) (sessions.Settlement, error) {
	if in.NativeConfig != nil {
		raw, err := json.Marshal(in.NativeConfig)
		if err != nil {
			return sessions.Settlement{}, err
		}
		in.ACK.Data = raw
	}
	result, err := s.Sessions.Acknowledge(ctx, sessionNode(node), in.ACK,
		func(ctx context.Context, tx pgx.Tx, c sessions.Command, current *sessions.Session, ack sessions.ACK) (contract.CommittedChanges, error) {
			if c.Type == "worktree_cleanup" && ack.OK {
				return s.Sessions.CompleteWorktreeCleanupTx(ctx, tx, c, now)
			}
			if current != nil && in.ACK.AccountFailure != nil && !ack.OK && (c.Type == "open" || c.Type == "message") {
				if err := s.Sessions.RecordAccountFailureTx(ctx, tx, *current, c, *in.ACK.AccountFailure, now); err != nil {
					return nil, err
				}
			}
			if current == nil || in.NativeConfig == nil || c.Type != "open" && c.Type != "message" {
				return nil, nil
			}
			applied, err := s.Fleet.SettleNativeConfig(ctx, tx, node, c.ID, *in.NativeConfig, ack.OK, now)
			if err != nil {
				var p *contract.Problem
				if errors.As(err, &p) && p.Code == "ACK_STALE" {
					return nil, nil
				}
				return nil, err
			}
			if applied {
				current.ConfigState, current.ConfigOptions, current.ModelID = "confirmed", in.NativeConfig.ConfigOptions, in.NativeConfig.ModelID
			}
			return contract.CommittedChanges{{Kind: "sync_operation", ID: contract.EntityID(c.ID), MachineID: contract.EntityID(c.MachineID)}}, nil
		}, now)
	if err == nil {
		s.publishAfter(ctx, result.Changes)
	}
	return result, err
}

func (s *Service) QueueAccountSwitch(ctx context.Context, owner string, request fleet.AccountRequest, in sessions.AccountSwitch,
	selectAccount fleet.SelectAccount, now time.Time) (fleet.SyncIntent, error) {
	var closeChanges contract.CommittedChanges
	intent, _, changes, err := s.Fleet.QueuePoolFailoverWith(ctx, owner, request, selectAccount, func(ctx context.Context, tx pgx.Tx, op fleet.SyncIntent) error {
		in.OperationID = op.ID
		in.Target = sessions.Instance{MachineID: op.MachineID, InstanceID: op.InstanceID}
		var err error
		if in.FailedCommandID != "" {
			in, closeChanges, err = s.Sessions.PrepareAccountSwitchTx(ctx, tx, in, now)
			if err != nil {
				return err
			}
		}
		return s.Sessions.ReserveAccountSwitchTx(ctx, tx, in, now)
	}, now)
	if err == nil {
		s.publishAfter(ctx, append(changes, closeChanges...))
	}
	return intent, err
}

func (s *Service) AcknowledgeSync(ctx context.Context, node fleet.Node, in fleet.SyncACK, now time.Time) (fleet.SyncIntent, error) {
	result, changes, err := s.Fleet.AcknowledgeSyncWith(ctx, node, in, func(ctx context.Context, tx pgx.Tx, op fleet.SyncIntent) (contract.CommittedChanges, error) {
		if op.Domain != fleet.AccountSync {
			return nil, nil
		}
		return s.Sessions.FinishAccountSwitchTx(ctx, tx, op.ID, sessionInstance(node.Instance), op.Status == "succeeded", now)
	}, now)
	if err == nil {
		s.publishAfter(ctx, changes)
	}
	return result, err
}

func (s *Service) StreamHandler(origin stream.AllowOrigin, browserToken func(*http.Request) string) http.Handler {
	return stream.Handler{Hub: s.Stream, AllowOrigin: origin, Authenticate: func(r *http.Request) (stream.Actor, error) {
		c, err := s.Identity.Browser(r.Context(), browserToken(r), s.now())
		return stream.Actor{UserID: c.UserID, CredentialID: c.Key, ExpiresAt: c.ExpiresAt}, err
	}}
}
