package sessions

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

func (r *Repository) Permission(ctx context.Context, owner, id, request, option string, external bool, now time.Time) (Command, contract.CommittedChanges, error) {
	return r.PermissionFor(ctx, owner, owner, id, request, option, "controller", external, now)
}

func (r *Repository) PermissionFor(ctx context.Context, owner, actor, id, request, option, via string, external bool, now time.Time) (Command, contract.CommittedChanges, error) {
	if !contract.EntityID(request).Valid() || !contract.EntityID(option).Valid() {
		return Command{}, nil, invalid("Choose a valid permission request and option.")
	}
	if strings.HasPrefix(request, "devperm_") {
		return Command{}, nil, contract.NewProblem(403, "HUMAN_APPROVAL_REQUIRED", "Device execution approvals require the device approval flow.")
	}
	var command Command
	var changes contract.CommittedChanges
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		initial, err := r.OwnedTx(ctx, tx, owner, id)
		if err != nil {
			return err
		}
		target := initial.Target()
		if err := lockInstance(ctx, tx, target); err != nil {
			return err
		}
		current, err := readSession(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if err := checkExecution(current, target); err != nil {
			return err
		}
		if !current.Capabilities.Permissions {
			return contract.NewProblem(422, "UNSUPPORTED", "The negotiated Harness does not support permission responses.")
		}
		var data struct {
			Options []struct {
				ID   string `json:"id"`
				Kind string `json:"kind"`
			} `json:"options"`
		}
		err = tx.QueryRow(ctx, `SELECT record FROM aib_cp_session_permissions WHERE session_id=$1 AND request_id=$2 FOR UPDATE`, id, request).Scan(&data)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && current.Status != "waiting_permission" && current.Status != "running" {
			return conflict("PERMISSION_NOT_PENDING", "The request is no longer waiting for a response.")
		}
		if err != nil {
			return err
		}
		for _, offered := range data.Options {
			if offered.ID != option {
				continue
			}
			kind := strings.ToLower(strings.TrimSpace(offered.Kind))
			if external && (kind != "allow_once" && kind != "reject_once" || strings.Contains(strings.ToLower(option), "always")) {
				return contract.NewProblem(403, "HUMAN_APPROVAL_REQUIRED", "This permission option requires human confirmation.")
			}
			command, changes, err = r.QueueTx(ctx, tx, target, Command{SessionID: id, Type: "permission", Payload: map[string]any{"requestId": request, "optionId": option}}, now)
			if err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `DELETE FROM aib_cp_session_permissions WHERE session_id=$1 AND request_id=$2`, id, request)
			if err != nil {
				return err
			}
			return queueMessageChange(ctx, tx, current, command.ID, "permission_resolved", map[string]any{
				"requestId": request, "optionId": option, "actorUserId": actor, "commandId": command.ID, "via": via,
			}, now)
		}
		return conflict("PERMISSION_NOT_PENDING", "This request is not awaiting that option.")
	})
	return command, changes, err
}

func (r *Repository) RemoveInbox(ctx context.Context, owner, id, envelope string) error {
	tag, err := pgutil.Executor(ctx, r.pool).Exec(ctx, `DELETE FROM aib_cp_session_inbox e USING aib_cp_sessions s
 WHERE e.session_id=s.id AND s.id=$1 AND e.id=$2 AND s.owner_id=$3 AND e.command_id IS NULL`, id, envelope, owner)
	if err == nil && tag.RowsAffected() == 0 {
		return missing()
	}
	return err
}
