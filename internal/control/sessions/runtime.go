package sessions

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

func (r *Repository) setRuntimeToken(ctx context.Context, tx pgx.Tx, id, command, endpoint string) error {
	secret := newID("asess_")
	nonce := make([]byte, r.archive.NonceSize())
	rand.Read(nonce)
	encoded := base64.RawStdEncoding.EncodeToString(r.archive.Seal(nonce, nonce, []byte(secret), []byte("runtime-command:"+command)))
	if _, err := tx.Exec(ctx, `UPDATE aib_cp_sessions SET runtime_token_hash=$2 WHERE id=$1`, id, digest([]byte(secret))); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE aib_cp_commands SET record=record||jsonb_build_object('runtimeCipher',$2::text,'runtimeEndpoint',$3::text) WHERE id=$1`, command, encoded, endpoint)
	return err
}

func (r *Repository) attachRuntimeToken(c *Command, encoded, endpoint string) error {
	ciphertext, err := base64.RawStdEncoding.DecodeString(encoded)
	n := r.archive.NonceSize()
	if err != nil || len(ciphertext) < n+r.archive.Overhead() {
		return errors.New("invalid runtime credential envelope")
	}
	raw, err := r.archive.Open(nil, ciphertext[:n], ciphertext[n:], []byte("runtime-command:"+c.ID))
	if err != nil {
		return err
	}
	c.Payload["runtimeEndpoint"], c.Payload["sessionToken"] = endpoint, string(raw)
	return nil
}

func (r *Repository) Runtime(ctx context.Context, secret string) (Session, error) {
	return runtimeSource(ctx, pgutil.Executor(ctx, r.pool), secret, false)
}

func (r *Repository) RuntimeTx(ctx context.Context, tx pgx.Tx, secret string, write bool) (Session, error) {
	return runtimeSource(ctx, tx, secret, write)
}

func runtimeSource(ctx context.Context, db pgutil.DB, secret string, write bool) (Session, error) {
	deny := contract.NewProblem(401, "UNAUTHORIZED", "A current runtime session credential is required.")
	if !strings.HasPrefix(secret, "asess_") || len(secret) > 256 {
		return Session{}, deny
	}
	// The bound execution must still be the active instance of its machine.
	q := `SELECT s.id FROM aib_cp_sessions s JOIN aib_cp_machines m ON m.id=coalesce(s.worker_machine_id,s.machine_id)
 WHERE s.runtime_token_hash=$1 AND s.instance_id=m.instance_id AND NOT m.revoked
 AND s.archived_at IS NULL AND s.status IN ('opening','idle','running','waiting_permission')`
	if write {
		q += ` FOR SHARE OF m`
	}
	var id string
	if err := db.QueryRow(ctx, q, digest([]byte(secret))).Scan(&id); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Session{}, deny
		}
		return Session{}, err
	}
	source, err := scanSession(db.QueryRow(ctx, `SELECT `+sessionColumns+` FROM aib_cp_sessions WHERE id=$1 AND runtime_token_hash=$2`, id, digest([]byte(secret))))
	if err != nil {
		return Session{}, err
	}
	if source.CaseExecution != nil {
		if err := checkCase(ctx, db, source); err != nil {
			return Session{}, err
		}
	}
	if source.ProjectID != "" {
		var role string
		q := `SELECT role FROM aib_cp_project_members WHERE project_id=$1 AND user_id=$2`
		if write {
			q += ` FOR SHARE`
		}
		if err := db.QueryRow(ctx, q, source.ProjectID, source.OwnerID).Scan(&role); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return Session{}, deny
			}
			return Session{}, err
		}
		if write && role == "viewer" {
			return Session{}, contract.NewProblem(403, "PROJECT_READ_ONLY", "The current project role does not allow runtime writes.")
		}
	}
	return source, nil
}

func (r *Repository) RuntimeTargetTx(ctx context.Context, tx pgx.Tx, source Session, id string) (Session, error) {
	target, err := readSession(ctx, tx, id, false)
	if err != nil {
		return Session{}, err
	}
	if target.OwnerID != source.OwnerID || target.ProjectID != source.ProjectID || target.ResidentScope == "system" && source.ResidentScope != "system" {
		return Session{}, contract.NewProblem(403, "RUNTIME_SCOPE_DENIED", "The session is outside this credential's scope.")
	}
	return target, nil
}
