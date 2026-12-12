package sessions

import (
	"context"
	"crypto/rand"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

const MaxArchiveBytes = 32 << 20

func (r *Repository) PutArchive(ctx context.Context, node Node, id string, body []byte, now time.Time) (contract.CommittedChanges, error) {
	if len(body) > MaxArchiveBytes {
		return nil, contract.NewProblem(413, "ARCHIVE_TOO_LARGE", "Session archives must be at most 32 MiB.")
	}
	if len(body) < 2 || body[0] != 0x1f || body[1] != 0x8b {
		return nil, invalid("Expected a gzip session archive.")
	}
	nonce := make([]byte, r.archive.NonceSize())
	rand.Read(nonce)
	sealed := r.archive.Seal(nonce, nonce, body, []byte("session-archive:"+id))
	var value Session
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		if err := authorizeNode(ctx, tx, node, true); err != nil {
			return err
		}
		s, err := readSession(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if err := checkExecution(s, node.Instance); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO aib_cp_session_archives(session_id,ciphertext) VALUES($1,$2)
            ON CONFLICT(session_id) DO UPDATE SET ciphertext=excluded.ciphertext`, id, sealed)
		if err != nil {
			return err
		}
		s.ArchiveUpdatedAt, s.PlatformArchived = &now, true
		value = s
		return saveSession(ctx, tx, s, now)
	})
	if err != nil {
		return nil, err
	}
	return sessionChanges(value), nil
}

func (r *Repository) Archive(ctx context.Context, node Node, id string) ([]byte, error) {
	var sealed []byte
	err := pgx.BeginTxFunc(ctx, r.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := authorizeNode(ctx, tx, node, false); err != nil {
			return err
		}
		s, err := readSession(ctx, tx, id, false)
		if err != nil {
			return err
		}
		if err := checkExecution(s, node.Instance); err != nil {
			return err
		}
		return missingRow(tx.QueryRow(ctx, `SELECT ciphertext FROM aib_cp_session_archives WHERE session_id=$1`, id).Scan(&sealed))
	})
	if err != nil {
		return nil, err
	}
	return r.openArchive(id, sealed)
}

func (r *Repository) openArchive(id string, sealed []byte) ([]byte, error) {
	n := r.archive.NonceSize()
	if len(sealed) < n+r.archive.Overhead() || len(sealed) > MaxArchiveBytes+n+r.archive.Overhead() {
		return nil, contract.NewProblem(500, "ARCHIVE_UNAVAILABLE", "The session archive has an invalid size.")
	}
	raw, err := r.archive.Open(nil, sealed[:n], sealed[n:], []byte("session-archive:"+id))
	if err != nil {
		return nil, contract.NewProblem(500, "ARCHIVE_UNAVAILABLE", "The session archive could not be authenticated.")
	}
	return raw, nil
}

// WorkspaceArchive resolves the archive from the pending command rather than
// accepting a session ID supplied by the Node.
func (r *Repository) WorkspaceArchive(ctx context.Context, node Node, commandID string) ([]byte, error) {
	var id string
	var sealed []byte
	err := pgx.BeginTxFunc(ctx, r.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := authorizeNode(ctx, tx, node, false); err != nil {
			return err
		}
		return missingRow(tx.QueryRow(ctx, `SELECT a.session_id,a.ciphertext FROM aib_cp_commands c
            JOIN aib_cp_workspaces w ON w.id=c.workspace_id AND w.pending_command_id=c.id
            JOIN aib_cp_sessions s ON s.id=c.record#>>'{command,payload,workspaceArchiveSessionId}'
                AND s.workspace_id=w.id AND s.machine_id=w.machine_id AND s.project_id=w.project_id
            JOIN aib_cp_session_archives a ON a.session_id=s.id
            WHERE c.id=$1 AND c.machine_id=$2 AND c.instance_id=$3 AND c.kind IN ('workspace_prepare','workspace_derive')
                AND c.result IS NULL AND NOT c.retired AND w.needs_rebuild AND NOT w.deleted`,
			commandID, node.MachineID, node.InstanceID).Scan(&id, &sealed))
	})
	if err != nil {
		return nil, err
	}
	return r.openArchive(id, sealed)
}
