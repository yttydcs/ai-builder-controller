package identity

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

type SystemSettings struct {
	Version    int64              `json:"version"`
	NodeUpdate NodeUpdateSettings `json:"nodeUpdate"`
	UpdatedAt  time.Time          `json:"updatedAt"`
}

type NodeUpdateSettings struct {
	Channel                string     `json:"channel"`
	TargetVersion          string     `json:"targetVersion"`
	ReleaseSourceURL       string     `json:"releaseSourceUrl"`
	RolloutMode            string     `json:"rolloutMode"`
	RequireIdle            bool       `json:"requireIdle"`
	DefaultWorkerImage     string     `json:"defaultWorkerImage"`
	AutoCheck              bool       `json:"autoCheck"`
	CheckIntervalMinutes   int        `json:"checkIntervalMinutes"`
	AutoSetTarget          bool       `json:"autoSetTarget"`
	LastCheckedAt          *time.Time `json:"lastCheckedAt,omitempty"`
	LastCheckError         string     `json:"lastCheckError,omitempty"`
	LatestAvailableVersion string     `json:"latestAvailableVersion,omitempty"`
}

func (r *Repository) Settings(ctx context.Context) (SystemSettings, error) {
	var settings SystemSettings
	err := r.pool.QueryRow(ctx, `SELECT version,node_update,updated_at FROM aib_cp_system_settings WHERE id=1`).
		Scan(&settings.Version, &settings.NodeUpdate, &settings.UpdatedAt)
	return settings, err
}

func (r *Repository) UpdateSettings(ctx context.Context, p Principal, expected int64, settings NodeUpdateSettings, now time.Time) (SystemSettings, error) {
	var updated SystemSettings
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		_, admin, _, err := checkModule(ctx, tx, p, "", now, true)
		if err != nil {
			return err
		}
		if !admin {
			return contract.NewProblem(403, "SITE_ADMIN_REQUIRED", "Only a site administrator can change system settings.")
		}
		updated.NodeUpdate = settings
		err = tx.QueryRow(ctx, `UPDATE aib_cp_system_settings SET version=version+1,node_update=$2,updated_at=$3
            WHERE id=1 AND version=$1 RETURNING version,updated_at`, expected, settings, now).Scan(&updated.Version, &updated.UpdatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return contract.NewProblem(409, "VERSION_CONFLICT", "System settings changed. Read the latest version.")
		}
		return err
	})
	if err != nil {
		return SystemSettings{}, err
	}
	return updated, nil
}

func (r *Repository) RequireSiteAdmin(ctx context.Context, tx pgx.Tx, p Principal, now time.Time) error {
	_, admin, _, err := checkModule(ctx, tx, p, "", now, true)
	if err == nil && !admin {
		return contract.NewProblem(403, "SITE_ADMIN_REQUIRED", "Only a site administrator can change system settings.")
	}
	return err
}

func (r *Repository) FinishReleaseCheck(ctx context.Context, version int64, release string, checkErr error, now time.Time) error {
	return pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		if release != "" {
			if err := pgutil.LockTransactionKey(ctx, tx, "node-release", release); err != nil {
				return err
			}
		}
		var settings NodeUpdateSettings
		err := tx.QueryRow(ctx, `SELECT node_update FROM aib_cp_system_settings WHERE id=1 AND version=$1 FOR UPDATE`, version).Scan(&settings)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		settings.LastCheckedAt = &now
		settings.LastCheckError = ""
		changed := false
		if checkErr != nil {
			s := []rune(checkErr.Error())
			settings.LastCheckError = string(slices.Clip(s[:min(len(s), 512)]))
		} else {
			settings.LatestAvailableVersion = release
			if settings.AutoSetTarget && settings.Channel != "pinned" && settings.TargetVersion != release {
				var available bool
				if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_node_releases WHERE version=$1)`, release).Scan(&available); err != nil {
					return err
				}
				if available {
					settings.TargetVersion = release
					changed = true
				}
			}
		}
		_, err = tx.Exec(ctx, `UPDATE aib_cp_system_settings SET node_update=$1,version=version+CASE WHEN $2 THEN 1 ELSE 0 END,
          updated_at=CASE WHEN $2 THEN $3 ELSE updated_at END WHERE id=1`, settings, changed, now)
		return err
	})
}
