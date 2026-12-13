package resources

import (
	"context"
	"encoding/json"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/jackc/pgx/v5"
)

type Preference struct{ HarnessID, ModelID, Effort, AccountPoolID string }
type AccountSelection struct {
	Preference
	AccountID, Vendor, PayloadHash string
	AccountVersion                 int64
	Secret                         []byte `json:"-"`
}

// EligiblePreference checks the current machine catalog, purpose and scope's
// pool grants in the caller's transaction. Empty vendor means ineligible.
type EligiblePreference func(context.Context, pgx.Tx, Preference) (string, error)

func (s *Store) SelectTx(ctx context.Context, tx pgx.Tx, owner, project, machine string, prefs []Preference, eligible EligiblePreference, now time.Time) (AccountSelection, error) {
	var none AccountSelection
	for _, p := range prefs {
		vendor, err := eligible(ctx, tx, p)
		if err != nil {
			return none, err
		}
		if vendor == "" {
			continue
		}
		if p.AccountPoolID == "" {
			return AccountSelection{Preference: p}, nil
		}
		var pool AccountPool
		err = tx.QueryRow(ctx, `SELECT record FROM aib_res_account_pools WHERE id=$1 AND (record->>'ownerId'=$2 OR EXISTS(SELECT FROM aib_cp_projects WHERE id=$3 AND record#>>ARRAY['accountPoolIds',$4]=$1)) FOR UPDATE`, p.AccountPoolID, owner, project, vendor).Scan(&pool)
		if err == pgx.ErrNoRows {
			continue
		}
		if err != nil {
			return none, err
		}
		if pool.Provider != vendor {
			continue
		}
		rows, err := tx.Query(ctx, `SELECT a.record,coalesce(h.record,'{}'),EXISTS(SELECT 1 FROM aib_cp_account_bindings b WHERE b.account_id=a.id),
 EXISTS(SELECT FROM aib_cp_account_bindings b WHERE b.account_id=a.id AND b.machine_id=$3 AND b.harness_id=$4 AND b.purpose='default' AND b.pool_id=$5)
 FROM aib_res_records a LEFT JOIN aib_res_account_health h ON h.id=a.id
 WHERE a.id=ANY($1) AND a.record->>'ownerId'=$2 ORDER BY a.id FOR SHARE OF a`, pool.AccountIDs, pool.OwnerID, machine, p.HarnessID, p.AccountPoolID)
		if err != nil {
			return none, err
		}
		type candidate struct {
			record      Record
			health      AccountHealthState
			busy, bound bool
		}
		records, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (candidate, error) {
			var c candidate
			err := row.Scan(&c.record, &c.health, &c.busy, &c.bound)
			return c, err
		})
		if err != nil {
			return none, err
		}
		available := map[string]candidate{}
		for _, c := range records {
			a := c.record.Subscription
			if a != nil && a.Provider == vendor && a.HasPayload && a.PayloadVersion > 0 && AccountHealthy(c.health, now) && !QuotaExhausted(a.LastQuota, now) {
				available[c.record.ID] = c
			}
		}
		id := SelectPoolCandidate(&pool, now, func(id string) (PoolCandidate, bool) {
			c, ok := available[id]
			if !ok {
				return PoolCandidate{}, false
			}
			return PoolCandidate{Bound: c.bound, Busy: c.busy, Quota: c.record.Subscription.LastQuota}, true
		})
		if id == "" {
			continue
		}
		record := available[id].record
		var raw []byte
		if err = tx.QueryRow(ctx, `SELECT ciphertext FROM aib_res_blobs WHERE id=$1 FOR SHARE`, record.BlobID).Scan(&raw); err != nil {
			return none, err
		}
		data, err := s.openRecord(record, raw)
		if err != nil {
			return none, err
		}
		var content InventoryContent
		if err = decodeStoredJSON(data, &content); err != nil {
			return none, err
		}
		hash, err := NormalizeAccountPayload(content.AccountPayload)
		if err != nil {
			return none, err
		}
		if hash != record.Subscription.PayloadHash || content.AccountPayload.Vendor != vendor {
			return none, invalidPayload("Account payload does not match the selected version.")
		}
		secret, err := json.Marshal(content.AccountPayload)
		if err != nil {
			return none, err
		}
		if pool.Strategy == "round_robin" && !available[id].bound {
			_, err = tx.Exec(ctx, `UPDATE aib_res_account_pools SET record=jsonb_set(record,'{roundRobinCursor}',to_jsonb($2::integer)),updated_at=$3 WHERE id=$1`, p.AccountPoolID, pool.RoundRobinCursor, now)
			if err != nil {
				return none, err
			}
		}
		return AccountSelection{p, id, vendor, hash, int64(record.Subscription.PayloadVersion), secret}, nil
	}
	return none, contract.NewProblem(409, "NO_ELIGIBLE_ACCOUNT", "No healthy authorized account matches the preference chain.")
}
