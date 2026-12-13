package fleet

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

type Catalog struct {
	MachineID   string          `json:"machineId"`
	HarnessID   string          `json:"harnessId"`
	Generation  int64           `json:"generation"`
	BaseSeq     int64           `json:"baseSeq"`
	Revision    int64           `json:"revision"`
	Invalidated bool            `json:"invalidated"`
	Snapshot    json.RawMessage `json:"snapshot,omitempty"`
	FetchedAt   string          `json:"fetchedAt,omitempty"`
}

type InspectionRequest struct {
	MachineID       string    `json:"-"`
	HarnessID       string    `json:"-"`
	ScopeCwd        string    `json:"-"`
	ExpiresAt       time.Time `json:"-"`
	Kind            string    `json:"kind"`
	Cwd             string    `json:"cwd"`
	ProjectID       string    `json:"projectId,omitempty"`
	Cursor          string    `json:"cursor,omitempty"`
	NativeSessionID string    `json:"nativeSessionId,omitempty"`
	Limit           int       `json:"limit,omitempty"`
	RefreshPolicy   string    `json:"refreshPolicy,omitempty"`
	ForceRefresh    bool      `json:"forceRefresh,omitempty"`
	ModelID         string    `json:"modelId,omitempty"`
	SessionID       string    `json:"sessionId,omitempty"`
	WarmCluster     bool      `json:"warmCluster,omitempty"`
}

type Inspection struct {
	ID                                  string          `json:"id"`
	MachineID                           string          `json:"machineId"`
	HarnessID                           string          `json:"harnessId"`
	ProjectID                           string          `json:"projectId,omitempty"`
	Kind                                string          `json:"kind"`
	Status                              string          `json:"status"`
	CreatedAt                           time.Time       `json:"createdAt"`
	ExpiresAt                           time.Time       `json:"expiresAt"`
	Result                              json.RawMessage `json:"result,omitempty"`
	Generation, BaseSeq, ObservationSeq int64           `json:"-"`
	Applied                             bool            `json:"-"`
	command                             Command
}

func supportsHarness(m Machine, id string, purpose string) error {
	for _, h := range m.Harnesses {
		if h.ID == id && h.Available {
			if purpose == "inspect" && !h.Capabilities.Inspect && !m.CatalogProbe {
				return conflict("HARNESS_UNAVAILABLE", "This harness cannot be inspected.")
			}
			return nil
		}
	}
	return conflict("HARNESS_UNAVAILABLE", "The Node has no available matching harness.")
}

func lockCatalog(ctx context.Context, tx pgx.Tx, machine, harness string) (Catalog, error) {
	_, err := tx.Exec(ctx, `INSERT INTO aib_cp_catalog_records(id,machine_id,harness_id,record)
        VALUES($1,$2,$3,'{}') ON CONFLICT(machine_id,harness_id) DO NOTHING`, pgutil.EncodeTextKey(machine+"\x00"+harness), machine, harness)
	if err != nil {
		return Catalog{}, err
	}
	return scanCatalog(tx.QueryRow(ctx, `SELECT `+catalogColumns+` FROM aib_cp_catalog_records
        WHERE machine_id=$1 AND harness_id=$2 FOR UPDATE`, machine, harness))
}

const catalogColumns = `machine_id,harness_id,generation,base_seq,revision,invalidated,record->'snapshot',coalesce(record->>'fetchedAt','')`

func scanCatalog(row pgx.Row) (Catalog, error) {
	var c Catalog
	err := row.Scan(&c.MachineID, &c.HarnessID, &c.Generation, &c.BaseSeq, &c.Revision, &c.Invalidated, &c.Snapshot, &c.FetchedAt)
	return c, err
}

func (r *Repository) Catalog(ctx context.Context, machine, harness string) (Catalog, error) {
	c, err := scanCatalog(r.pool.QueryRow(ctx, `SELECT `+catalogColumns+` FROM aib_cp_catalog_records WHERE machine_id=$1 AND harness_id=$2`, machine, harness))
	return c, missingRow(err)
}

func invalidateCatalog(ctx context.Context, tx pgx.Tx, machine, harness string, now time.Time) error {
	if _, err := lockCatalog(ctx, tx, machine, harness); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM aib_cp_catalog_models WHERE machine_id=$1 AND harness_id=$2`, machine, harness); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE aib_cp_catalog_records SET generation=generation+1,base_seq=0,
        invalidated=true,updated_at=$3 WHERE machine_id=$1 AND harness_id=$2`, machine, harness, now)
	return err
}

func (r *Repository) InvalidateCatalog(ctx context.Context, owner, machine, harness string, now time.Time) (contract.CommittedChanges, error) {
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		if _, err := readOwner(ctx, tx, owner, machine, now, false); err != nil {
			return err
		}
		return invalidateCatalog(ctx, tx, machine, harness, now)
	})
	if err != nil {
		return nil, err
	}
	return changes(machine, "catalog", harness), nil
}

func (r *Repository) QueueInspection(ctx context.Context, owner string, req InspectionRequest, now time.Time) (Inspection, Command, contract.CommittedChanges, error) {
	return r.queueInspection(ctx, nil, owner, req, now)
}

func (r *Repository) QueueCaseCatalogTx(ctx context.Context, tx pgx.Tx, owner string, req InspectionRequest, now time.Time) (Inspection, Command, contract.CommittedChanges, error) {
	req.Kind, req.RefreshPolicy, req.ModelID = "catalog", "force", ""
	if req.ProjectID != "" {
		req.ScopeCwd = req.Cwd
	}
	return r.queueInspection(ctx, tx, owner, req, now)
}

func (r *Repository) queueInspection(ctx context.Context, outer pgx.Tx, owner string, req InspectionRequest, now time.Time) (Inspection, Command, contract.CommittedChanges, error) {
	switch req.Kind {
	case "catalog", "account", "native_sessions", "native_session":
	default:
		return Inspection{}, Command{}, nil, invalid("Unknown harness inspection kind.")
	}
	if req.Kind != "catalog" && (req.RefreshPolicy != "" || req.ForceRefresh || req.ModelID != "" || req.SessionID != "" || req.WarmCluster) {
		return Inspection{}, Command{}, nil, invalid("Refresh and model context require a catalog inspection.")
	}
	if req.RefreshPolicy != "" && req.RefreshPolicy != "auto" && req.RefreshPolicy != "force" {
		return Inspection{}, Command{}, nil, invalid("refreshPolicy must be auto or force.")
	}
	if req.SessionID != "" && !contract.EntityID(req.SessionID).Valid() {
		return Inspection{}, Command{}, nil, invalid("Invalid catalog sessionId.")
	}
	if !req.ExpiresAt.After(now) || req.Limit < 0 || req.Limit > 200 ||
		req.ModelID != "" && !label(req.ModelID, 256) {
		return Inspection{}, Command{}, nil, invalid("Invalid inspection expiry, limit or model.")
	}
	op := Inspection{ID: newID("inspect_"), MachineID: req.MachineID, HarnessID: req.HarnessID, Kind: req.Kind, Status: "pending",
		ProjectID: req.ProjectID, CreatedAt: now, ExpiresAt: req.ExpiresAt}
	queue := func(tx pgx.Tx) error {
		m, err := scanMachine(tx.QueryRow(ctx, `SELECT `+machineColumns+` FROM aib_cp_machines m WHERE m.id=$1 AND NOT m.revoked FOR SHARE OF m`,
			req.MachineID), now)
		if err != nil {
			return missingRow(err)
		}
		if m.OwnerID != owner && req.ProjectID == "" {
			var admin bool
			if outer != nil {
				if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT FROM aib_cp_users WHERE id=$1 AND is_site_admin)", owner).Scan(&admin); err != nil {
					return err
				}
			}
			if !admin {
				return missing()
			}
		}
		if m.OwnerID != owner && req.ProjectID != "" {
			grants, err := machineGrants(ctx, tx, owner, m.ID, req.ProjectID)
			if err != nil {
				return err
			}
			if outer != nil && m.ClusterID != "" && !slices.Contains(grants, req.Cwd) {
				cluster, err := machineGrants(ctx, tx, owner, m.ClusterID, req.ProjectID)
				if err != nil {
					return err
				}
				grants = append(grants, cluster...)
			}
			root := slices.IndexFunc(grants, func(value string) bool {
				if outer != nil {
					return req.Cwd == value
				}
				return contract.MachinePathWithin(req.Cwd, value, m.OS == "windows")
			})
			if root < 0 {
				return contract.NewProblem(403, "PROJECT_DIRECTORY_DENIED", "Choose an authorized project directory.")
			}
			req.ScopeCwd = grants[root]
		} else if req.Cwd != "" && !slices.ContainsFunc(m.Roots, func(root string) bool { return contract.MachinePathWithin(req.Cwd, root, m.OS == "windows") }) {
			return contract.NewProblem(403, "ROOT_DENIED", "Choose a directory within the Node roots.")
		}
		if err := supportsHarness(m, req.HarnessID, "inspect"); err != nil {
			return err
		}
		force := req.ForceRefresh || req.RefreshPolicy == "force"
		if req.Kind == "catalog" {
			row, err := lockCatalog(ctx, tx, m.ID, req.HarnessID)
			if err != nil {
				return err
			}
			op.Generation, op.BaseSeq = row.Generation, row.BaseSeq
			if req.RefreshPolicy == "auto" && !force && !row.Invalidated && len(row.Snapshot) != 0 {
				op.Result, err = cachedCatalog(row.Snapshot, req.ModelID)
				if err != nil {
					return err
				}
			}
			if op.Result == nil && m.Kind == "kubernetes_cluster" {
				op.Result, err = json.Marshal(catalogSnapshot{Kind: "catalog", Models: []map[string]json.RawMessage{}})
				if err != nil {
					return err
				}
			}
		}
		if op.Result != nil {
			op.Status = "succeeded"
			_, err = tx.Exec(ctx, `INSERT INTO aib_cp_operations(id,owner_id,project_id,machine_id,harness_id,kind,status,expires_at,result,record,updated_at)
				VALUES($1,$2,$3,$4,$5,$6,'succeeded',$7,$8,$9,$10)`, op.ID, owner, op.ProjectID, m.ID, op.HarnessID, op.Kind, op.ExpiresAt, op.Result, op, now)
			return err
		}
		if !m.Online {
			return conflict("NODE_OFFLINE", "Wait for the Node to come online.")
		}
		payload := map[string]any{"harnessId": req.HarnessID, "cwd": req.Cwd, "kind": req.Kind}
		if req.Kind != "account" {
			payload["limit"] = req.Limit
		}
		if req.ProjectID != "" {
			payload["projectId"], payload["scopeCwd"] = req.ProjectID, req.ScopeCwd
		}
		if req.ModelID != "" {
			payload["modelId"] = req.ModelID
		}
		if req.NativeSessionID != "" {
			payload["nativeSessionId"] = req.NativeSessionID
		}
		if req.Cursor != "" {
			payload["cursor"] = req.Cursor
		}
		if req.Kind == "catalog" {
			if force || req.RefreshPolicy == "auto" && !m.CatalogProbe && m.SessionConfig {
				payload["forceRefresh"] = true
			} else if req.RefreshPolicy == "auto" && m.CatalogProbe {
				payload["allowColdProbe"] = true
			}
			if err := tx.QueryRow(ctx, `SELECT nextval('aib_cp_catalog_observation_seq')`).Scan(&op.ObservationSeq); err != nil {
				return err
			}
		}
		op.command = commandFor(m.instance(), op.ID, "inspect", payload, now)
		if err := writeCommand(ctx, tx, m.instance(), op.command); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO aib_cp_operations(id,owner_id,project_id,machine_id,harness_id,instance_id,kind,status,
            expires_at,generation,base_seq,observation_seq,model_id,command_id,record,updated_at)
            VALUES($1,$2,$3,$4,$5,$6,$7,'pending',$8,$9,$10,$11,$12,$1,$13,$14)`,
			op.ID, owner, req.ProjectID, m.ID, req.HarnessID, m.InstanceID, op.Kind, op.ExpiresAt, op.Generation, op.BaseSeq,
			op.ObservationSeq, req.ModelID, op, now)
		return err
	}
	var err error
	if outer != nil {
		err = queue(outer)
	} else {
		err = pgutil.Transact(ctx, r.pool, queue)
	}
	if err != nil {
		return Inspection{}, Command{}, nil, err
	}
	if op.command.ID == "" {
		return op, Command{}, changes(op.MachineID, "inspection", op.ID), nil
	}
	return op, op.command, emit(changes(op.MachineID, "command", op.ID), op.MachineID, "inspection", op.ID), nil
}

func (r *Repository) Inspection(ctx context.Context, owner, id string, now time.Time) (Inspection, error) {
	var op, record Inspection
	err := r.pool.QueryRow(ctx, `SELECT id,machine_id,harness_id,project_id,kind,status,expires_at,generation,base_seq,
        observation_seq,result,record FROM aib_cp_operations WHERE id=$1 AND owner_id=$2`, id, owner).
		Scan(&op.ID, &op.MachineID, &op.HarnessID, &op.ProjectID, &op.Kind, &op.Status, &op.ExpiresAt, &op.Generation, &op.BaseSeq, &op.ObservationSeq,
			&op.Result, &record)
	if err != nil {
		return Inspection{}, missingRow(err)
	}
	op.CreatedAt = record.CreatedAt
	if op.Status == "pending" && !op.ExpiresAt.After(now) {
		op.Status = "expired"
	}
	return op, nil
}

func (r *Repository) CancelInspection(ctx context.Context, owner, id string, now time.Time) (contract.CommittedChanges, error) {
	var node Instance
	var cancel Command
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		var machine string
		err := tx.QueryRow(ctx, `SELECT machine_id FROM aib_cp_operations WHERE id=$1 AND owner_id=$2`, id, owner).Scan(&machine)
		if err != nil {
			return missingRow(err)
		}
		m, err := scanMachine(tx.QueryRow(ctx, `SELECT `+machineColumns+` FROM aib_cp_machines m WHERE m.id=$1 FOR SHARE OF m`, machine), now)
		if err != nil {
			return missingRow(err)
		}
		node = m.instance()
		var instance string
		var command *string
		err = tx.QueryRow(ctx, `UPDATE aib_cp_operations SET status='cancelled',updated_at=$3 WHERE id=$1 AND owner_id=$2 AND status='pending'
            RETURNING instance_id,command_id`, id, owner, now).Scan(&instance, &command)
		if errors.Is(err, pgx.ErrNoRows) {
			return staleACK()
		}
		if err != nil {
			return err
		}
		if command != nil {
			if _, err := tx.Exec(ctx, `UPDATE aib_cp_commands SET retired=true,updated_at=$2 WHERE id=$1 AND result IS NULL`, *command, now); err != nil {
				return err
			}
		}
		if m.Online && node.InstanceID == instance {
			cancel = commandFor(node, newID("command_"), "inspect_cancel", map[string]any{"inspectionId": id}, now)
			return writeCommand(ctx, tx, node, cancel)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	out := changes(node.MachineID, "inspection", id)
	if cancel.ID != "" {
		out = emit(out, node.MachineID, "command", cancel.ID)
	}
	return out, nil
}

func (r *Repository) AcknowledgeInspectionCancel(ctx context.Context, node Node, id string, result CommandResult, now time.Time) error {
	return pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		if _, err := requiredNode(ctx, tx, node, now, false); err != nil {
			return err
		}
		return finishCommand(ctx, tx, node.Instance, id, "inspect_cancel", result, now)
	})
}

type InspectionACK struct {
	CommandID string
	Result    json.RawMessage
	Outcome   CommandResult
}

func (r *Repository) AcknowledgeInspection(ctx context.Context, node Node, ack InspectionACK, now time.Time) (Inspection, contract.CommittedChanges, error) {
	if ack.Outcome.OK && !jsonObject(ack.Result, 128<<10) || !ack.Outcome.OK && len(ack.Result) != 0 {
		return Inspection{}, nil, invalid("Invalid inspection result.")
	}
	var op Inspection
	var committed contract.CommittedChanges
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		m, err := requiredNode(ctx, tx, node, now, false)
		if err != nil {
			return err
		}
		var model string
		var stored Inspection
		err = tx.QueryRow(ctx, `SELECT id,machine_id,harness_id,project_id,kind,expires_at,generation,base_seq,observation_seq,model_id,record
            FROM aib_cp_operations WHERE command_id=$1 AND machine_id=$2 AND instance_id=$3 AND status='pending'
              AND expires_at>$4 FOR UPDATE`, ack.CommandID, m.ID, m.InstanceID, now).
			Scan(&op.ID, &op.MachineID, &op.HarnessID, &op.ProjectID, &op.Kind, &op.ExpiresAt, &op.Generation, &op.BaseSeq, &op.ObservationSeq, &model, &stored)
		if err != nil {
			return ackRow(err)
		}
		op.CreatedAt = stored.CreatedAt
		op.Status = "failed"
		if ack.Outcome.OK {
			var envelope struct {
				Kind string `json:"kind"`
			}
			if err := json.Unmarshal(ack.Result, &envelope); err != nil || envelope.Kind != op.Kind {
				return invalid("Inspection result kind does not match.")
			}
			op.Status, op.Result = "succeeded", ack.Result
			if op.Kind == "catalog" {
				applied, err := applyCatalog(ctx, tx, op, model, ack.Result, now)
				if err != nil {
					return err
				}
				op.Applied = applied
				if applied {
					committed = emit(committed, m.ID, "catalog", op.HarnessID)
				}
			}
		}
		if err := finishCommand(ctx, tx, node.Instance, ack.CommandID, "inspect", ack.Outcome, now); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE aib_cp_operations SET status=$2,result=$3,updated_at=$4 WHERE id=$1`, op.ID, op.Status, op.Result, now)
		return err
	})
	if err != nil {
		return Inspection{}, nil, err
	}
	return op, emit(committed, node.MachineID, "inspection", op.ID), nil
}

type catalogSnapshot struct {
	Kind         string `json:"kind"`
	Capabilities struct {
		Models         bool `json:"models"`
		ModelSelection bool `json:"modelSelection"`
		Skills         bool `json:"skills"`
		Commands       bool `json:"commands"`
		NativeSessions bool `json:"nativeSessions"`
		NativeHistory  bool `json:"nativeHistory"`
		Account        bool `json:"account,omitempty"`
	} `json:"capabilities"`
	HarnessKey     string                       `json:"harnessKey,omitempty"`
	DefaultModelID string                       `json:"defaultModelId,omitempty"`
	Models         []map[string]json.RawMessage `json:"models"`
	ConfigOptions  json.RawMessage              `json:"configOptions,omitempty"`
}

func cachedCatalog(raw json.RawMessage, model string) (json.RawMessage, error) {
	// Older snapshots omitted capability flags required by the Dashboard.
	var snapshot catalogSnapshot
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		return nil, err
	}
	if snapshot.Kind != "catalog" || len(snapshot.Models) == 0 {
		return nil, nil
	}
	if model != "" && !slices.ContainsFunc(snapshot.Models, func(m map[string]json.RawMessage) bool {
		options := m["configOptions"]
		return catalogModelID(m) == model && len(options) > 0 && options[0] == '['
	}) {
		return nil, nil
	}
	return json.Marshal(snapshot)
}

func catalogModelID(model map[string]json.RawMessage) string {
	var id string
	_ = json.Unmarshal(model["id"], &id)
	return id
}

func applyCatalog(ctx context.Context, tx pgx.Tx, op Inspection, model string, result json.RawMessage, now time.Time) (bool, error) {
	c, err := lockCatalog(ctx, tx, op.MachineID, op.HarnessID)
	if err != nil {
		return false, err
	}
	seq := op.ObservationSeq
	if c.Generation != op.Generation || seq <= c.BaseSeq || model != "" && c.BaseSeq != op.BaseSeq {
		return false, nil
	}
	var incoming catalogSnapshot
	if err := json.Unmarshal(result, &incoming); err != nil || !incoming.Capabilities.Models || len(incoming.Models) == 0 || len(incoming.Models) > 4096 {
		return false, invalid("A catalog snapshot needs a bounded model list.")
	}
	ids := make(map[string]bool, len(incoming.Models))
	for _, m := range incoming.Models {
		id := catalogModelID(m)
		if !label(id, 256) || ids[id] {
			return false, invalid("Invalid or duplicate catalog model.")
		}
		ids[id] = true
		delete(m, "configOptionsLoaded")
	}
	if model != "" {
		i := slices.IndexFunc(incoming.Models, func(m map[string]json.RawMessage) bool { return catalogModelID(m) == model })
		if i < 0 {
			return false, invalid("Catalog response lacks the requested model.")
		}
		options := incoming.Models[i]["configOptions"]
		if len(options) == 0 {
			options = incoming.ConfigOptions
		}
		if len(options) == 0 || len(c.Snapshot) == 0 {
			return false, nil
		}
		if err := json.Unmarshal(c.Snapshot, &incoming); err != nil {
			return false, err
		}
		i = slices.IndexFunc(incoming.Models, func(m map[string]json.RawMessage) bool { return catalogModelID(m) == model })
		if i < 0 {
			return false, nil
		}
		tag, err := tx.Exec(ctx, `INSERT INTO aib_cp_catalog_models(machine_id,harness_id,model_id,observation_seq,config_options)
            VALUES($1,$2,$3,$4,$5) ON CONFLICT(machine_id,harness_id,model_id) DO UPDATE
            SET observation_seq=excluded.observation_seq,config_options=excluded.config_options
            WHERE aib_cp_catalog_models.observation_seq<excluded.observation_seq`, op.MachineID, op.HarnessID, model, seq, options)
		if err != nil || tag.RowsAffected() == 0 {
			return false, err
		}
		incoming.Models[i]["configOptions"] = options
	} else {
		rows, err := tx.Query(ctx, `SELECT model_id,config_options,observation_seq FROM aib_cp_catalog_models
            WHERE machine_id=$1 AND harness_id=$2`, op.MachineID, op.HarnessID)
		if err != nil {
			return false, err
		}
		type modelState struct {
			ID      string
			Options json.RawMessage
			Seq     int64
		}
		states, err := pgx.CollectRows(rows, pgx.RowToStructByPos[modelState])
		if err != nil {
			return false, err
		}
		current := make(map[string]modelState, len(states))
		for _, state := range states {
			current[state.ID] = state
		}
		for _, m := range incoming.Models {
			previous := current[catalogModelID(m)]
			if len(previous.Options) > 0 && (previous.Seq > seq || len(m["configOptions"]) == 0) {
				m["configOptions"] = previous.Options
			}
		}
		if _, err := tx.Exec(ctx, `DELETE FROM aib_cp_catalog_models WHERE machine_id=$1 AND harness_id=$2 AND observation_seq<=$3`,
			op.MachineID, op.HarnessID, seq); err != nil {
			return false, err
		}
	}
	for _, m := range incoming.Models {
		if catalogModelID(m) == incoming.DefaultModelID && len(m["configOptions"]) > 0 {
			incoming.ConfigOptions = m["configOptions"]
			break
		}
	}
	_, err = tx.Exec(ctx, `UPDATE aib_cp_catalog_records SET revision=revision+1,
        base_seq=CASE WHEN $3='' THEN $4 ELSE base_seq END, invalidated=invalidated AND $3<>'',
        record=jsonb_build_object('snapshot',$5::jsonb,'fetchedAt',$6::text),updated_at=$7
        WHERE machine_id=$1 AND harness_id=$2`, op.MachineID, op.HarnessID, model, seq, incoming, now.Format(time.RFC3339Nano), now)
	return err == nil, err
}

func jsonObject(raw json.RawMessage, maximum int) bool {
	return len(raw) > 0 && len(raw) <= maximum && raw[0] == '{' && json.Valid(raw)
}

type CatalogObservation struct {
	OpenID         string                       `json:"openId"`
	ModelID        string                       `json:"modelId,omitempty"`
	FetchedAt      time.Time                    `json:"fetchedAt"`
	HarnessKey     string                       `json:"harnessKey"`
	DefaultModelID string                       `json:"defaultModelId,omitempty"`
	Capabilities   json.RawMessage              `json:"capabilities"`
	Models         []map[string]json.RawMessage `json:"models"`
	ConfigOptions  json.RawMessage              `json:"configOptions,omitempty"`
}

func (r *Repository) ObserveCatalog(ctx context.Context, node Node, id, event, hash string, data CatalogObservation, now time.Time) (bool, contract.CommittedChanges, error) {
	if !contract.EntityID(event).Valid() || !contract.EntityID(data.OpenID).Valid() || data.FetchedAt.IsZero() || data.FetchedAt.After(now.Add(5*time.Minute)) || len(data.HarnessKey) > 256 {
		return true, nil, nil
	}
	var applied bool
	var op Inspection
	dropped := true
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		if _, err := requiredNode(ctx, tx, node, now, false); err != nil {
			return err
		}
		var generation int64
		err := tx.QueryRow(ctx, `SELECT s.machine_id,s.harness_id,c.catalog_generation FROM aib_cp_sessions s
			JOIN aib_cp_commands c ON c.session_id=s.id AND c.id=$3 AND c.machine_id=$1 AND c.instance_id=$2
			WHERE s.id=$4 AND coalesce(nullif(s.worker_machine_id,''),s.machine_id)=$1 AND s.instance_id=$2
			AND s.archived_at IS NULL AND s.status IN('opening','running','idle','waiting_permission')
			AND c.session_epoch=s.execution_epoch AND c.catalog_generation IS NOT NULL AND NOT c.retired
			AND NOT EXISTS(SELECT 1 FROM aib_cp_commands next WHERE next.session_id=s.id AND next.catalog_generation IS NOT NULL AND next.ord>c.ord AND NOT next.retired)
			FOR UPDATE OF s`, node.MachineID, node.InstanceID, data.OpenID, id).Scan(&op.MachineID, &op.HarnessID, &generation)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		var existing string
		err = tx.QueryRow(ctx, `SELECT request_hash FROM aib_cp_catalog_observations WHERE session_id=$1 AND event_id=$2`, id, event).Scan(&existing)
		if err == nil {
			dropped = existing != hash
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		var count int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM aib_cp_catalog_observations WHERE session_id=$1`, id).Scan(&count); err != nil {
			return err
		}
		if count >= 2048 {
			return nil
		}
		current, err := lockCatalog(ctx, tx, op.MachineID, op.HarnessID)
		if err != nil {
			return err
		}
		if current.Generation != generation {
			return nil
		}
		op.Generation, op.BaseSeq = generation, current.BaseSeq
		if err := tx.QueryRow(ctx, `SELECT nextval('aib_cp_catalog_observation_seq')`).Scan(&op.ObservationSeq); err != nil {
			return err
		}
		raw, err := json.Marshal(map[string]any{"kind": "catalog", "capabilities": data.Capabilities, "harnessKey": data.HarnessKey, "defaultModelId": data.DefaultModelID, "models": data.Models, "configOptions": data.ConfigOptions})
		if err != nil {
			return err
		}
		applied, err = applyCatalog(ctx, tx, op, data.ModelID, raw, data.FetchedAt)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO aib_cp_catalog_observations(session_id,event_id,request_hash) VALUES($1,$2,$3)`, id, event, hash)
		dropped = false
		return err
	})
	if err != nil {
		var issue *contract.Problem
		if errors.As(err, &issue) && issue.Status == 400 {
			return true, nil, nil
		}
		return false, nil, err
	}
	if !applied {
		return dropped, nil, nil
	}
	return dropped, changes(op.MachineID, "catalog", op.HarnessID), nil
}
