// Package fleet owns Node identities, durable machine intent and release artifacts.
package fleet

import (
	"context"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"reflect"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const onlineTTL = 30 * time.Second
const maxVersion int64 = 1<<53 - 1

type Repository struct {
	pool, artifacts *pgxpool.Pool
	secrets         cipher.AEAD
}

func New(pool, artifacts *pgxpool.Pool, secrets cipher.AEAD) *Repository {
	return &Repository{pool: pool, artifacts: artifacts, secrets: secrets}
}

type Instance struct {
	MachineID  string `json:"machineId"`
	InstanceID string `json:"instanceId"`
}

type Node struct {
	Instance
	Token string `json:"-"`
}

type Capabilities struct {
	Prompt      bool `json:"prompt"`
	Interrupt   bool `json:"interrupt"`
	Permissions bool `json:"permissions"`
	Resume      bool `json:"resume"`
	Steer       bool `json:"steer"`
	Inspect     bool `json:"inspect,omitempty"`
}

type Harness struct {
	ID                string       `json:"id"`
	Name              string       `json:"name"`
	Protocol          string       `json:"protocol"`
	Available         bool         `json:"available"`
	Reason            string       `json:"reason,omitempty"`
	Capabilities      Capabilities `json:"capabilities"`
	ReadinessRevision uint64       `json:"readinessRevision,omitempty"`
	CatalogRevision   uint64       `json:"catalogRevision,omitempty"`
}

type MachineResources struct {
	CPUModel             string    `json:"cpuModel,omitempty"`
	LogicalCPUCount      int       `json:"logicalCpuCount,omitempty"`
	TotalMemoryBytes     *uint64   `json:"totalMemoryBytes,omitempty"`
	AvailableMemoryBytes *uint64   `json:"availableMemoryBytes,omitempty"`
	SampledAt            time.Time `json:"sampledAt"`
}

type NodeStorageReport struct {
	DataRoot     string   `json:"dataRoot"`
	WorkspaceDir string   `json:"workspaceDir"`
	StorageDir   string   `json:"storageDir"`
	CacheDir     string   `json:"cacheDir"`
	AllowedRoots []string `json:"allowedRoots"`
	TotalBytes   uint64   `json:"totalBytes"`
	FreeBytes    uint64   `json:"freeBytes"`
}

type NodeReport struct {
	CaseExecutionVersion int                `json:"caseExecutionVersion"`
	InstanceID           string             `json:"instanceId"`
	OS                   string             `json:"os"`
	Arch                 string             `json:"arch"`
	Version              string             `json:"version"`
	Capacity             int                `json:"capacity"`
	Roots                []string           `json:"roots"`
	Harnesses            []Harness          `json:"harnesses"`
	ActiveSessionIDs     []string           `json:"activeSessionIds,omitempty"`
	ControllerURL        string             `json:"controllerUrl"`
	WorkspaceRuntime     bool               `json:"workspaceRuntime"`
	GitProxyRuntime      bool               `json:"gitProxyRuntime"`
	WorkspaceProbe       bool               `json:"workspaceProbe"`
	WorktreeIfGit        bool               `json:"worktreeIfGit"`
	ScriptExecution      bool               `json:"scriptExecution"`
	AIBRuntime           bool               `json:"aibRuntime"`
	CloudSkills          bool               `json:"cloudSkills"`
	NodeStorage          bool               `json:"nodeStorage"`
	Storage              *NodeStorageReport `json:"storage"`
	ResourceSync         bool               `json:"resourceSync"`
	AccountSync          bool               `json:"accountSync"`
	SessionConfig        bool               `json:"sessionConfig"`
	CatalogProbe         bool               `json:"catalogProbe"`
	MachineSettings      bool               `json:"machineSettings"`
	SettingsVersion      int64              `json:"settingsVersion"`
	Resources            *MachineResources  `json:"resources,omitempty"`
	NodeChannel          string             `json:"nodeChannel"`
	NodeCommit           string             `json:"nodeCommit"`
	BuildTime            string             `json:"buildTime"`
	SelfUpdateMode       string             `json:"selfUpdateMode"`
	SelfUpdate           bool               `json:"selfUpdate"`
	SignedSelfUpdate     bool               `json:"signedSelfUpdate"`
}

type Machine struct {
	CaseLabels      []string  `json:"caseLabels"`
	ID              string    `json:"id"`
	OwnerID         string    `json:"ownerId,omitempty"`
	Kind            string    `json:"kind,omitempty"`
	Name            string    `json:"name"`
	Description     string    `json:"description,omitempty"`
	MetadataVersion int64     `json:"metadataVersion"`
	LastSeen        time.Time `json:"lastSeen"`
	Online          bool      `json:"online"`
	Revoked         bool      `json:"revoked"`
	NodeReport
	UpdateStatus        string          `json:"updateStatus"`
	UpdateTargetVersion string          `json:"updateTargetVersion,omitempty"`
	UpdateError         string          `json:"updateError,omitempty"`
	ClusterID           string          `json:"-"`
	WorkerID            string          `json:"-"`
	ClusterConfig       *ClusterConfig  `json:"clusterConfig,omitempty"`
	ClusterStatus       json.RawMessage `json:"clusterStatus,omitempty"`
	K8sNodeConfig       *K8sNodeConfig  `json:"k8sNodeConfig,omitempty"`
	K8sNodeStatus       json.RawMessage `json:"k8sNodeStatus,omitempty"`
}

func (m Machine) instance() Instance { return Instance{m.ID, m.InstanceID} }

func (m Machine) online(now time.Time) bool {
	return !m.Revoked && !m.LastSeen.IsZero() && !m.LastSeen.After(now.Add(time.Second)) && now.Sub(m.LastSeen) <= onlineTTL
}

func invalid(message string) error { return contract.NewProblem(400, "INVALID_REQUEST", message) }
func conflict(code contract.ErrorCode, message string) error {
	return contract.NewProblem(409, code, message)
}
func missing() error {
	return contract.NewProblem(404, "NOT_FOUND", "The requested Fleet record was not found.")
}
func nodeAuth() error {
	return contract.NewProblem(401, "UNAUTHORIZED", "A current Node credential is required.")
}
func instanceChanged() error {
	return conflict("INSTANCE_CHANGED", "The Node instance is no longer current.")
}

func missingRow(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return missing()
	}
	return err
}

func newID(prefix string) string {
	var b [16]byte
	rand.Read(b[:])
	return prefix + hex.EncodeToString(b[:])
}

func hashToken(token string) string {
	digest := sha256.Sum256([]byte(token))
	return hex.EncodeToString(digest[:])
}

func changes(machine, kind, id string) contract.CommittedChanges {
	return contract.CommittedChanges{{Kind: kind, ID: contract.EntityID(id), MachineID: contract.EntityID(machine)}}
}

func emit(out contract.CommittedChanges, machine, kind, id string) contract.CommittedChanges {
	return append(out, changes(machine, kind, id)[0])
}

const machineColumns = `m.id,m.owner_id,m.kind,m.instance_id,m.version,m.revoked,m.last_seen,m.settings_version,
    coalesce(m.cluster_id,''),coalesce(m.worker_id,''),m.telemetry,m.storage_telemetry,m.active_sessions,m.record->'machine'`

func scanMachine(row pgx.Row, now time.Time, extra ...any) (Machine, error) {
	var m Machine
	var instance string
	var lastSeen *time.Time
	var version, settings int64
	var telemetry *MachineResources
	var storage *NodeStorageReport
	var active []string
	var data json.RawMessage
	err := row.Scan(append([]any{&m.ID, &m.OwnerID, &m.Kind, &instance, &version, &m.Revoked, &lastSeen, &settings, &m.ClusterID, &m.WorkerID, &telemetry, &storage, &active, &data}, extra...)...)
	if err != nil {
		return Machine{}, err
	}
	// Public metadata shares the Machine wire model, with SQL columns authoritative.
	var saved Machine
	if err := json.Unmarshal(data, &saved); err != nil {
		return Machine{}, err
	}
	saved.ID, saved.OwnerID, saved.Kind, saved.Revoked = m.ID, m.OwnerID, m.Kind, m.Revoked
	saved.InstanceID, saved.MetadataVersion, saved.SettingsVersion = instance, version, settings
	saved.ClusterID, saved.WorkerID = m.ClusterID, m.WorkerID
	saved.Resources, saved.Storage, saved.ActiveSessionIDs = telemetry, storage, active
	saved.LastSeen = time.Time{}
	if lastSeen != nil {
		saved.LastSeen = *lastSeen
	}
	saved.CaseLabels = nonNil(saved.CaseLabels)
	saved.Online = saved.online(now)
	return saved, nil
}

func readNode(ctx context.Context, tx pgx.Tx, node Node, now time.Time, write bool) (Machine, error) {
	query := `SELECT ` + machineColumns + ` FROM aib_cp_machines m
        WHERE m.id=$1 AND m.token_hash=$2 AND NOT m.revoked AND m.instance_id<>''`
	if write {
		query += ` FOR UPDATE OF m`
	} else {
		query += ` FOR SHARE OF m`
	}
	m, err := scanMachine(tx.QueryRow(ctx, query, node.MachineID, hashToken(node.Token)), now)
	if errors.Is(err, pgx.ErrNoRows) {
		return Machine{}, nodeAuth()
	}
	if err != nil {
		return Machine{}, err
	}
	if node.InstanceID != "" && node.InstanceID != m.InstanceID {
		return Machine{}, instanceChanged()
	}
	return m, nil
}

func readOwner(ctx context.Context, tx pgx.Tx, owner, machine string, now time.Time, write bool) (Machine, error) {
	query := `SELECT ` + machineColumns + ` FROM aib_cp_machines m WHERE m.id=$1 AND m.owner_id=$2 AND NOT m.revoked`
	if write {
		query += ` FOR UPDATE OF m`
	} else {
		query += ` FOR SHARE OF m`
	}
	m, err := scanMachine(tx.QueryRow(ctx, query, machine, owner), now)
	return m, missingRow(err)
}

func (r *Repository) Machine(ctx context.Context, user, id string, now time.Time) (Machine, error) {
	var m Machine
	err := pgx.BeginTxFunc(ctx, r.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var err error
		m, err = scanMachine(tx.QueryRow(ctx, `SELECT `+machineColumns+` FROM aib_cp_machines m WHERE m.id=$1`, id), now)
		if err != nil {
			return missingRow(err)
		}
		if m.OwnerID == user {
			return nil
		}
		roots, err := machineGrants(ctx, tx, user, id, "")
		if err != nil {
			return err
		}
		if len(roots) == 0 {
			return missing()
		}
		m.Roots = roots
		m.Resources, m.Storage, m.ClusterConfig, m.K8sNodeConfig = nil, nil, nil, nil
		m.ClusterStatus, m.K8sNodeStatus = nil, nil
		m.Description, m.ControllerURL, m.MetadataVersion = "", "", 0
		m.ActiveSessionIDs = nil
		return nil
	})
	if err != nil {
		return Machine{}, err
	}
	return m, nil
}

func machineGrants(ctx context.Context, tx pgx.Tx, user, machine, project string) ([]string, error) {
	rows, err := tx.Query(ctx, `SELECT w.path FROM aib_cp_project_members p JOIN aib_cp_workspaces w ON w.project_id=p.project_id
        WHERE p.user_id=$1 AND w.machine_id=$2 AND NOT w.deleted AND w.status='ready' AND ($3='' OR p.project_id=$3)
        UNION SELECT l.record->>'cwd' FROM aib_cp_project_members p JOIN aib_cp_locations l ON l.project_id=p.project_id
        WHERE p.user_id=$1 AND l.machine_id=$2 AND l.record->>'cwd'<>'' AND ($3='' OR p.project_id=$3)
        ORDER BY 1`, user, machine, project)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

func (r *Repository) Authenticate(ctx context.Context, node Node, now time.Time) (Machine, error) {
	var m Machine
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		var err error
		m, err = readNode(ctx, tx, node, now, false)
		return err
	})
	return m, err
}

type Metadata struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

func (r *Repository) UpdateMetadata(ctx context.Context, owner, id string, expected int64, metadata Metadata, now time.Time) (Machine, contract.CommittedChanges, error) {
	metadata.Name = strings.TrimSpace(metadata.Name)
	if !label(metadata.Name, 128) || len(metadata.Description) > 4096 || !utf8.ValidString(metadata.Description) {
		return Machine{}, nil, invalid("Invalid machine name or description.")
	}
	var m Machine
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		var err error
		m, err = readOwner(ctx, tx, owner, id, now, true)
		if err != nil {
			return err
		}
		if m.MetadataVersion != expected {
			return conflict("VERSION_CONFLICT", "Machine metadata changed.")
		}
		m.Name, m.Description, m.MetadataVersion = metadata.Name, metadata.Description, expected+1
		_, err = tx.Exec(ctx, `UPDATE aib_cp_machines SET version=$2,updated_at=$3,
            record=jsonb_set(record,'{machine}',record->'machine' || $4::jsonb) WHERE id=$1`, id, m.MetadataVersion, now, metadata)
		return err
	})
	if err != nil {
		return Machine{}, nil, err
	}
	return m, changes(id, "machine", id), nil
}

type Heartbeat struct {
	Machine Machine
	Retired *Instance
	Changes contract.CommittedChanges
}

func (r *Repository) Heartbeat(ctx context.Context, id, token string, report NodeReport, now time.Time) (Heartbeat, error) {
	if err := validateReport(report); err != nil {
		return Heartbeat{}, err
	}
	var out Heartbeat
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		m, err := readNode(ctx, tx, Node{Instance: Instance{MachineID: id}, Token: token}, now, true)
		if err != nil {
			return err
		}
		if err := validateActiveSessions(ctx, tx, id, report.ActiveSessionIDs); err != nil {
			return err
		}
		if report.InstanceID != m.InstanceID {
			previous, err := advanceInstance(ctx, tx, m, report.InstanceID, now)
			if err != nil {
				return err
			}
			out.Retired = previous
		} else if err := reconcileReportedSettings(ctx, tx, m, &report, now); err != nil {
			return err
		}
		changed := out.Retired != nil || !m.Online || !sameReport(m.NodeReport, report)
		nextStatus, err := observeNodeUpdate(ctx, tx, m, report, now)
		if err != nil {
			return err
		}
		changed = changed || nextStatus != m.UpdateStatus
		m.UpdateStatus = nextStatus
		if nextStatus == "idle" {
			m.UpdateTargetVersion, m.UpdateError = "", ""
		} else if nextStatus == "failed" && out.Retired != nil && m.UpdateError == "" {
			m.UpdateError = "Node restarted without reporting the requested version."
		}
		report.ActiveSessionIDs = nonNil(report.ActiveSessionIDs)
		_, err = tx.Exec(ctx, `UPDATE aib_cp_machines SET instance_id=$2,last_seen=greatest(last_seen,$3),settings_version=$4,
            active_sessions=$5,telemetry=$6,storage_telemetry=$12,
            last_active_at=CASE WHEN cardinality($5::text[])>0 THEN greatest(last_active_at,$3) ELSE last_active_at END,updated_at=CASE WHEN $7 THEN $3 ELSE updated_at END,
            record=CASE WHEN $7 THEN jsonb_set(record,'{machine}',record->'machine' ||
                ($8::jsonb-ARRAY['activeSessionIds','resources','storage']) || jsonb_build_object(
                'updateStatus',$9::text,'updateTargetVersion',$10::text,'updateError',$11::text)) ELSE record END
            WHERE id=$1`, id, report.InstanceID, now, report.SettingsVersion, report.ActiveSessionIDs, report.Resources, changed, report,
			m.UpdateStatus, m.UpdateTargetVersion, m.UpdateError, report.Storage)
		if err != nil {
			return err
		}
		m.NodeReport = report
		if now.After(m.LastSeen) {
			m.LastSeen = now
		}
		m.Online = m.online(now)
		out.Machine = m
		if changed {
			out.Changes = changes(id, "machine", id)
		}
		return nil
	})
	if err != nil {
		return Heartbeat{}, err
	}
	return out, nil
}

func nonNil[T any](values []T) []T {
	if values == nil {
		return []T{}
	}
	return values
}

func sameReport(a, b NodeReport) bool {
	a.Resources, b.Resources = nil, nil
	a.ActiveSessionIDs, b.ActiveSessionIDs = nil, nil
	if a.Storage != nil {
		storage := *a.Storage
		storage.TotalBytes, storage.FreeBytes = 0, 0
		a.Storage = &storage
	}
	if b.Storage != nil {
		storage := *b.Storage
		storage.TotalBytes, storage.FreeBytes = 0, 0
		b.Storage = &storage
	}
	// Node capabilities are ordinal; the controller assigns catalog revisions separately.
	return reflect.DeepEqual(a, b)
}

func validateActiveSessions(ctx context.Context, db pgutil.DB, machine string, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	var count int
	err := db.QueryRow(ctx, `SELECT count(*) FROM aib_cp_sessions WHERE id=ANY($1)
        AND (worker_machine_id=$2 OR worker_machine_id IS NULL AND machine_id=$2)`, ids, machine).Scan(&count)
	if err != nil {
		return err
	}
	if count != len(ids) {
		return contract.NewProblem(403, "SESSION_FORBIDDEN", "A reported session does not belong to this Node.")
	}
	return nil
}

func advanceInstance(ctx context.Context, tx pgx.Tx, m Machine, next string, now time.Time) (*Instance, error) {
	var seen bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM aib_cp_machine_instances WHERE machine_id=$1 AND instance_id=$2)`, m.ID, next).Scan(&seen); err != nil {
		return nil, err
	}
	if seen {
		return nil, instanceChanged()
	}
	var previous *Instance
	if m.InstanceID != "" {
		old := m.instance()
		previous = &old
		if err := retireInstance(ctx, tx, old, now); err != nil {
			return nil, err
		}
	}
	_, err := tx.Exec(ctx, `INSERT INTO aib_cp_machine_instances(machine_id,instance_id,started_at) VALUES($1,$2,$3)`, m.ID, next, now)
	return previous, err
}

func retireInstance(ctx context.Context, tx pgx.Tx, instance Instance, now time.Time) error {
	for _, query := range []string{
		`INSERT INTO aib_cp_instance_recovery(machine_id,instance_id,retired_at) VALUES($1,$2,$3)
            ON CONFLICT(machine_id,instance_id) DO NOTHING`,
		`UPDATE aib_cp_machine_instances SET retired_at=$3 WHERE machine_id=$1 AND instance_id=$2 AND retired_at IS NULL`,
		`UPDATE aib_cp_commands SET retired=true,updated_at=$3 WHERE machine_id=$1 AND instance_id=$2
            AND workspace_id IS NULL AND session_id='' AND result IS NULL AND NOT retired
            AND kind IN ('inspect','inspect_cancel','account_sync','harness_sync','machine_settings','self_update')`,
		`UPDATE aib_cp_fleet_sync_intents SET status='interrupted',secret=NULL,updated_at=$3
            WHERE machine_id=$1 AND instance_id=$2 AND status='pending'`,
		`UPDATE aib_cp_fleet_sync_targets SET pending_command_id=NULL,updated_at=$3
            WHERE machine_id=$1 AND instance_id=$2 AND pending_command_id IS NOT NULL`,
		`UPDATE aib_cp_operations SET status='interrupted',updated_at=$3 WHERE machine_id=$1 AND instance_id=$2 AND status='pending'`,
	} {
		if _, err := tx.Exec(ctx, query, instance.MachineID, instance.InstanceID, now); err != nil {
			return err
		}
	}
	return nil
}

func (r *Repository) Revoke(ctx context.Context, owner, id string, now time.Time) (Heartbeat, error) {
	var out Heartbeat
	err := pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		m, err := readOwner(ctx, tx, owner, id, now, true)
		if err != nil {
			return err
		}
		if m.InstanceID != "" {
			current := m.instance()
			if err := retireInstance(ctx, tx, current, now); err != nil {
				return err
			}
			out.Retired = &current
		}
		if _, err := tx.Exec(ctx, `UPDATE aib_cp_machines SET revoked=true,token_hash=NULL,updated_at=$2,
            record=record-'tokenHash' WHERE id=$1`, id, now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE aib_cp_node_update_jobs SET status='failed',updated_at=$2 WHERE machine_id=$1
            AND status IN ('pending','downloading','restarting')`, id, now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE aib_cp_enrollments SET used=true,updated_at=$2 WHERE target_machine_id=$1 AND NOT used`, id, now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE aib_cp_cluster_reconcile SET generation=generation+1,due_at=$2,lease_id=NULL,lease_until=NULL WHERE machine_id=$1`,
			id, now); err != nil {
			return err
		}
		m.Revoked, m.Online = true, false
		out.Machine, out.Changes = m, changes(id, "machine", id)
		return nil
	})
	if err != nil {
		return Heartbeat{}, err
	}
	return out, nil
}

func label(value string, max int) bool {
	return strings.TrimSpace(value) != "" && utf8.ValidString(value) && utf8.RuneCountInString(value) <= max &&
		!strings.ContainsFunc(value, unicode.IsControl)
}

func origin(value string) bool {
	parsed, err := url.Parse(value)
	return err == nil && (parsed.Scheme == "https" || parsed.Scheme == "http") && parsed.Hostname() != "" &&
		parsed.User == nil && parsed.RawQuery == "" && !parsed.ForceQuery && parsed.Fragment == "" && (parsed.Path == "" || parsed.Path == "/")
}

func validateReport(p NodeReport) error {
	if !contract.EntityID(p.InstanceID).Valid() || !contract.EntityID(p.Arch).Valid() || !label(p.Version, 128) ||
		p.OS != "windows" && p.OS != "linux" && p.OS != "darwin" || p.CaseExecutionVersion < 0 || p.Capacity < 1 || p.Capacity > 256 ||
		p.Roots == nil || p.Harnesses == nil || len(p.Roots) > 64 || len(p.Harnesses) > 64 || len(p.ActiveSessionIDs) > 256 ||
		p.SettingsVersion < 0 || p.SettingsVersion > maxVersion || p.ControllerURL != "" && !origin(p.ControllerURL) {
		return invalid("Invalid Node identity, capacity, roots, harnesses or settings version.")
	}
	for _, root := range p.Roots {
		if _, ok := contract.MachinePath(root, p.OS == "windows"); !ok {
			return invalid("Node roots must be valid absolute paths.")
		}
	}
	ids := make(map[string]struct{}, len(p.Harnesses))
	for _, h := range p.Harnesses {
		_, exists := ids[h.ID]
		if exists || !contract.EntityID(h.ID).Valid() || !label(h.Name, 128) ||
			h.Protocol != "acp" && h.Protocol != "codex-app-server" && h.Protocol != "pi-rpc" {
			return invalid("Invalid or duplicate Node harness.")
		}
		ids[h.ID] = struct{}{}
	}
	switch p.SelfUpdateMode {
	case "", "binary", "container", "disabled":
	default:
		return invalid("Unsupported Node self-update mode.")
	}
	if p.Resources != nil {
		mem, available := p.Resources.TotalMemoryBytes, p.Resources.AvailableMemoryBytes
		if p.Resources.SampledAt.IsZero() || p.Resources.LogicalCPUCount < 0 || p.Resources.LogicalCPUCount > 1<<20 ||
			p.Resources.CPUModel != "" && !label(p.Resources.CPUModel, 256) ||
			mem != nil && (*mem == 0 || *mem > uint64(maxVersion)) || available != nil && (mem == nil || *available > *mem) {
			return invalid("Invalid Node resource sample.")
		}
	}
	if p.Storage != nil {
		storage := p.Storage
		if len(storage.AllowedRoots) > 256 || storage.FreeBytes > storage.TotalBytes {
			return invalid("Invalid Node storage roots or disk capacity.")
		}
		paths := append([]string{storage.DataRoot, storage.WorkspaceDir, storage.StorageDir, storage.CacheDir}, storage.AllowedRoots...)
		for _, value := range paths {
			if value != "" && !label(value, 4096) {
				return invalid("Invalid Node storage path.")
			}
		}
	}
	return nil
}
