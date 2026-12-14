package app

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ai-builder/controller/internal/api/controlhttp"
	"github.com/ai-builder/controller/internal/api/storagehttp"
	"github.com/ai-builder/controller/internal/capabilities/knowledge"
	"github.com/ai-builder/controller/internal/capabilities/resources"
	"github.com/ai-builder/controller/internal/capabilities/storage"
	"github.com/ai-builder/controller/internal/capabilities/tables"
	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/control/sessions"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

type memoryReference func(context.Context, string, string) (knowledge.MemoryItemSummary, string, error)
type driveReference func(context.Context, string, string) (storage.StorageVolume, error)
type driveRead func(context.Context, storage.StorageVolume, string, int) (map[string]any, error)
type drivePrefetchKey struct{}
type driveReferenceSnapshot struct {
	Volume storage.StorageVolume
	Data   map[string]any
}

func parseDriveReference(id string) (string, string, error) {
	volume, name, found := strings.Cut(id, ":")
	file, err := storage.Path(name)
	if !found || !contract.EntityID(volume).Valid() || err != nil || file == "/" {
		return "", "", referenceInvalid("Drive file references must use volumeId:/path/to/file.")
	}
	return volume, file, nil
}

func (a *App) prefetchReferences(ctx context.Context, user string, refs []controlhttp.Reference) (context.Context, error) {
	if len(refs) > 16 {
		return ctx, referenceInvalid("A message can include at most 16 references.")
	}
	var entries map[string]driveReferenceSnapshot
	var fetchCtx context.Context
	for _, ref := range refs {
		if ref.Kind != "drive_file" {
			continue
		}
		if a.driveReference == nil {
			return ctx, unavailable()
		}
		if entries == nil {
			entries = map[string]driveReferenceSnapshot{}
			var cancel context.CancelFunc
			fetchCtx, cancel = context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
		}
		id, file, err := parseDriveReference(ref.ID)
		if err != nil {
			return ctx, err
		}
		key := id + ":" + file
		if _, known := entries[key]; known {
			continue
		}
		volume, err := a.driveReference(fetchCtx, user, id)
		if err != nil {
			return ctx, err
		}
		data, err := a.readDrive(fetchCtx, volume, file, 8192)
		if err != nil {
			return ctx, err
		}
		entries[key] = driveReferenceSnapshot{Volume: volume, Data: data}
	}
	if entries == nil {
		return ctx, nil
	}
	return context.WithValue(ctx, drivePrefetchKey{}, entries), nil
}

func referenceMissing() error {
	return contract.NewProblem(404, "NOT_FOUND", "The referenced resource was not found.")
}
func referenceInvalid(message string) error {
	return contract.NewProblem(400, "INVALID_REQUEST", message)
}

func (a *App) resolveMessageReferences(ctx context.Context, v sessions.Session, sender string, inputs []controlhttp.Reference) (controlhttp.ReferenceContext, error) {
	var out controlhttp.ReferenceContext
	if len(inputs) == 0 {
		return out, nil
	}
	if len(inputs) > 16 {
		return out, referenceInvalid("A message can include at most 16 references.")
	}
	budget := 8192
	seen := map[controlhttp.Reference]bool{}
	var prompt strings.Builder
	prompt.WriteString("<referenced_resources>\n")
	for _, in := range inputs {
		ref := controlhttp.Reference{Kind: in.Kind, ID: in.ID}
		if ref.Kind == "file" {
			file, err := normalizeWorkspaceReference(ref.ID)
			if err != nil {
				return out, err
			}
			ref.ID = file
		} else if ref.Kind != "drive_file" && !contract.EntityID(ref.ID).Valid() {
			return out, referenceInvalid("References require safe resource IDs.")
		}
		if seen[ref] {
			continue
		}
		seen[ref] = true
		var entry map[string]any
		var err error
		if ref.Kind == "file" {
			ref.Label, ref.Sublabel = ref.ID, "file"
			if in.Sublabel == "dir" {
				ref.Sublabel = "dir"
			}
			out.Files = append(out.Files, ref.ID)
			entry = map[string]any{"kind": "file", "path": ref.ID, "type": ref.Sublabel}
		} else {
			var temporary bool
			ref, entry, temporary, err = a.resolveMessageReference(ctx, v, sender, ref, &budget)
			if err != nil {
				return out, err
			}
			if temporary {
				out.Devices = append(out.Devices, ref.ID)
			}
		}
		out.References = append(out.References, ref)
		line, err := json.Marshal(entry)
		if err != nil {
			return out, err
		}
		prompt.Write(line)
		prompt.WriteByte('\n')
	}
	prompt.WriteString("</referenced_resources>\n\n")
	out.Prompt = prompt.String()
	return out, nil
}

func normalizeWorkspaceReference(value string) (string, error) {
	if !utf8.ValidString(value) || utf8.RuneCountInString(value) > 512 || strings.ContainsFunc(value, unicode.IsControl) {
		return "", referenceInvalid("File references require a safe relative path of 1..512 characters.")
	}
	value = strings.TrimSuffix(strings.ReplaceAll(value, `\`, "/"), "/")
	if value == "" || strings.HasPrefix(value, "/") || strings.Contains(value, ":") {
		return "", referenceInvalid("File references must be relative workspace paths.")
	}
	for _, p := range strings.Split(value, "/") {
		if p == "" || p == "." || p == ".." {
			return "", referenceInvalid("File references cannot contain empty, . or .. path segments.")
		}
	}
	return value, nil
}

func (a *App) resolveMessageReference(ctx context.Context, v sessions.Session, sender string, ref controlhttp.Reference, budget *int) (controlhttp.Reference, map[string]any, bool, error) {
	entry := map[string]any{"id": ref.ID, "kind": ref.Kind}
	temporary := false
	switch ref.Kind {
	case "drive_file":
		if a.driveReference == nil {
			return ref, nil, false, unavailable()
		}
		id, file, err := parseDriveReference(ref.ID)
		if err != nil {
			return ref, nil, false, err
		}
		volume, err := a.driveReference(ctx, sender, id)
		if err != nil {
			return ref, nil, false, err
		}
		entries, _ := ctx.Value(drivePrefetchKey{}).(map[string]driveReferenceSnapshot)
		snapshot, ok := entries[id+":"+file]
		if !ok || !volume.UpdatedAt.Equal(snapshot.Volume.UpdatedAt) || volume.RootImplID != snapshot.Volume.RootImplID ||
			volume.RootSubpath != snapshot.Volume.RootSubpath || !reflect.DeepEqual(volume.Mounts, snapshot.Volume.Mounts) {
			return ref, nil, false, contract.NewProblem(409, "REFERENCE_CHANGED", "The referenced storage volume changed. Retry the message.")
		}
		data := maps.Clone(snapshot.Data)
		if body, ok := data["content"].(string); ok {
			if *budget == 0 {
				delete(data, "content")
				delete(data, "truncated")
			} else {
				clipped := boundedUTF8(body, *budget)
				if len(clipped) < len(body) {
					data["content"], data["truncated"] = clipped, true
				}
				*budget -= len(clipped)
			}
		}
		ref.ID, ref.Label, ref.Sublabel = id+":"+file, data["label"].(string), data["mediaType"].(string)
		return ref, data, false, nil
	case "session":
		source, err := a.canReadSession(ctx, sender, ref.ID, time.Now())
		if err != nil {
			return ref, nil, false, err
		}
		ref.Label, ref.Sublabel = source.Title, source.HarnessID
		entry["status"], entry["shellCommand"] = source.Status, "aib session read "+ref.ID
		total, turn, err := a.control.Sessions.LatestReferenceTurn(ctx, source)
		if err != nil {
			return ref, nil, false, err
		}
		entry["totalTurns"] = total
		if total > 0 && *budget > 256 {
			latest := map[string]any{"turn": total, "status": turn.Status}
			for _, field := range []struct {
				name, text string
				max        int
				cut        bool
			}{
				{"user", turn.User, *budget, turn.UserTruncated},
				{"assistant", turn.Assistant, 2048, turn.AssistantTruncated},
				{"error", turn.Error, 1200, false},
			} {
				text := boundedUTF8(field.text, min(*budget, field.max))
				if text != "" {
					latest[field.name] = text
				}
				if len(text) < len(field.text) || field.cut {
					latest["truncated"] = true
				}
				*budget -= len(text)
			}
			entry["latestTurn"] = latest
		}
	case "machine":
		m, err := a.control.Fleet.Machine(ctx, sender, ref.ID, time.Now())
		if err != nil {
			return ref, nil, false, err
		}
		ref.Label, ref.Sublabel = m.Name, m.OS
		entry["shellCommand"] = "aib status"
	case "memory":
		if a.memoryReference == nil {
			return ref, nil, false, unavailable()
		}
		item, body, err := a.memoryReference(ctx, sender, ref.ID)
		if err != nil {
			return ref, nil, false, err
		}
		ref.Label, ref.Sublabel = item.Title, item.Summary
		if item.Status == "active" && len(body) > 0 && len(body) <= min(*budget, 4096) {
			entry["content"] = body
			*budget -= len(body)
		} else {
			entry["shellCommand"] = "aib memory read " + ref.ID
		}
	case "table":
		if a.tableStore == nil {
			return ref, nil, false, unavailable()
		}
		roles, err := a.roles(ctx, sender)
		if err != nil {
			return ref, nil, false, err
		}
		table, err := a.tableStore.Load(ctx, ref.ID)
		if err != nil {
			return ref, nil, false, tables.Error(err)
		}
		actor := tables.Actor{UserID: sender, Roles: roles, RuntimeProject: &v.ProjectID}
		if err := actor.Authorize(table, "read"); err != nil {
			return ref, nil, false, tables.Error(err)
		}
		table.Columns, err = a.tableStore.Columns(ctx, table.ID)
		if err != nil {
			return ref, nil, false, tables.Error(err)
		}
		columns, err := a.tableStore.SafeTableColumns(ctx, a.data, actor, table)
		if err != nil {
			return ref, nil, false, tables.Error(err)
		}
		labels := make([]string, 0, len(columns))
		for _, col := range columns {
			labels = append(labels, col.Name+" ("+col.Type+")")
		}
		ref.Label, ref.Sublabel = table.Name, boundedUTF8(strings.Join(labels, ", "), 1024)
		entry["shellCommand"] = "aib table query " + ref.ID
	case "event":
		if a.messageStore == nil {
			return ref, nil, false, unavailable()
		}
		events, err := a.messageStore.EventReferences(ctx, []string{ref.ID}, false)
		if err != nil {
			return ref, nil, false, err
		}
		if len(events) == 0 {
			return ref, nil, false, referenceMissing()
		}
		e := events[0]
		if e.Scope == "project" && e.ProjectID != v.ProjectID || e.Scope == "personal" && e.OwnerID != sender {
			return ref, nil, false, referenceMissing()
		}
		if e.Scope == "system" {
			user, err := a.control.Identity.User(ctx, sender)
			if err != nil {
				return ref, nil, false, err
			}
			if !user.IsSiteAdmin {
				return ref, nil, false, referenceMissing()
			}
		}
		ref.Label, ref.Sublabel = e.Summary, e.SourceName
		entry["shellCommand"] = "aib event read " + ref.ID
	case "device":
		var owner string
		var bound bool
		err := pgutil.Executor(ctx, a.state).QueryRow(ctx, `SELECT r.record->>'ownerId',r.record->>'name',coalesce(r.record#>>'{connection,type}',''),
             EXISTS(SELECT 1 FROM aib_cp_project_bindings b JOIN aib_cp_project_members p ON p.project_id=b.project_id AND p.user_id=b.owner_id
                  WHERE b.project_id=$2 AND b.device_id=r.id AND b.owner_id=r.record->>'ownerId' AND p.role IN('owner','admin'))
             FROM aib_res_records r WHERE r.id=$1 AND r.record->>'kind'='device_resource' FOR SHARE`, ref.ID, v.ProjectID).Scan(&owner, &ref.Label, &ref.Sublabel, &bound)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && (owner != sender || v.OwnerID != sender) && !bound {
			return ref, nil, false, referenceMissing()
		}
		if err != nil {
			return ref, nil, false, err
		}
		temporary = !bound
		entry["shellCommand"] = "aib device list"
	default:
		return ref, nil, false, referenceInvalid("Reference kind must be session, memory, device, machine, file, drive_file, table or event.")
	}
	entry["label"], entry["summary"] = ref.Label, ref.Sublabel
	return ref, entry, temporary, nil
}

func boundedUTF8(s string, max int) string {
	if len(s) <= max {
		return s
	}
	for !utf8.RuneStart(s[max]) {
		max--
	}
	return s[:max]
}

func readDriveReference(ctx context.Context, st *storage.Store, volume storage.StorageVolume, file string, budget int) (map[string]any, error) {
	id := volume.ID
	e, err := st.Stat(ctx, volume, file)
	if err != nil {
		return nil, err
	}
	if e.IsDir {
		return nil, referenceInvalid("A drive file reference must point to a file.")
	}
	out := map[string]any{"kind": "drive_file", "id": id + ":" + file, "path": e.Path, "label": e.Name, "size": e.Size,
		"mediaType": e.MediaType, "downloadPath": storagehttp.Prefix + "/volumes/" + id + "/content?" + url.Values{"path": {e.Path}}.Encode(),
		"shellCommand": "aib file pull " + id + " " + quoteDrivePath(e.Path) + " --out " + quoteDrivePath("./"+e.Name)}
	if budget <= 0 || e.Size <= 0 || !e.EditableText {
		return out, nil
	}
	limit := min(int64(budget), e.Size)
	body, _, _, err := st.Open(ctx, volume, e.Path, 0, limit)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	data, err := io.ReadAll(io.LimitReader(body, limit))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) < e.Size {
		for i := 0; i < utf8.UTFMax-1 && len(data) > 0 && !utf8.Valid(data); i++ {
			data = data[:len(data)-1]
		}
	}
	if resources.IsSkillText(data) {
		out["content"], out["truncated"] = string(data), int64(len(data)) < e.Size
		return out, nil
	}
	return out, nil
}

func quoteDrivePath(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'"
}

func (a *App) commandSkill(h *controlhttp.Handler, r *http.Request) (resources.CloudSkillCommandItem, error) {
	var machine string
	ctx, id := r.Context(), r.PathValue("commandId")
	err := a.state.QueryRow(ctx, `SELECT machine_id FROM aib_cp_commands WHERE id=$1 AND kind IN ('message','steer') AND NOT retired`, id).Scan(&machine)
	if errors.Is(err, pgx.ErrNoRows) {
		return resources.CloudSkillCommandItem{}, referenceMissing()
	}
	if err != nil {
		return resources.CloudSkillCommandItem{}, err
	}
	r.SetPathValue("id", machine)
	n, err := h.Node(r)
	if err != nil {
		return resources.CloudSkillCommandItem{}, err
	}
	var payload struct {
		CloudSkills []resources.CloudSkillCommandItem `json:"cloudSkills"`
	}
	err = a.state.QueryRow(ctx, `SELECT c.record#>'{command,payload}' FROM aib_cp_commands c JOIN aib_cp_sessions s ON s.id=c.session_id
        JOIN aib_cp_machines m ON m.id=c.machine_id AND m.instance_id=c.instance_id AND NOT m.revoked
        WHERE c.id=$1 AND c.machine_id=$2 AND c.instance_id=$3 AND c.kind IN ('message','steer') AND NOT c.retired
        AND s.instance_id=c.instance_id AND s.execution_epoch=c.session_epoch AND s.archived_at IS NULL
        AND s.status NOT IN('closed','closing','error','interrupted')
        AND coalesce(s.worker_machine_id,s.machine_id)=c.machine_id
        AND (s.project_id='' OR EXISTS(SELECT 1 FROM aib_cp_project_members p WHERE p.project_id=s.project_id AND p.user_id=s.owner_id))`,
		id, n.MachineID, n.InstanceID).Scan(&payload)
	if errors.Is(err, pgx.ErrNoRows) {
		return resources.CloudSkillCommandItem{}, referenceMissing()
	}
	if err != nil {
		return resources.CloudSkillCommandItem{}, err
	}
	skill, ok := resources.CommandSkill(payload.CloudSkills, r.PathValue("skillId"))
	if !ok {
		return resources.CloudSkillCommandItem{}, referenceMissing()
	}
	return skill, nil
}

func (a *App) wakeHibernatedInbox(ctx context.Context, id string, now time.Time) (bool, contract.CommittedChanges, error) {
	woke, changes, err := a.control.Sessions.WakeHibernatedInbox(ctx, id, func(ctx context.Context, s sessions.Session) (sessions.Instance, string, bool, bool, error) {
		m, err := a.control.Fleet.Machine(ctx, s.OwnerID, s.MachineID, now)
		if err != nil {
			var prob *contract.Problem
			if errors.As(err, &prob) && (prob.Code == "NOT_FOUND" || prob.Code == "FORBIDDEN") {
				return sessions.Instance{}, "", false, false, nil
			}
			return sessions.Instance{}, "", false, false, err
		}
		if m.Revoked {
			return sessions.Instance{}, "", false, false, nil
		}
		cluster := m.Kind == "kubernetes_cluster" || s.WorkerMachineID != ""
		endpoint := ""
		if m.AIBRuntime || cluster {
			endpoint = m.ControllerURL
			if endpoint == "" {
				endpoint = a.publicOrigin
			}
		}
		if cluster {
			return sessions.Instance{MachineID: m.ID}, endpoint, true, true, nil
		}
		if !m.Online || m.InstanceID == "" {
			return sessions.Instance{}, "", false, false, nil
		}
		return sessions.Instance{MachineID: m.ID, InstanceID: m.InstanceID}, endpoint, false, true, nil
	}, now)
	if err != nil {
		var prob *contract.Problem
		if errors.As(err, &prob) {
			switch prob.Code {
			case "NO_CAPACITY", "ACCOUNT_BUSY", "CLUSTER_BUSY", "CLUSTER_UNAVAILABLE", "INSTANCE_CHANGED", "SESSION_NOT_RESUMABLE", "SESSION_CHANGED", "MACHINE_OFFLINE", "NOT_FOUND":
				return true, nil, nil
			}
		}
		return woke, nil, err
	}
	return woke, changes, nil
}

func (a *App) deliverInbox(ctx context.Context, h *controlhttp.Handler, id string, now time.Time) (contract.CommittedChanges, error) {
	if woke, changes, err := a.wakeHibernatedInbox(ctx, id, now); woke || err != nil {
		return changes, err
	}
	entries, err := a.control.Sessions.Inbox(ctx, id, sessions.InboxBatchLimit)
	if err != nil || len(entries) == 0 {
		return nil, err
	}
	type stage struct {
		ctx context.Context
		err error
	}
	staged := make(map[string]stage, len(entries))
	expected := make([]string, 0, len(entries))
	for _, entry := range entries {
		expected = append(expected, entry.ID)
		if len(entry.Message) > 0 {
			prepared, err := h.PrefetchInboxMessage(ctx, entry.SenderUserID, id, entry.Message)
			staged[entry.ID] = stage{prepared, err}
		}
	}
	defer h.MessageSkillsLock()()
	return a.control.Sessions.DeliverInbox(ctx, id, expected, now,
		func(ctx context.Context, s sessions.Session, entry sessions.InboxEntry, now time.Time) (sessions.PreparedMessage, error) {
			p := staged[entry.ID]
			if p.err != nil {
				return sessions.PreparedMessage{}, p.err
			}
			for _, key := range []any{drivePrefetchKey{}, skillPreparationKey{}} {
				if value := p.ctx.Value(key); value != nil {
					ctx = context.WithValue(ctx, key, value)
				}
			}
			return h.PrepareInboxMessage(ctx, s, entry, now)
		}, controlhttp.CombineInboxMessages)
}
