package agentplatform

import (
	"context"
	"log/slog"
	"maps"
	"path"
	"slices"
)

type sessionResourceActivity struct {
	kind, action, id, title, scope, projectID string
	meta                                      map[string]any
}

// The resource has already committed. A session event is best-effort and never
// changes the resource response. Call with store.mu held.
func (s *Server) emitSessionResourceActivity(record *sessionRecord, activity sessionResourceActivity) {
	if record == nil {
		return
	}
	if err := s.ensureSessionEventsLoaded(record); err != nil {
		slog.Warn("could not hydrate session for resource activity", "kind", activity.kind, "sessionId", record.Session.ID, "error", err)
		return
	}
	meta := activity.meta
	if meta == nil {
		meta = map[string]any{}
	}
	data := map[string]any{
		"resourceKind": activity.kind, "action": activity.action, "resourceId": activity.id,
		"title": activity.title, "scope": activity.scope, "meta": meta,
	}
	if activity.projectID != "" {
		data["projectId"] = activity.projectID
	}
	updated := *record
	updated.Events = slices.Clip(record.Events)
	updated.EventHashes = maps.Clone(record.EventHashes)
	id := record.Session.ID
	if err := s.systemEvent(&updated, "resource_activity", "", data); err != nil {
		slog.Warn("could not build session resource activity", "kind", activity.kind, "sessionId", id)
		return
	}
	next := s.store.state
	next.Sessions = maps.Clone(next.Sessions)
	next.Sessions[id] = &updated
	if err := s.saveRuntimeState(next); err != nil {
		// A directory sync error can occur after the rename commit point.
		if s.store.state.Sessions[id] == &updated {
			s.notifyRuntimeChanged()
		}
		slog.Warn("could not persist session resource activity", "kind", activity.kind, "sessionId", id)
	}
}

func (s *Server) publishSessionResourceActivity(sessionID string, activity sessionResourceActivity) {
	if sessionID == "" {
		return
	}
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	s.emitSessionResourceActivity(s.store.state.Sessions[sessionID], activity)
}

func sessionResourceScope(projectID string) string {
	if projectID != "" {
		return "project"
	}
	return "personal"
}

func activityText(value string, limit int) string {
	for i := range value {
		if limit == 0 {
			return value[:i]
		}
		limit--
	}
	return value
}

func memoryActivity(action string, item memoryItemRecord) *sessionResourceActivity {
	meta := map[string]any{"version": item.Version}
	if action != "deleted" {
		meta["summary"] = item.Summary
	}
	if action == "updated" {
		meta["prevVersion"] = item.Version - 1
	}
	return &sessionResourceActivity{"memory", action, item.ID, item.Title, item.Scope, item.ProjectID, meta}
}

func driveFileActivity(v StorageVolume, filePath, action string, entry StorageEntry) sessionResourceActivity {
	// filePath is a virtual path within the volume, never a driver/host path.
	meta := map[string]any{"volumeId": v.ID, "path": filePath}
	if action == "uploaded" {
		meta["size"], meta["mediaType"], meta["previewable"] = entry.Size, entry.MediaType, entry.PreviewKind != "none"
	}
	return sessionResourceActivity{"drive_file", action, v.ID + ":" + filePath, path.Base(filePath), string(v.Scope), v.ProjectID, meta}
}

func (s *Server) publishTableActivity(ctx context.Context, a tableActor, t TableSummary, operation, columnID string, result any, err error) {
	if a.session == nil || err != nil {
		return
	}
	var action string
	meta := map[string]any{}
	switch operation {
	case "create", "update", "column", "drop-column":
		t = result.(map[string]any)["table"].(TableSummary)
		meta["columnCount"] = len(t.Columns)
		if operation == "create" {
			action = "created"
			columns := make([]map[string]string, 0, min(len(t.Columns), 6))
			for _, col := range t.Columns[:min(len(t.Columns), 6)] {
				columns = append(columns, map[string]string{"name": col.Name, "type": col.Type})
			}
			meta["rowCount"], meta["columns"] = 0, columns
		} else {
			action = "updated"
			meta["deltaCols"] = 0
			if operation == "drop-column" {
				meta["deltaCols"] = -1
			} else if operation == "column" && columnID == "" {
				meta["deltaCols"] = 1
			}
		}
	case "delete-table":
		action = "deleted"
		meta["columnCount"], meta["rowCount"] = len(t.Columns), t.RowEstimate
	case "append", "upsert", "patch", "delete":
		action = "written"
		var revision int64
		var delta int
		switch rows := result.(type) {
		case tableAppendResult:
			revision, delta = rows.Revision, rows.Inserted
		case map[string]any:
			inserted, _ := rows["inserted"].(int)
			updated, _ := rows["updated"].(int)
			deleted, _ := rows["deleted"].(int64)
			revision, _ = rows["revision"].(int64)
			delta = inserted + updated - int(deleted)
		}
		t, err = s.tables.cachedTableAtRevision(ctx, t.ID, false, revision)
		if err != nil {
			return
		}
		meta["deltaRows"], meta["rowCount"] = delta, t.RowEstimate
	default:
		return
	}
	s.publishSessionResourceActivity(a.session.Session.ID, sessionResourceActivity{"table", action, t.ID, t.Name, t.Scope, t.ProjectID, meta})
}
