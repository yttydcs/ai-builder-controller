package agentplatform

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"mime"
	"net/http"
	"sync"
)

type MessageAttachment struct {
	AssetID     string `json:"assetId"`
	Name        string `json:"name,omitempty"`
	MediaType   string `json:"mediaType,omitempty"`
	Size        int64  `json:"size,omitempty"`
	Previewable bool   `json:"previewable,omitempty"`
}

func (s *Server) resolveAttachments(st *state, r *http.Request, projectID string, input []MessageAttachment) ([]MessageAttachment, error) {
	if len(input) == 0 {
		return nil, nil
	}
	p := actor(r)
	if p.Legacy || p.CookieToken == "" || runtimeSource(st, r) != nil {
		return nil, problem(403, "ACCOUNT_REQUIRED", "Sign in with a personal account to send attachments.")
	}
	s.resources.mu.Lock()
	defer s.resources.mu.Unlock()
	out := []MessageAttachment{}
	seen := map[string]bool{}
	for _, att := range input {
		if seen[att.AssetID] {
			continue
		}
		record, ok := s.resources.state.Records[att.AssetID]
		if !safeID(att.AssetID) || !ok || record.Kind != "asset" {
			return nil, missing()
		}
		if record.ProjectID == "" && record.OwnerID != p.UserID ||
			record.ProjectID != "" && (record.ProjectID != projectID || projectRole(st, p.UserID, projectID) == "") {
			return nil, missing()
		}
		seen[att.AssetID] = true
		out = append(out, MessageAttachment{AssetID: record.ID, Name: record.Name, MediaType: record.MediaType, Size: record.Size, Previewable: previewable(record.MediaType)})
		if len(out) > 8 {
			return nil, invalid("At most 8 unique attachments are supported per message.")
		}
	}
	return out, nil
}

func mergeAttachments(dst, src []MessageAttachment) []MessageAttachment {
	seen := map[string]bool{}
	for _, att := range dst {
		seen[att.AssetID] = true
	}
	for _, att := range src {
		if !seen[att.AssetID] && len(dst) < 16 {
			dst = append(dst, att)
			seen[att.AssetID] = true
		}
	}
	return dst
}

// State maps contain typed values during a transaction and JSON values after reload.
func attachmentsContain(value any, id string) bool {
	if atts, ok := value.([]MessageAttachment); ok {
		for _, att := range atts {
			if att.AssetID == id {
				return true
			}
		}
		return false
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return false
	}
	var atts []MessageAttachment
	if json.Unmarshal(raw, &atts) != nil {
		return false
	}
	for _, att := range atts {
		if att.AssetID == id {
			return true
		}
	}
	return false
}

func (s *Server) sessionAttachmentHTTP(w http.ResponseWriter, r *http.Request) {
	s.store.mu.Lock()
	release := sync.OnceFunc(s.store.mu.Unlock)
	defer release()
	w = &resourceResponseWriter{ResponseWriter: w, release: release}
	w.Header().Set("Referrer-Policy", "no-referrer")
	st := &s.store.state
	p, err := s.authenticate(st, r)
	if err != nil {
		writeError(w, err)
		return
	}
	record := st.Sessions[r.PathValue("id")]
	id := r.PathValue("assetId")
	if record == nil || !safeID(id) {
		writeError(w, missing())
		return
	}
	withActor(r, p)
	share, err := s.sessionRequestShare(st, r, record.Session)
	if err != nil {
		writeError(w, err)
		return
	}
	record = sharedSessionRecord(record, share)
	if !sessionContainsAttachment(record, id) {
		writeError(w, missing())
		return
	}
	s.writeAttachment(w, id, r.URL.Query().Get("preview") == "1")
}

func sessionContainsAttachment(record *sessionRecord, id string) bool {
	if eventsContainAttachment(record.Events, id) {
		return true
	}
	for _, env := range record.Inbox {
		if attachmentsContain(env.Attachments, id) {
			return true
		}
	}
	return false
}

func eventsContainAttachment(events []Event, id string) bool {
	for _, e := range events {
		if attachmentsContain(e.Data["attachments"], id) {
			return true
		}
	}
	return false
}

func (s *Server) publicShareAttachmentHTTP(w http.ResponseWriter, r *http.Request) {
	s.store.mu.Lock()
	release := sync.OnceFunc(s.store.mu.Unlock)
	defer release()
	w = &resourceResponseWriter{ResponseWriter: w, release: release}
	w.Header().Set("Referrer-Policy", "no-referrer")
	st := &s.store.state
	query := r.URL.Query()
	input := publicShareVisitor{ShareToken: query.Get("shareToken"), VisitorID: query.Get("visitorId")}
	share, _, err := s.publicShareAccess(st, r, input, query.Get("viewToken"))
	if err != nil {
		writeError(w, err)
		return
	}
	record := st.Sessions[share.Share.SessionID]
	id := r.PathValue("assetId")
	if !safeID(id) || !eventsContainAttachment(visibleSessionEvents(record, share.access(record.Session.ID)), id) {
		writeError(w, missing())
		return
	}
	s.writeAttachment(w, id, query.Get("preview") == "1")
}

func (s *Server) commandAttachmentHTTP(w http.ResponseWriter, r *http.Request) {
	s.store.mu.Lock()
	release := sync.OnceFunc(s.store.mu.Unlock)
	defer release()
	w = &resourceResponseWriter{ResponseWriter: w, release: release}
	st := &s.store.state
	var command *commandRecord
	for _, c := range st.Commands {
		if c.Command.ID == r.PathValue("commandId") {
			command = c
			break
		}
	}
	if command == nil {
		writeError(w, missing())
		return
	}
	// Reuse the Node token/machine authorization used by command polling and ACKs.
	r.SetPathValue("id", command.Command.MachineID)
	if err := s.authorize(st, r, "node"); err != nil {
		writeError(w, err)
		return
	}
	m := st.Machines[command.Command.MachineID]
	id := r.PathValue("assetId")
	if !safeID(id) || command.Retired || command.InstanceID != m.Machine.InstanceID || command.Command.Type != "message" || !attachmentsContain(command.Command.Payload["attachments"], id) {
		writeError(w, missing())
		return
	}
	s.writeAttachment(w, id, false)
}

func (s *Server) writeAttachment(w http.ResponseWriter, id string, preview bool) {
	s.resources.mu.Lock()
	release := sync.OnceFunc(s.resources.mu.Unlock)
	defer release()
	w = &resourceResponseWriter{ResponseWriter: w, release: release}
	record, ok := s.resources.state.Records[id]
	if !ok || record.Kind != "asset" {
		writeError(w, missing())
		return
	}
	disposition := "attachment"
	if preview {
		if !previewable(record.MediaType) {
			writeError(w, problem(415, "PREVIEW_UNSUPPORTED", "Only PNG, JPEG, GIF and WebP images support inline preview."))
			return
		}
		disposition = "inline"
	}
	content, err := s.resources.readBlob(record)
	if err != nil {
		slog.Error("read session attachment", "error", err)
		writeError(w, problem(500, "RESOURCE_CONTENT_UNAVAILABLE", "Attachment content is unavailable; check the private resource storage."))
		return
	}
	if preview {
		w.Header().Set("Content-Type", record.MediaType)
	} else {
		w.Header().Set("Content-Type", "application/octet-stream")
	}
	w.Header().Set("Content-Disposition", mime.FormatMediaType(disposition, map[string]string{"filename": record.Name}))
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	w.Header().Set("Content-Length", fmt.Sprint(len(content)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(content)
}
