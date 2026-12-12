package controlhttp

import (
	"bytes"
	"context"
	"mime"
	"net/http"
	"time"

	"github.com/ai-builder/controller/internal/api"
	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/control/sessions"
)

type Asset struct {
	sessions.Attachment
	OwnerID, ProjectID, SessionID string
}

type AssetLookup func(ctx context.Context, id string, content bool) (Asset, []byte, error)

func (h *Handler) resolveAttachments(ctx context.Context, owner, project string, ids []sessions.Attachment) ([]sessions.Attachment, error) {
	if len(ids) > 16 {
		return nil, invalid("Attach at most 16 files to a message.")
	}
	out := make([]sessions.Attachment, 0, len(ids))
	seen := map[string]bool{}
	var bytes int64
	for _, v := range ids {
		if !contract.EntityID(v.AssetID).Valid() || seen[v.AssetID] {
			return nil, invalid("Attachment IDs must be valid and unique.")
		}
		a, _, err := h.Assets(ctx, v.AssetID, false)
		if err != nil {
			return nil, err
		}
		if a.ProjectID != project || project == "" && a.OwnerID != owner {
			return nil, missing()
		}
		seen[v.AssetID] = true
		bytes += a.Size
		if bytes > 64<<20 {
			return nil, problem(413, "ATTACHMENTS_TOO_LARGE", "Attachments exceed 64 MiB.")
		}
		out = append(out, a.Attachment)
	}
	return out, nil
}

func (h *Handler) registerAttachments(r api.Registrar) {
	r.HandleHTTP("GET /api/v1/sessions/{id}/attachments/{assetId}", func(w http.ResponseWriter, req *http.Request) {
		actor, err := h.Actor(req, "")
		if err != nil {
			api.WriteError(w, err)
			return
		}
		id, asset := req.PathValue("id"), req.PathValue("assetId")
		view, err := h.Control.Sessions.View(req.Context(), h.Viewer(actor, req.Header.Get("X-Share-View-Token")), id, h.now())
		if err != nil {
			api.WriteError(w, err)
			return
		}
		present, err := h.Control.Sessions.AttachmentVisible(req.Context(), id, asset, view.LastSequence)
		if err != nil {
			api.WriteError(w, err)
			return
		}
		if !present {
			api.WriteError(w, missing())
			return
		}
		h.downloadAttachment(w, req, asset)
	})
	r.HandleHTTP("GET /api/v1/node/commands/{commandId}/attachments/{assetId}", func(w http.ResponseWriter, req *http.Request) {
		id, asset := req.PathValue("commandId"), req.PathValue("assetId")
		machine, err := h.Control.Sessions.AttachmentMachine(req.Context(), id, asset)
		if err != nil {
			api.WriteError(w, err)
			return
		}
		req.SetPathValue("id", machine)
		n, err := h.Node(req)
		if err == nil {
			_, err = h.Control.Fleet.CommandTarget(req.Context(), n, id, h.now())
		}
		if err != nil {
			api.WriteError(w, err)
			return
		}
		h.downloadAttachment(w, req, asset)
	})
}
func (h *Handler) downloadAttachment(w http.ResponseWriter, r *http.Request, id string) {
	asset, raw, err := h.Assets(r.Context(), id, true)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	disposition := "attachment"
	if asset.Previewable && r.URL.Query().Get("download") != "1" {
		disposition = "inline"
	}
	w.Header().Set("Content-Type", asset.MediaType)
	w.Header().Set("Content-Disposition", mime.FormatMediaType(disposition, map[string]string{"filename": asset.Name}))
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.ServeContent(w, r, asset.Name, time.Time{}, bytes.NewReader(raw))
}
