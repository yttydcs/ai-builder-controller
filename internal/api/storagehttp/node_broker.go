package storagehttp

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ai-builder/controller/internal/capabilities/storage"
	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

func (s *Handler) NodeRelay(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.control.Lock()
	_, err := s.control.Node(r)
	s.control.Unlock()
	if err != nil {
		writeError(w, err)
		return
	}
	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer conn.CloseNow()
	conn.SetReadLimit(2 << 20)
	handshake, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	var hello struct {
		Type       string                     `json:"type"`
		Version    int                        `json:"protocolVersion"`
		InstanceID string                     `json:"instanceId"`
		Storage    *storage.NodeStorageReport `json:"storage"`
	}
	if err := wsjson.Read(handshake, conn, &hello); err != nil {
		return
	}
	if hello.Type != "hello" || hello.Version != 1 || hello.Storage == nil || storage.ValidateNodeStorageReport(hello.Storage) != nil {
		conn.Close(websocket.StatusPolicyViolation, "Invalid storage relay handshake")
		return
	}
	s.control.Lock()
	m, err := s.control.Node(r)
	if err == nil && m.InstanceID != hello.InstanceID {
		err = missing()
	}
	var serve func(context.Context)
	if err == nil {
		serve, err = s.storage.OpenRelay(r.Context(), id, m, conn, hello.Storage)
		if err == nil {
			s.control.Report(id, hello.Storage)
		}
	}
	s.control.Unlock()
	if err != nil {
		conn.Close(websocket.StatusPolicyViolation, "Machine is no longer authorized")
		return
	}
	serve(handshake)
}

func (s *Handler) Transfer(w http.ResponseWriter, r *http.Request) {
	secret, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(secret) > 4096 {
		writeError(w, problem(401, "UNAUTHORIZED", "A Node credential is required."))
		return
	}
	complete := strings.HasSuffix(r.URL.Path, "/complete")
	t, err := s.storage.ClaimTransfer(r.PathValue("transferId"), secret, r.Method == http.MethodPost, complete)
	if err != nil {
		writeError(w, err)
		return
	}

	if complete {
		var receipt storage.StorageNodeReceipt
		if err := ReadJSON(w, r, &receipt); err != nil {
			writeError(w, err)
			return
		}
		if err := s.storage.CompleteTransfer(t, receipt); err != nil {
			writeError(w, err)
			return
		}

		w.WriteHeader(http.StatusNoContent)
		return
	}
	if t.IsUpload() {
		stop := context.AfterFunc(t.Ctx, func() {
			_ = http.NewResponseController(w).SetReadDeadline(time.Now())
		})
		defer stop()
		size, sizeErr := strconv.ParseInt(r.Header.Get("X-Storage-Total-Size"), 10, 64)
		mtime, timeErr := strconv.ParseInt(r.Header.Get("X-Storage-Mtime-Ms"), 10, 64)
		if sizeErr != nil || timeErr != nil || size < 0 {
			t.AbortUpload(errors.New("invalid Node storage transfer metadata"))
			writeError(w, invalid("Invalid Node storage transfer metadata."))
			return
		}
		err := t.AcceptUpload(r.Body, storage.RawEntryInfo{Size: size, ModTimeUnixMS: mtime})
		if err != nil {
			writeError(w, problem(502, "STORAGE_TRANSFER_FAILED", "Node read transfer was interrupted."))
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	if err := http.NewResponseController(w).Flush(); err != nil {
		t.FinishDownload(err)
		return
	}
	err = t.SendDownload(w)
	t.FinishDownload(err)
	if err != nil {
		// Abort chunked HTTP stream so Node sees an unexpected EOF and discards partial writes.
		panic(http.ErrAbortHandler)
	}
}
