package agentplatform

import (
	"context"
	"crypto/subtle"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

type storageNodeRequest struct {
	Type       string `json:"type"`
	ID         string `json:"id"`
	Op         string `json:"op"`
	BasePath   string `json:"basePath"`
	RelPath    string `json:"relPath"`
	ToRelPath  string `json:"toRelPath,omitempty"`
	Recursive  bool   `json:"recursive,omitempty"`
	Overwrite  bool   `json:"overwrite,omitempty"`
	TransferID string `json:"transferId,omitempty"`
	Offset     int64  `json:"offset"`
	Length     int64  `json:"length"`
}

type storageNodeResponse struct {
	Type    string             `json:"type"`
	ID      string             `json:"id"`
	OK      bool               `json:"ok"`
	Code    string             `json:"code"`
	Entry   RawEntryInfo       `json:"entry"`
	Entries []RawEntryInfo     `json:"entries"`
	Disk    *NodeStorageReport `json:"disk"`
}

type storageNodeReceipt struct {
	OK          bool   `json:"ok"`
	Size        int64  `json:"size"`
	SHA256      string `json:"sha256"`
	MtimeUnixMS int64  `json:"mtimeUnixMs"`
	Error       string `json:"error"`
}

type storageNodeConnection struct {
	conn      *websocket.Conn
	instance  string
	tokenHash string
	owner     string
	ctx       context.Context
	cancel    context.CancelFunc
	mu        sync.Mutex
	pending   map[string]chan storageNodeResponse
	report    *NodeStorageReport
	ready     bool
}

type storageTransfer struct {
	node            *storageNodeConnection
	ctx             context.Context
	read            *io.PipeWriter
	reader          io.Reader
	ready           chan RawEntryInfo
	completed       chan storageNodeReceipt
	sent            chan error
	begun           chan struct{}
	claimed         bool
	receiptReceived bool
}

type storageBroker struct {
	mu        sync.Mutex
	nodes     map[string]*storageNodeConnection
	transfers map[string]*storageTransfer
	closed    bool
}

func newStorageBroker() *storageBroker {
	return &storageBroker{nodes: map[string]*storageNodeConnection{}, transfers: map[string]*storageTransfer{}}
}

func (b *storageBroker) close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.closed = true
	for _, n := range b.nodes {
		n.cancel()
	}
}

func (b *storageBroker) prune(st *state) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for id, n := range b.nodes {
		m := st.Machines[id]
		if m == nil || m.Machine.Revoked || m.Machine.InstanceID != n.instance || m.TokenHash != n.tokenHash || m.Machine.OwnerID != n.owner || m.HiddenClusterID != "" {
			delete(b.nodes, id)
			n.cancel()
		}
	}
}

func (s *storageStore) nodeConnected(id, instance string) bool {
	n := s.broker.node(id)
	return n != nil && n.instance == instance
}

func (b *storageBroker) node(id string) *storageNodeConnection {
	b.mu.Lock()
	defer b.mu.Unlock()
	node := b.nodes[id]
	if node != nil && node.ready && node.ctx.Err() == nil {
		return node
	}
	return nil
}

func (s *Server) storageNodeRelayHTTP(w http.ResponseWriter, r *http.Request) {
	b := s.storage.broker
	id := r.PathValue("id")
	s.store.mu.Lock()
	err := s.authorize(&s.store.state, r, "node")
	if err == nil && s.store.state.Machines[id].HiddenClusterID != "" {
		err = missing()
	}
	s.store.mu.Unlock()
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
		Type       string             `json:"type"`
		Version    int                `json:"protocolVersion"`
		InstanceID string             `json:"instanceId"`
		Storage    *NodeStorageReport `json:"storage"`
	}
	if err := wsjson.Read(handshake, conn, &hello); err != nil {
		return
	}
	if hello.Type != "hello" || hello.Version != 1 || hello.Storage == nil || validateNodeStorageReport(hello.Storage) != nil {
		conn.Close(websocket.StatusPolicyViolation, "Invalid storage relay handshake")
		return
	}
	ctx, disconnect := context.WithCancel(r.Context())
	defer disconnect()
	n := &storageNodeConnection{conn: conn, instance: hello.InstanceID, ctx: ctx, cancel: disconnect, pending: map[string]chan storageNodeResponse{}, report: hello.Storage}
	s.store.mu.Lock()
	m := s.store.state.Machines[id]
	err = s.authorize(&s.store.state, r, "node")
	if err == nil && (m.Machine.InstanceID != hello.InstanceID || m.HiddenClusterID != "") {
		err = missing()
	}
	if err == nil {
		n.tokenHash, n.owner = m.TokenHash, m.Machine.OwnerID
		b.mu.Lock()
		if b.closed {
			err = storageNodeOffline()
		} else {
			if old := b.nodes[id]; old != nil {
				old.cancel()
			}
			b.nodes[id] = n
			m.Machine.NodeStorage, m.Machine.Storage = true, hello.Storage
		}
		b.mu.Unlock()
	}
	s.store.mu.Unlock()
	if err != nil {
		conn.Close(websocket.StatusPolicyViolation, "Machine is no longer authorized")
		return
	}
	defer func() {
		b.mu.Lock()
		if b.nodes[id] == n {
			delete(b.nodes, id)
		}
		b.mu.Unlock()
	}()
	b.mu.Lock()
	err = wsjson.Write(handshake, conn, map[string]any{"type": "hello_ack", "protocolVersion": 1})
	n.ready = err == nil
	b.mu.Unlock()
	if err != nil {
		return
	}
	s.storage.signalReplicaWork()
	for {
		var response storageNodeResponse
		if err := wsjson.Read(ctx, conn, &response); err != nil {
			return
		}
		if response.Type != "res" {
			continue
		}
		n.mu.Lock()
		waiter := n.pending[response.ID]
		if response.Disk != nil && validateNodeStorageReport(response.Disk) == nil {
			n.report = response.Disk
		}
		n.mu.Unlock()
		if waiter != nil {
			select {
			case waiter <- response:
			default:
			}
		}
	}
}

func storageNodeOffline() error {
	return problem(503, "STORAGE_NODE_OFFLINE", "The Node storage relay is offline.")
}

func (n *storageNodeConnection) call(ctx context.Context, req storageNodeRequest) (storageNodeResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	id, err := newID("req_")
	if err != nil {
		return storageNodeResponse{}, err
	}
	req.Type, req.ID = "req", id
	ch := make(chan storageNodeResponse, 1)
	n.mu.Lock()
	n.pending[id] = ch
	n.mu.Unlock()
	defer func() { n.mu.Lock(); delete(n.pending, id); n.mu.Unlock() }()
	if err := wsjson.Write(ctx, n.conn, req); err != nil {
		return storageNodeResponse{}, storageNodeOffline()
	}
	select {
	case <-ctx.Done():
		return storageNodeResponse{}, ctx.Err()
	case <-n.ctx.Done():
		return storageNodeResponse{}, storageNodeOffline()
	case result := <-ch:
		if !result.OK {
			switch result.Code {
			case "NOT_FOUND":
				return result, missing()
			case "ALREADY_EXISTS", "CONFLICT", "STATE_CONFLICT":
				return result, conflict("The Node storage destination already exists.")
			case "STORAGE_PATH_FORBIDDEN":
				return result, problem(403, result.Code, "The requested path is outside the Node storage sandbox.")
			default:
				return result, problem(502, "STORAGE_NODE_ERROR", "The Node could not complete the storage operation.")
			}
		}
		return result, nil
	}
}

func (b *storageBroker) addTransfer(transfer *storageTransfer) (string, func(), error) {
	id, err := newID("transfer_")
	if err != nil {
		return "", nil, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed || transfer.node.ctx.Err() != nil {
		return "", nil, storageNodeOffline()
	}
	b.transfers[id] = transfer
	return id, func() { b.mu.Lock(); delete(b.transfers, id); b.mu.Unlock() }, nil
}

func (s *Server) storageTransferHTTP(w http.ResponseWriter, r *http.Request) {
	b := s.storage.broker
	secret, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(secret) > 4096 {
		writeError(w, problem(401, "UNAUTHORIZED", "A Node credential is required."))
		return
	}
	b.mu.Lock()
	t := b.transfers[r.PathValue("transferId")]
	if t == nil || t.ctx.Err() != nil || t.node.ctx.Err() != nil || subtle.ConstantTimeCompare([]byte(t.node.tokenHash), []byte(digest([]byte(secret)))) != 1 {
		b.mu.Unlock()
		writeError(w, missing())
		return
	}
	complete := strings.HasSuffix(r.URL.Path, "/complete")
	reading := t.read != nil
	if complete {
		if reading || !t.claimed || t.receiptReceived {
			b.mu.Unlock()
			writeError(w, conflict("No Node write receipt is expected."))
			return
		}
	} else {
		if t.claimed || reading != (r.Method == http.MethodPost) {
			b.mu.Unlock()
			writeError(w, conflict("This transfer is already active or uses a different method."))
			return
		}
		t.claimed = true
		if t.begun != nil {
			close(t.begun)
		}
	}
	b.mu.Unlock()
	if complete {
		var receipt storageNodeReceipt
		if err := readStorageJSON(w, r, &receipt); err != nil {
			writeError(w, err)
			return
		}
		if receipt.OK && (receipt.Size < 0 || !validStorageSHA256(receipt.SHA256)) {
			writeError(w, invalid("Invalid Node storage write receipt."))
			return
		}
		b.mu.Lock()
		if t.receiptReceived {
			b.mu.Unlock()
			writeError(w, conflict("The Node write receipt was already received."))
			return
		}
		t.receiptReceived = true
		b.mu.Unlock()
		t.completed <- receipt
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if reading {
		stop := context.AfterFunc(t.ctx, func() {
			_ = http.NewResponseController(w).SetReadDeadline(time.Now())
		})
		defer stop()
		size, sizeErr := strconv.ParseInt(r.Header.Get("X-Storage-Total-Size"), 10, 64)
		mtime, timeErr := strconv.ParseInt(r.Header.Get("X-Storage-Mtime-Ms"), 10, 64)
		if sizeErr != nil || timeErr != nil || size < 0 {
			t.read.CloseWithError(errors.New("invalid Node storage transfer metadata"))
			writeError(w, invalid("Invalid Node storage transfer metadata."))
			return
		}
		t.ready <- RawEntryInfo{Size: size, ModTimeUnixMS: mtime}
		_, err := io.Copy(t.read, r.Body)
		t.read.CloseWithError(err)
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
		t.sent <- err
		return
	}
	_, err := io.Copy(w, storageContextReader{t.ctx, t.reader})
	t.sent <- err
	if err != nil {
		// Abort chunked HTTP stream so Node sees an unexpected EOF and discards partial writes.
		panic(http.ErrAbortHandler)
	}
}
