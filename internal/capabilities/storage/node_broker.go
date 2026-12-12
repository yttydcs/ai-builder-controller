package storage

import (
	"context"
	"crypto/subtle"
	"io"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

type StorageNodeRequest struct {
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

type StorageNodeResponse struct {
	Type    string             `json:"type"`
	ID      string             `json:"id"`
	OK      bool               `json:"ok"`
	Code    string             `json:"code"`
	Entry   RawEntryInfo       `json:"entry"`
	Entries []RawEntryInfo     `json:"entries"`
	Disk    *NodeStorageReport `json:"disk"`
}

type StorageNodeReceipt struct {
	OK          bool   `json:"ok"`
	Size        int64  `json:"size"`
	SHA256      string `json:"sha256"`
	MtimeUnixMS int64  `json:"mtimeUnixMs"`
	Error       string `json:"error"`
}

type StorageNodeConnection struct {
	Conn      *websocket.Conn
	Instance  string
	TokenHash string
	Owner     string
	Ctx       context.Context
	Cancel    context.CancelFunc
	Mu        sync.Mutex
	Pending   map[string]chan StorageNodeResponse
	Report    *NodeStorageReport
	Ready     bool
}

type storageTransfer struct {
	Node            *StorageNodeConnection
	Ctx             context.Context
	Read            *io.PipeWriter
	Reader          io.Reader
	Ready           chan RawEntryInfo
	Completed       chan StorageNodeReceipt
	Sent            chan error
	Begun           chan struct{}
	Claimed         bool
	ReceiptReceived bool
}

type storageBroker struct {
	Mu        sync.Mutex
	Nodes     map[string]*StorageNodeConnection
	Transfers map[string]*storageTransfer
	Closed    bool
}

func newStorageBroker() *storageBroker {
	return &storageBroker{Nodes: map[string]*StorageNodeConnection{}, Transfers: map[string]*storageTransfer{}}
}

func (b *storageBroker) Close() {
	b.Mu.Lock()
	defer b.Mu.Unlock()
	b.Closed = true
	for _, n := range b.Nodes {
		n.Cancel()
	}
}

func (b *storageBroker) Prune(st View) {
	b.Mu.Lock()
	defer b.Mu.Unlock()
	for id, n := range b.Nodes {
		m := st.Machine(id)
		if m.Revoked || m.InstanceID != n.Instance || m.TokenHash != n.TokenHash || m.OwnerID != n.Owner || m.Hidden {
			delete(b.Nodes, id)
			n.Cancel()
		}
	}
}

func (s *Store) NodeConnected(id, instance string) bool {
	n := s.broker.node(id)
	return n != nil && n.Instance == instance
}

func (b *storageBroker) node(id string) *StorageNodeConnection {
	b.Mu.Lock()
	defer b.Mu.Unlock()
	node := b.Nodes[id]
	if node != nil && node.Ready && node.Ctx.Err() == nil {
		return node
	}
	return nil
}

func StorageNodeOffline() error {
	return problem(503, "STORAGE_NODE_OFFLINE", "The Node storage relay is offline.")
}

func (n *StorageNodeConnection) call(ctx context.Context, req StorageNodeRequest) (StorageNodeResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	id, err := newID("req_")
	if err != nil {
		return StorageNodeResponse{}, err
	}
	req.Type, req.ID = "req", id
	ch := make(chan StorageNodeResponse, 1)
	n.Mu.Lock()
	n.Pending[id] = ch
	n.Mu.Unlock()
	defer func() { n.Mu.Lock(); delete(n.Pending, id); n.Mu.Unlock() }()
	if err := wsjson.Write(ctx, n.Conn, req); err != nil {
		return StorageNodeResponse{}, StorageNodeOffline()
	}
	select {
	case <-ctx.Done():
		return StorageNodeResponse{}, ctx.Err()
	case <-n.Ctx.Done():
		return StorageNodeResponse{}, StorageNodeOffline()
	case result := <-ch:
		if !result.OK {
			switch result.Code {
			case "NOT_FOUND":
				return result, missing()
			case "ALREADY_EXISTS", "CONFLICT", "STATE_CONFLICT":
				return result, conflict("The Node storage destination already exists.")
			case "STORAGE_PATH_FORBIDDEN":
				return result, problem(403, "STORAGE_PATH_FORBIDDEN", "The requested path is outside the Node storage sandbox.")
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
	b.Mu.Lock()
	defer b.Mu.Unlock()
	if b.Closed || transfer.Node.Ctx.Err() != nil {
		return "", nil, StorageNodeOffline()
	}
	b.Transfers[id] = transfer
	return id, func() { b.Mu.Lock(); delete(b.Transfers, id); b.Mu.Unlock() }, nil
}

func (s *Store) OpenRelay(parent context.Context, id string, node NodeIdentity, conn *websocket.Conn, report *NodeStorageReport) (func(context.Context), error) {
	b := s.broker
	b.Mu.Lock()
	defer b.Mu.Unlock()
	if b.Closed {
		return nil, StorageNodeOffline()
	}
	ctx, cancel := context.WithCancel(parent)
	n := &StorageNodeConnection{Conn: conn, Instance: node.InstanceID, Owner: node.OwnerID, TokenHash: node.TokenHash, Ctx: ctx, Cancel: cancel, Pending: map[string]chan StorageNodeResponse{}, Report: report}
	if old := b.Nodes[id]; old != nil {
		old.Cancel()
	}
	b.Nodes[id] = n
	return func(handshake context.Context) { s.serveRelay(handshake, id, n) }, nil
}

func (s *Store) serveRelay(handshake context.Context, id string, n *StorageNodeConnection) {
	b := s.broker
	defer n.Cancel()
	defer func() {
		b.Mu.Lock()
		if b.Nodes[id] == n {
			delete(b.Nodes, id)
		}
		b.Mu.Unlock()
	}()
	b.Mu.Lock()
	err := wsjson.Write(handshake, n.Conn, map[string]any{"type": "hello_ack", "protocolVersion": 1})
	n.Ready = err == nil
	b.Mu.Unlock()
	if err != nil {
		return
	}
	s.SignalReplicaWork()
	for {
		var response StorageNodeResponse
		if err := wsjson.Read(n.Ctx, n.Conn, &response); err != nil {
			return
		}
		if response.Type != "res" {
			continue
		}
		n.Mu.Lock()
		waiter := n.Pending[response.ID]
		if response.Disk != nil && ValidateNodeStorageReport(response.Disk) == nil {
			n.Report = response.Disk
		}
		n.Mu.Unlock()
		if waiter != nil {
			select {
			case waiter <- response:
			default:
			}
		}
	}
}

func (s *Store) ClaimTransfer(id, credential string, upload, complete bool) (*storageTransfer, error) {
	b := s.broker
	b.Mu.Lock()
	defer b.Mu.Unlock()
	t := b.Transfers[id]
	if t == nil || t.Ctx.Err() != nil || t.Node.Ctx.Err() != nil || subtle.ConstantTimeCompare([]byte(t.Node.TokenHash), []byte(digest([]byte(credential)))) != 1 {
		return nil, missing()
	}
	if complete {
		if t.IsUpload() || !t.Claimed || t.ReceiptReceived {
			return nil, conflict("No Node write receipt is expected.")
		}
		return t, nil
	}
	if t.Claimed || t.IsUpload() != upload {
		return nil, conflict("This transfer is already active or uses a different method.")
	}
	t.Claimed = true
	if t.Begun != nil {
		close(t.Begun)
	}
	return t, nil
}

func (s *Store) CompleteTransfer(t *storageTransfer, receipt StorageNodeReceipt) error {
	if receipt.OK && (receipt.Size < 0 || !ValidStorageSHA256(receipt.SHA256)) {
		return invalid("Invalid Node storage write receipt.")
	}
	b := s.broker
	b.Mu.Lock()
	if t.ReceiptReceived {
		b.Mu.Unlock()
		return conflict("The Node write receipt was already received.")
	}
	t.ReceiptReceived = true
	b.Mu.Unlock()
	t.Completed <- receipt
	return nil
}

func (t *storageTransfer) IsUpload() bool        { return t.Read != nil }
func (t *storageTransfer) AbortUpload(err error) { _ = t.Read.CloseWithError(err) }
func (t *storageTransfer) AcceptUpload(r io.Reader, info RawEntryInfo) error {
	t.Ready <- info
	_, err := io.Copy(t.Read, r)
	_ = t.Read.CloseWithError(err)
	return err
}
func (t *storageTransfer) SendDownload(w io.Writer) error {
	_, err := io.Copy(w, ContextReader{Context: t.Ctx, Reader: t.Reader})
	return err
}
func (t *storageTransfer) FinishDownload(err error) { t.Sent <- err }
