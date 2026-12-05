package agentplatform

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"path"
	"time"
)

type nodeStorage struct {
	broker  *storageBroker
	machine string
	base    string
}

func nodeStorageDriver() builtinStorageDriver {
	d := storageDescriptor("node_storage", "Node storage", "node", "Filesystem served by an enrolled Node",
		StorageDriverField{Key: "machineId", Label: "Machine", Type: "machine_select", Required: true},
		StorageDriverField{Key: "subpath", Label: "Storage subpath", Type: "text", DefaultValue: "volumes/default"},
		StorageDriverField{Key: "customAllowedPath", Label: "Allowed root path", Type: "text"})
	d.Capabilities.QuotaReport = true
	return builtinStorageDriver{descriptor: d, validate: func(c map[string]any) error {
		if !safeID(setting(c, "machineId", "")) {
			return invalid("Node storage requires a valid machineId.")
		}
		if p := setting(c, "subpath", ""); p != "" {
			if p[0] == '/' {
				return invalid("Node subpath must be relative to storageDir.")
			}
			if _, err := storagePath(p); err != nil {
				return err
			}
		}
		if p := setting(c, "customAllowedPath", ""); p != "" {
			if _, unix := canonicalRemotePath(p, "linux"); !unix {
				if _, windows := canonicalRemotePath(p, "windows"); !windows {
					return invalid("customAllowedPath must be an absolute Node path.")
				}
			}
		}
		return nil
	}, open: func(s *storageStore, id string, c map[string]any) (StorageInstance, error) {
		return &nodeStorage{s.broker, setting(c, "machineId", ""), setting(c, "customAllowedPath", setting(c, "subpath", "volumes/default"))}, nil
	}}
}

func (d *nodeStorage) rpc(ctx context.Context, req storageNodeRequest) (storageNodeResponse, error) {
	n := d.broker.node(d.machine)
	if n == nil {
		return storageNodeResponse{}, storageNodeOffline()
	}
	req.BasePath = d.base
	return n.call(ctx, req)
}

func (d *nodeStorage) Quota(ctx context.Context) (*StorageQuota, error) {
	n := d.broker.node(d.machine)
	if n == nil {
		return nil, storageNodeOffline()
	}
	res, err := n.call(ctx, storageNodeRequest{Op: "disk_usage", BasePath: d.base})
	if err != nil {
		return nil, err
	}
	report := res.Disk
	if report == nil || validateNodeStorageReport(report) != nil {
		return nil, problem(502, "STORAGE_NODE_ERROR", "The Node did not provide valid disk usage.")
	}
	return &StorageQuota{TotalBytes: report.TotalBytes, FreeBytes: report.FreeBytes, UsedBytes: report.TotalBytes - report.FreeBytes}, nil
}
func (d *nodeStorage) Stat(ctx context.Context, p string) (RawEntryInfo, error) {
	res, err := d.rpc(ctx, storageNodeRequest{Op: "stat", RelPath: relativeStoragePath(p)})
	return res.Entry, err
}
func (d *nodeStorage) ReadDir(ctx context.Context, p string) ([]RawEntryInfo, error) {
	res, err := d.rpc(ctx, storageNodeRequest{Op: "readdir", RelPath: relativeStoragePath(p)})
	return res.Entries, err
}
func (d *nodeStorage) MkdirAll(ctx context.Context, p string) error {
	_, err := d.rpc(ctx, storageNodeRequest{Op: "mkdir", RelPath: relativeStoragePath(p)})
	return err
}
func (d *nodeStorage) Delete(ctx context.Context, p string, recurse bool) error {
	_, err := d.rpc(ctx, storageNodeRequest{Op: "delete", RelPath: relativeStoragePath(p), Recursive: recurse})
	return err
}
func (d *nodeStorage) Rename(ctx context.Context, from, to string) error {
	_, err := d.rpc(ctx, storageNodeRequest{Op: "rename", RelPath: relativeStoragePath(from), ToRelPath: relativeStoragePath(to)})
	return err
}

type storageNodeReadBody struct {
	*io.PipeReader
	cleanup func()
}

func (r storageNodeReadBody) Close() error {
	r.cleanup()
	return r.PipeReader.Close()
}

func (d *nodeStorage) OpenRange(ctx context.Context, p string, offset, length int64) (io.ReadCloser, RawEntryInfo, string, error) {
	node := d.broker.node(d.machine)
	if node == nil {
		return nil, RawEntryInfo{}, "", storageNodeOffline()
	}
	pr, pw := io.Pipe()
	ctx, cancel := context.WithCancel(ctx)
	t := &storageTransfer{node: node, ctx: ctx, read: pw, ready: make(chan RawEntryInfo, 1)}
	id, remove, err := d.broker.addTransfer(t)
	if err != nil {
		cancel()
		pr.Close()
		pw.Close()
		return nil, RawEntryInfo{}, "", err
	}
	stopNode := context.AfterFunc(node.ctx, cancel)
	stopPipe := context.AfterFunc(ctx, func() { pw.CloseWithError(ctx.Err()) })
	cleanup := func() { stopNode(); cancel(); stopPipe(); remove() }
	body := storageNodeReadBody{pr, cleanup}
	res, err := node.call(ctx, storageNodeRequest{Op: "open_read", BasePath: d.base, RelPath: relativeStoragePath(p), TransferID: id, Offset: offset, Length: length})
	if err != nil {
		body.Close()
		return nil, RawEntryInfo{}, "", err
	}
	timer := time.NewTimer(30 * time.Second)
	defer timer.Stop()
	select {
	case info := <-t.ready:
		info.Name, info.ETag = path.Base(p), res.Entry.ETag
		return body, info, "", nil
	case <-ctx.Done():
		err = ctx.Err()
	case <-timer.C:
		err = problem(504, "STORAGE_TRANSFER_TIMEOUT", "The Node did not start the storage read transfer.")
	}
	body.Close()
	return nil, RawEntryInfo{}, "", err
}

func validStorageSHA256(value string) bool {
	if len(value) != 2*sha256.Size {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func (d *nodeStorage) PutStream(ctx context.Context, p string, r io.Reader, overwrite bool) (RawEntryInfo, error) {
	node := d.broker.node(d.machine)
	if node == nil {
		return RawEntryInfo{}, storageNodeOffline()
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(node.ctx, cancel)
	defer stop()
	h := sha256.New()
	reader := &byteCountingReader{Reader: io.TeeReader(r, h)}
	t := &storageTransfer{node: node, ctx: ctx, reader: reader, sent: make(chan error, 1), begun: make(chan struct{}), completed: make(chan storageNodeReceipt, 1)}
	id, remove, err := d.broker.addTransfer(t)
	if err != nil {
		return RawEntryInfo{}, err
	}
	defer remove()
	if _, err := node.call(ctx, storageNodeRequest{Op: "open_write", BasePath: d.base, RelPath: relativeStoragePath(p), TransferID: id, Overwrite: overwrite}); err != nil {
		return RawEntryInfo{}, err
	}
	startCtx, startCancel := context.WithTimeout(ctx, 30*time.Second)
	select {
	case <-startCtx.Done():
		startCancel()
		return RawEntryInfo{}, problem(504, "STORAGE_TRANSFER_TIMEOUT", "The Node did not start the storage write transfer.")
	case <-t.begun:
		startCancel()
	}
	select {
	case <-ctx.Done():
		return RawEntryInfo{}, ctx.Err()
	case err := <-t.sent:
		if err != nil {
			return RawEntryInfo{}, err
		}
	}
	ackCtx, ackCancel := context.WithTimeout(ctx, 30*time.Second)
	defer ackCancel()
	select {
	case <-ackCtx.Done():
		return RawEntryInfo{}, ackCtx.Err()
	case receipt := <-t.completed:
		if !receipt.OK || receipt.Size != reader.n || receipt.SHA256 != hex.EncodeToString(h.Sum(nil)) {
			return RawEntryInfo{}, problem(502, "STORAGE_TRANSFER_FAILED", "The Node could not confirm the storage write.")
		}
		return RawEntryInfo{Name: path.Base(p), Size: receipt.Size, SHA256: receipt.SHA256, ModTimeUnixMS: receipt.MtimeUnixMS}, nil
	}
}

type byteCountingReader struct {
	io.Reader
	n int64
}

func (r *byteCountingReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	r.n += int64(n)
	return n, err
}
