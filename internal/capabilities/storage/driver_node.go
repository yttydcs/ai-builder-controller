package storage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"path"
	"time"
)

type NodeStorage struct {
	broker  *storageBroker
	Machine string
	Base    string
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
			if _, err := Path(p); err != nil {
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
	}, open: func(s *Store, id string, c map[string]any) (StorageInstance, error) {
		return s.NodeInstance(setting(c, "machineId", ""), setting(c, "customAllowedPath", setting(c, "subpath", "volumes/default"))), nil
	}}
}

func (d *NodeStorage) rpc(ctx context.Context, req StorageNodeRequest) (StorageNodeResponse, error) {
	n := d.broker.node(d.Machine)
	if n == nil {
		return StorageNodeResponse{}, StorageNodeOffline()
	}
	req.BasePath = d.Base
	return n.call(ctx, req)
}

func (d *NodeStorage) Quota(ctx context.Context) (*StorageQuota, error) {
	n := d.broker.node(d.Machine)
	if n == nil {
		return nil, StorageNodeOffline()
	}
	res, err := n.call(ctx, StorageNodeRequest{Op: "disk_usage", BasePath: d.Base})
	if err != nil {
		return nil, err
	}
	report := res.Disk
	if report == nil || ValidateNodeStorageReport(report) != nil {
		return nil, problem(502, "STORAGE_NODE_ERROR", "The Node did not provide valid disk usage.")
	}
	return &StorageQuota{TotalBytes: report.TotalBytes, FreeBytes: report.FreeBytes, UsedBytes: report.TotalBytes - report.FreeBytes}, nil
}

func (d *NodeStorage) Stat(ctx context.Context, p string) (RawEntryInfo, error) {
	res, err := d.rpc(ctx, StorageNodeRequest{Op: "stat", RelPath: RelativePath(p)})
	return res.Entry, err
}

func (d *NodeStorage) ReadDir(ctx context.Context, p string) ([]RawEntryInfo, error) {
	res, err := d.rpc(ctx, StorageNodeRequest{Op: "readdir", RelPath: RelativePath(p)})
	return res.Entries, err
}

func (d *NodeStorage) MkdirAll(ctx context.Context, p string) error {
	_, err := d.rpc(ctx, StorageNodeRequest{Op: "mkdir", RelPath: RelativePath(p)})
	return err
}

func (d *NodeStorage) Delete(ctx context.Context, p string, recurse bool) error {
	_, err := d.rpc(ctx, StorageNodeRequest{Op: "delete", RelPath: RelativePath(p), Recursive: recurse})
	return err
}

func (d *NodeStorage) Rename(ctx context.Context, from, to string) error {
	_, err := d.rpc(ctx, StorageNodeRequest{Op: "rename", RelPath: RelativePath(from), ToRelPath: RelativePath(to)})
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

func (d *NodeStorage) OpenRange(ctx context.Context, p string, offset, length int64) (io.ReadCloser, RawEntryInfo, string, error) {
	node := d.broker.node(d.Machine)
	if node == nil {
		return nil, RawEntryInfo{}, "", StorageNodeOffline()
	}
	pr, pw := io.Pipe()
	ctx, cancel := context.WithCancel(ctx)
	t := &storageTransfer{Node: node, Ctx: ctx, Read: pw, Ready: make(chan RawEntryInfo, 1)}
	id, remove, err := d.broker.addTransfer(t)
	if err != nil {
		cancel()
		pr.Close()
		pw.Close()
		return nil, RawEntryInfo{}, "", err
	}
	stopNode := context.AfterFunc(node.Ctx, cancel)
	stopPipe := context.AfterFunc(ctx, func() { pw.CloseWithError(ctx.Err()) })
	cleanup := func() { stopNode(); cancel(); stopPipe(); remove() }
	body := storageNodeReadBody{pr, cleanup}
	res, err := node.call(ctx, StorageNodeRequest{Op: "open_read", BasePath: d.Base, RelPath: RelativePath(p), TransferID: id, Offset: offset, Length: length})
	if err != nil {
		body.Close()
		return nil, RawEntryInfo{}, "", err
	}
	timer := time.NewTimer(30 * time.Second)
	defer timer.Stop()
	select {
	case info := <-t.Ready:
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

func ValidStorageSHA256(value string) bool {
	if len(value) != 2*sha256.Size {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func (d *NodeStorage) PutStream(ctx context.Context, p string, r io.Reader, overwrite bool) (RawEntryInfo, error) {
	node := d.broker.node(d.Machine)
	if node == nil {
		return RawEntryInfo{}, StorageNodeOffline()
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(node.Ctx, cancel)
	defer stop()
	h := sha256.New()
	reader := &byteCountingReader{Reader: io.TeeReader(r, h)}
	t := &storageTransfer{Node: node, Ctx: ctx, Reader: reader, Sent: make(chan error, 1), Begun: make(chan struct{}), Completed: make(chan StorageNodeReceipt, 1)}
	id, remove, err := d.broker.addTransfer(t)
	if err != nil {
		return RawEntryInfo{}, err
	}
	defer remove()
	if _, err := node.call(ctx, StorageNodeRequest{Op: "open_write", BasePath: d.Base, RelPath: RelativePath(p), TransferID: id, Overwrite: overwrite}); err != nil {
		return RawEntryInfo{}, err
	}
	startCtx, startCancel := context.WithTimeout(ctx, 30*time.Second)
	select {
	case <-startCtx.Done():
		startCancel()
		return RawEntryInfo{}, problem(504, "STORAGE_TRANSFER_TIMEOUT", "The Node did not start the storage write transfer.")
	case <-t.Begun:
		startCancel()
	}
	select {
	case <-ctx.Done():
		return RawEntryInfo{}, ctx.Err()
	case err := <-t.Sent:
		if err != nil {
			return RawEntryInfo{}, err
		}
	}
	ackCtx, ackCancel := context.WithTimeout(ctx, 30*time.Second)
	defer ackCancel()
	select {
	case <-ackCtx.Done():
		return RawEntryInfo{}, ackCtx.Err()
	case receipt := <-t.Completed:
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

func (s *Store) NodeInstance(machine, base string) Instance {
	return &NodeStorage{broker: s.broker, Machine: machine, Base: base}
}
