package agentplatform

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

type localStorage struct{ directory string }

type storageLocalBoundaryKey struct{}

// Allocated volumes share a device, but each volume has its own os.Root.
func (l *localStorage) openRoot(ctx context.Context, p string) (*os.Root, string, error) {
	if err := validateLocalStoragePath(p); err != nil {
		return nil, "", err
	}
	root, err := os.OpenRoot(l.directory)
	if err != nil {
		return nil, "", localStorageError(err)
	}
	base, _ := ctx.Value(storageLocalBoundaryKey{}).(string)
	if base == "" || base == "/" {
		return root, localRootName(p), nil
	}
	if !storageWithin(base, p) {
		root.Close()
		return nil, "", problem(403, "STORAGE_PATH_FORBIDDEN", "The path is outside the storage allocation.")
	}
	// Keep even the allocation directory itself anchored to its expected
	// location when an administrator adds a symlink to the backing device.
	parent := root
	for _, part := range strings.Split(relativeStoragePath(base), "/") {
		info, err := parent.Lstat(part)
		if err != nil || !info.IsDir() {
			parent.Close()
			if err != nil {
				return nil, "", localStorageError(err)
			}
			return nil, "", problem(403, "STORAGE_PATH_FORBIDDEN", "The storage allocation is no longer a directory.")
		}
		child, err := parent.OpenRoot(part)
		parent.Close()
		if err != nil {
			return nil, "", localStorageError(err)
		}
		parent = child
	}
	return parent, localRootName(strings.TrimPrefix(p, base)), nil
}

func validateLocalStoragePath(p string) error {
	if runtime.GOOS != "windows" {
		return nil
	}
	for _, part := range strings.Split(relativeStoragePath(p), "/") {
		if strings.TrimRight(part, " .") != part {
			return invalid("Windows storage paths cannot end with a space or dot.")
		}
	}
	return nil
}

func localStorageDriver() builtinStorageDriver {
	d := storageDescriptor("local_fs", "Local filesystem", "local", "Controller filesystem",
		StorageDriverField{Key: "rootPath", Label: "Root path", Type: "text", AdminOnly: true})
	d.AdminOnly, d.Capabilities.QuotaReport = true, true
	return builtinStorageDriver{descriptor: d, validate: func(c map[string]any) error {
		p := setting(c, "rootPath", "")
		if p != "" && (!filepath.IsAbs(p) || !label(p, 4096)) {
			return invalid("Local rootPath must be an absolute directory.")
		}
		return nil
	}, open: func(s *storageStore, id string, c map[string]any) (StorageInstance, error) {
		return &localStorage{setting(c, "rootPath", filepath.Join(s.directory, "local-"+id))}, nil
	}}
}

func localStorageError(err error) error {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return missing()
	case errors.Is(err, fs.ErrExist):
		return conflict("The storage destination already exists.")
	case errors.Is(err, fs.ErrPermission):
		return problem(403, "STORAGE_PATH_FORBIDDEN", "The local storage path is not accessible.")
	default:
		return err
	}
}

func (l *localStorage) Quota(ctx context.Context) (*StorageQuota, error) {
	return localDiskQuota(l.directory)
}

func localRootName(p string) string {
	if p == "" || p == "/" {
		return "."
	}
	return filepath.FromSlash(relativeStoragePath(p))
}

func localEntry(info fs.FileInfo) RawEntryInfo {
	entry := RawEntryInfo{Name: info.Name(), IsDir: info.IsDir(), Size: info.Size(), ModTimeUnixMS: info.ModTime().UnixMilli()}
	if !entry.IsDir {
		entry.ETag = fmt.Sprintf("%x-%x", info.Size(), info.ModTime().UnixNano())
	}
	return entry
}

func (l *localStorage) Stat(ctx context.Context, p string) (RawEntryInfo, error) {
	root, name, err := l.openRoot(ctx, p)
	if err != nil {
		return RawEntryInfo{}, localStorageError(err)
	}
	defer root.Close()
	info, err := root.Stat(name)
	if err != nil {
		return RawEntryInfo{}, localStorageError(err)
	}
	if !info.IsDir() && !info.Mode().IsRegular() {
		return RawEntryInfo{}, missing()
	}
	return localEntry(info), nil
}

func (l *localStorage) ReadDir(ctx context.Context, p string) ([]RawEntryInfo, error) {
	root, name, err := l.openRoot(ctx, p)
	if err != nil {
		return nil, localStorageError(err)
	}
	defer root.Close()
	entries, err := fs.ReadDir(root.FS(), filepath.ToSlash(name))
	if err != nil {
		return nil, localStorageError(err)
	}
	out := make([]RawEntryInfo, 0, len(entries))
	for _, entry := range entries {
		if _, err := storagePath(entry.Name()); err != nil || entry.Type()&fs.ModeSymlink != 0 {
			continue
		}
		// Resolve metadata through the open os.Root fd rather than entry.Info():
		// on Unix, nested os.Root.OpenRoot handles carry a relative directory
		// name, so unixDirent.Info() calls lstat relative to CWD and drops files.
		childPath := entry.Name()
		if name != "." {
			childPath = filepath.Join(name, entry.Name())
		}
		info, err := root.Lstat(childPath)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, localStorageError(err)
		}
		if info.Mode()&fs.ModeSymlink != 0 || !info.IsDir() && !info.Mode().IsRegular() {
			continue
		}
		out = append(out, localEntry(info))
	}
	return out, nil
}

func (l *localStorage) MkdirAll(ctx context.Context, p string) error {
	root, name, err := l.openRoot(ctx, p)
	if err != nil {
		return localStorageError(err)
	}
	defer root.Close()
	return localStorageError(root.MkdirAll(name, 0700))
}

func (l *localStorage) Delete(ctx context.Context, p string, recursive bool) error {
	root, name, err := l.openRoot(ctx, p)
	if err != nil {
		return err
	}
	defer root.Close()
	if name == "." {
		return invalid("Cannot delete a storage root.")
	}
	if recursive {
		return localStorageError(root.RemoveAll(name))
	}
	return localStorageError(root.Remove(name))
}

func (l *localStorage) Rename(ctx context.Context, from, to string) error {
	if err := validateLocalStoragePath(to); err != nil {
		return err
	}
	root, source, err := l.openRoot(ctx, from)
	if err != nil {
		return err
	}
	defer root.Close()
	target := localRootName(to)
	if base, _ := ctx.Value(storageLocalBoundaryKey{}).(string); base != "" && base != "/" {
		if !storageWithin(base, to) {
			return problem(403, "STORAGE_PATH_FORBIDDEN", "The path is outside the storage allocation.")
		}
		target = localRootName(strings.TrimPrefix(to, base))
	}
	if source == "." || target == "." {
		return invalid("Cannot rename a storage root.")
	}
	if err := root.MkdirAll(filepath.Dir(target), 0700); err != nil {
		return localStorageError(err)
	}
	return localStorageError(root.Rename(source, target))
}

func (l *localStorage) OpenRange(ctx context.Context, p string, offset, length int64) (io.ReadCloser, RawEntryInfo, string, error) {
	root, name, err := l.openRoot(ctx, p)
	if err != nil {
		return nil, RawEntryInfo{}, "", localStorageError(err)
	}
	defer root.Close()
	f, err := root.Open(name)
	if err != nil {
		return nil, RawEntryInfo{}, "", localStorageError(err)
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		f.Close()
		if err == nil {
			err = missing()
		}
		return nil, RawEntryInfo{}, "", localStorageError(err)
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		f.Close()
		return nil, RawEntryInfo{}, "", err
	}
	if length >= 0 {
		return storageLimitedReadCloser{io.LimitReader(f, length), f}, localEntry(info), "", nil
	}
	return f, localEntry(info), "", nil
}

func (l *localStorage) PutStream(ctx context.Context, p string, r io.Reader, overwrite bool) (RawEntryInfo, error) {
	root, name, err := l.openRoot(ctx, p)
	if err != nil {
		return RawEntryInfo{}, err
	}
	defer root.Close()
	if name == "." {
		return RawEntryInfo{}, invalid("Cannot replace a storage root.")
	}
	if err := root.MkdirAll(filepath.Dir(name), 0700); err != nil {
		return RawEntryInfo{}, localStorageError(err)
	}
	id, err := newID(".aib-tmp-")
	if err != nil {
		return RawEntryInfo{}, err
	}
	tmp := filepath.Join(filepath.Dir(name), id)
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return RawEntryInfo{}, localStorageError(err)
	}
	defer root.Remove(tmp)
	_, copyErr := io.Copy(f, storageContextReader{ctx, r})
	if copyErr == nil {
		copyErr = f.Sync()
	}
	if err := errors.Join(copyErr, f.Close()); err != nil {
		return RawEntryInfo{}, localStorageError(err)
	}
	if overwrite {
		err = root.Rename(tmp, name)
	} else {
		err = root.Link(tmp, name)
	}
	if err != nil {
		return RawEntryInfo{}, localStorageError(err)
	}
	info, err := root.Stat(name)
	if err != nil {
		return RawEntryInfo{}, localStorageError(err)
	}
	return localEntry(info), nil
}

type storageContextReader struct {
	context.Context
	io.Reader
}

func (r storageContextReader) Read(p []byte) (int, error) {
	if err := r.Err(); err != nil {
		return 0, err
	}
	return r.Reader.Read(p)
}
