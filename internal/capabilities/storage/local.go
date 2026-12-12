package storage

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

type Local struct{ directory string }

func NewLocal(directory string) *Local { return &Local{directory: directory} }

type storageLocalBoundaryKey struct{}

func WithAllocation(ctx context.Context, base string) context.Context {
	return context.WithValue(ctx, storageLocalBoundaryKey{}, base)
}

// Allocated volumes share a device, but each volume has its own os.Root.
func (l *Local) openRoot(ctx context.Context, p string) (*os.Root, string, error) {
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
	if !Within(base, p) {
		root.Close()
		return nil, "", problem(403, "STORAGE_PATH_FORBIDDEN", "The path is outside the storage allocation.")
	}
	// Keep even the allocation directory itself anchored to its expected
	// location when an administrator adds a symlink to the backing device.
	parent := root
	for _, part := range strings.Split(RelativePath(base), "/") {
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
	for _, part := range strings.Split(RelativePath(p), "/") {
		if strings.TrimRight(part, " .") != part {
			return invalid("Windows storage paths cannot end with a space or dot.")
		}
	}
	return nil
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

func (l *Local) Quota(ctx context.Context) (*StorageQuota, error) {
	return localDiskQuota(l.directory)
}

func localRootName(p string) string {
	if p == "" || p == "/" {
		return "."
	}
	return filepath.FromSlash(RelativePath(p))
}

func localEntry(info fs.FileInfo) RawEntryInfo {
	entry := RawEntryInfo{Name: info.Name(), IsDir: info.IsDir(), Size: info.Size(), ModTimeUnixMS: info.ModTime().UnixMilli()}
	if !entry.IsDir {
		entry.ETag = fmt.Sprintf("%x-%x", info.Size(), info.ModTime().UnixNano())
	}
	return entry
}

func (l *Local) Stat(ctx context.Context, p string) (RawEntryInfo, error) {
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

func (l *Local) ReadDir(ctx context.Context, p string) ([]RawEntryInfo, error) {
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
		if _, err := Path(entry.Name()); err != nil || entry.Type()&fs.ModeSymlink != 0 {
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

func (l *Local) MkdirAll(ctx context.Context, p string) error {
	root, name, err := l.openRoot(ctx, p)
	if err != nil {
		return localStorageError(err)
	}
	defer root.Close()
	return localStorageError(root.MkdirAll(name, 0700))
}

func (l *Local) Delete(ctx context.Context, p string, recursive bool) error {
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

func (l *Local) Rename(ctx context.Context, from, to string) error {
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
		if !Within(base, to) {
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

func (l *Local) OpenRange(ctx context.Context, p string, offset, length int64) (io.ReadCloser, RawEntryInfo, string, error) {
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

func (l *Local) PutStream(ctx context.Context, p string, r io.Reader, overwrite bool) (RawEntryInfo, error) {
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
	_, copyErr := io.Copy(f, ContextReader{ctx, r})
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

type ContextReader struct {
	context.Context
	io.Reader
}

func (r ContextReader) Read(p []byte) (int, error) {
	if err := r.Err(); err != nil {
		return 0, err
	}
	return r.Reader.Read(p)
}

func newID(prefix string) (string, error) {
	var entropy [16]byte
	if _, err := rand.Read(entropy[:]); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(entropy[:]), nil
}
