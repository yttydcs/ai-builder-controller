package agentplatform

import (
	"context"
	"encoding/xml"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/webdav"
)

func (s *Server) storageGatewayRoutes() {
	locks := webdav.NewMemLS()
	s.mux.HandleFunc("/dav", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/dav/", http.StatusPermanentRedirect)
	})
	s.mux.HandleFunc("/dav/", func(w http.ResponseWriter, r *http.Request) { s.storageWebDAV(w, r, locks) })
	s.mux.HandleFunc("GET /mirrors", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/mirrors/", http.StatusPermanentRedirect)
	})
	s.mux.HandleFunc("GET /mirrors/", s.storageMirrorHTTP)
}

func storageBasicBearer(r *http.Request) *http.Request {
	if _, password, ok := r.BasicAuth(); ok {
		r = r.Clone(r.Context())
		r.Header.Set("Authorization", "Bearer "+password)
	}
	return r
}

func (s *Server) storageWebDAV(w http.ResponseWriter, r *http.Request, locks webdav.LockSystem) {
	r = storageBasicBearer(r)
	write := storageMutationMethod(r.Method)
	token, haveToken, err := s.authenticatePAT(r, "files")
	if err != nil || !haveToken {
		if !haveToken || err == nil || storageStatus(err) == 401 {
			w.Header().Set("WWW-Authenticate", `Basic realm="AI Builder WebDAV", charset="UTF-8"`)
			err = memoryUnauthorized()
		}
		writeError(w, err)
		return
	}
	if write && (token.Token.Mode != "write" || (r.Method == http.MethodDelete || r.Method == "MOVE") && !token.Token.AllowDelete) {
		writeError(w, problem(403, "FORBIDDEN", "The personal access token lacks the required WebDAV permission."))
		return
	}
	s.store.mu.Lock()
	st := &s.store.state
	var volumes []StorageVolume
	if st.Users[token.OwnerID] == nil {
		err = memoryUnauthorized()
	}
	if err == nil {
		err = s.storage.reconcileStorageWithState(st)
	}
	if err == nil {
		volumes = s.storage.accessibleVolumes(st, assetAccess{userID: token.OwnerID, token: &token.Token})
	}
	s.store.mu.Unlock()
	if err != nil {
		writeError(w, err)
		return
	}

	d := &storageDAVFS{store: s.storage, volumes: map[string]StorageVolume{}, allowDelete: token.Token.AllowDelete}
	for _, v := range volumes {
		d.volumes[v.Slug] = v
	}
	rel := strings.TrimPrefix(r.URL.Path, "/dav")
	v, p, err := d.resolve(rel)
	if err != nil {
		writeError(w, err)
		return
	}
	if write && (v.ID == "" || !v.Writable) {
		writeError(w, problem(403, "FORBIDDEN", "This WebDAV location is read-only."))
		return
	}
	if r.Method == "COPY" || r.Method == "MOVE" {
		u, err := url.Parse(r.Header.Get("Destination"))
		if err != nil || !strings.HasPrefix(u.Path, "/dav/") {
			writeError(w, invalid("Invalid WebDAV destination."))
			return
		}
		target, _, err := d.resolve(strings.TrimPrefix(u.Path, "/dav"))
		if err != nil || target.ID == "" || !target.Writable {
			writeError(w, problem(403, "FORBIDDEN", "The WebDAV destination is read-only or inaccessible."))
			return
		}
	}
	if (r.Method == http.MethodGet || r.Method == http.MethodHead) && v.ID != "" && p != "/" {
		if err := s.serveStorageContent(w, r, v, p, true, false); err != nil {
			writeError(w, err)
		}
		return
	}
	w.Header().Del("Content-Type")
	switch r.Method {
	case "PROPFIND", "PROPPATCH", "LOCK":
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	}
	if r.Method == http.MethodPut {
		// Select File.ReadFrom so a failed HTTP body aborts the streaming write.
		r.Body = storageDAVRequestBody{r.Body}
	}
	handler := webdav.Handler{Prefix: "/dav", FileSystem: d, LockSystem: storageDAVLocks{LockSystem: locks, fs: d}}
	handler.ServeHTTP(w, r)
}

type storageDAVRequestBody struct{ io.ReadCloser }

type storageDAVLocks struct {
	webdav.LockSystem
	fs *storageDAVFS
}

func (l storageDAVLocks) lockName(name string) string {
	if name == "" {
		return ""
	}
	v, p, err := l.fs.resolve(name)
	if err != nil || v.ID == "" {
		return name
	}
	return "/" + v.ID + p
}

func (l storageDAVLocks) Create(now time.Time, details webdav.LockDetails) (string, error) {
	details.Root = l.lockName(details.Root)
	return l.LockSystem.Create(now, details)
}
func (l storageDAVLocks) Confirm(now time.Time, name0, name1 string, conditions ...webdav.Condition) (func(), error) {
	return l.LockSystem.Confirm(now, l.lockName(name0), l.lockName(name1), conditions...)
}

type storageDAVFS struct {
	store       *storageStore
	volumes     map[string]StorageVolume
	allowDelete bool
}

func (d *storageDAVFS) resolve(name string) (StorageVolume, string, error) {
	p, err := storagePath(name)
	if err != nil {
		return StorageVolume{}, "", err
	}
	if p == "/" {
		return StorageVolume{}, p, nil
	}
	slug, rest, _ := strings.Cut(relativeStoragePath(p), "/")
	v, ok := d.volumes[slug]
	if !ok {
		return v, "", missing()
	}
	return v, "/" + rest, nil
}

func (d *storageDAVFS) Mkdir(ctx context.Context, name string, perm os.FileMode) error {
	v, p, err := d.resolve(name)
	if err != nil {
		return davFSError(err)
	}
	if !v.Writable || p == "/" {
		return fs.ErrPermission
	}
	if _, err := d.store.stat(ctx, v, p); err == nil {
		return fs.ErrExist
	}
	if parent, err := d.store.stat(ctx, v, path.Dir(p)); err != nil || !parent.IsDir {
		return fs.ErrNotExist
	}
	return davFSError(d.store.mkdir(ctx, v, p))
}

func (d *storageDAVFS) RemoveAll(ctx context.Context, name string) error {
	v, p, err := d.resolve(name)
	if err != nil {
		return davFSError(err)
	}
	if !d.allowDelete || !v.Writable || p == "/" {
		return fs.ErrPermission
	}
	if err := d.store.delete(ctx, v, p, true); err != nil {
		return davFSError(err)
	}
	return d.store.moveDAVProperties(v.ID, p, "", "")
}

func (d *storageDAVFS) Rename(ctx context.Context, oldName, newName string) error {
	from, p, err := d.resolve(oldName)
	if err != nil {
		return davFSError(err)
	}
	to, target, err := d.resolve(newName)
	if err != nil {
		return davFSError(err)
	}
	if !from.Writable || !to.Writable || p == "/" || target == "/" {
		return fs.ErrPermission
	}
	if from.ID == to.ID {
		if err := d.store.move(ctx, from, p, target, false, true); err != nil {
			return davFSError(err)
		}
		return d.store.moveDAVProperties(from.ID, p, to.ID, target)
	}
	if d.store.protectedVolumePath(from, p, true) || d.store.protectedVolumePath(to, target, true) {
		return fs.ErrPermission
	}
	if err := d.store.copyBetweenVolumes(ctx, from, p, to, target, true); err != nil {
		return davFSError(err)
	}
	if err := d.store.delete(ctx, from, p, true); err != nil {
		return davFSError(err)
	}
	return d.store.moveDAVProperties(from.ID, p, to.ID, target)
}

func davFSError(err error) error {
	switch storageStatus(err) {
	case 404:
		return fs.ErrNotExist
	case 403:
		return fs.ErrPermission
	default:
		return err
	}
}

func (d *storageDAVFS) Stat(ctx context.Context, name string) (os.FileInfo, error) {
	v, p, err := d.resolve(name)
	if err != nil {
		return nil, davFSError(err)
	}
	if v.ID == "" || p == "/" {
		return davStorageInfo{StorageEntry{Name: storageName(name), Path: name, IsDir: true, Mtime: v.CreatedAt}}, nil
	}
	entry, err := d.store.stat(ctx, v, p)
	return davStorageInfo{entry}, davFSError(err)
}

func (d *storageDAVFS) OpenFile(ctx context.Context, name string, flags int, perm os.FileMode) (webdav.File, error) {
	v, p, err := d.resolve(name)
	if err != nil {
		return nil, davFSError(err)
	}
	f := &storageDAVFile{ctx: ctx, fs: d, volume: v, p: p}
	if flags&(os.O_CREATE|os.O_TRUNC) != 0 {
		if !v.Writable || p == "/" {
			return nil, fs.ErrPermission
		}
		if parent, err := d.store.stat(ctx, v, path.Dir(p)); err != nil || !parent.IsDir {
			return nil, fs.ErrNotExist
		}
		f.writing = true
		f.info = StorageEntry{Name: path.Base(p), Path: p}
		return f, nil
	}
	fi, err := d.Stat(ctx, name)
	if err != nil {
		return nil, err
	}
	f.info = fi.(davStorageInfo).StorageEntry
	return f, nil
}

type davStorageInfo struct{ StorageEntry }

func (i davStorageInfo) Name() string { return i.StorageEntry.Name }
func (i davStorageInfo) Size() int64  { return i.StorageEntry.Size }
func (i davStorageInfo) Mode() os.FileMode {
	if i.IsDir() {
		return os.ModeDir | 0755
	}
	return 0644
}
func (i davStorageInfo) IsDir() bool        { return i.StorageEntry.IsDir }
func (i davStorageInfo) ModTime() time.Time { return i.Mtime }
func (i davStorageInfo) Sys() any           { return nil }
func (i davStorageInfo) ETag(context.Context) (string, error) {
	if i.StorageEntry.ETag != "" {
		return storageETag(i.StorageEntry.ETag), nil
	}
	return "", webdav.ErrNotImplemented
}

type storageDAVFile struct {
	ctx                context.Context
	fs                 *storageDAVFS
	volume             StorageVolume
	p                  string
	info               StorageEntry
	stream             io.ReadCloser
	offset             int64
	writing, attempted bool
	entries            []os.FileInfo
	pos                int
}

func (f *storageDAVFile) Stat() (os.FileInfo, error) { return davStorageInfo{f.info}, nil }

func (f *storageDAVFile) DeadProps() (map[xml.Name]webdav.Property, error) {
	s := f.fs.store
	s.mu.Lock()
	defer s.mu.Unlock()
	return collectDAVProperties(s.registry.DAVProperties[f.volume.ID][f.p]), nil
}

func collectDAVProperties(properties []webdav.Property) map[xml.Name]webdav.Property {
	out := make(map[xml.Name]webdav.Property, len(properties))
	for _, property := range properties {
		property.InnerXML = slices.Clone(property.InnerXML)
		out[property.XMLName] = property
	}
	return out
}

func (f *storageDAVFile) Patch(patches []webdav.Proppatch) ([]webdav.Propstat, error) {
	if !f.volume.Writable {
		return nil, fs.ErrPermission
	}
	s := f.fs.store
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.registry.clone()
	byPath := maps.Clone(next.DAVProperties[f.volume.ID])
	props := collectDAVProperties(byPath[f.p])
	result := webdav.Propstat{Status: http.StatusOK}
	for _, patch := range patches {
		for _, property := range patch.Props {
			if patch.Remove {
				delete(props, property.XMLName)
			} else {
				props[property.XMLName] = property
			}
			result.Props = append(result.Props, webdav.Property{XMLName: property.XMLName})
		}
	}
	values := slices.Collect(maps.Values(props))
	var size int
	for _, property := range values {
		size += len(property.InnerXML) + len(property.XMLName.Space) + len(property.XMLName.Local) + len(property.Lang)
	}
	if size > 1<<20 {
		result.Status = http.StatusInsufficientStorage
		return []webdav.Propstat{result}, nil
	}
	if byPath == nil {
		byPath = map[string][]webdav.Property{}
	}
	if len(values) == 0 {
		delete(byPath, f.p)
	} else {
		byPath[f.p] = values
	}
	if next.DAVProperties == nil {
		next.DAVProperties = map[string]map[string][]webdav.Property{}
	}
	next.DAVProperties[f.volume.ID] = byPath
	if err := s.saveRegistry(next); err != nil {
		return nil, err
	}
	return []webdav.Propstat{result}, nil
}

func (s *storageStore) moveDAVProperties(fromID, from, toID, to string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.registry.DAVProperties[fromID]
	if len(old) == 0 {
		return nil
	}
	next := s.registry.clone()
	source := maps.Clone(old)
	target := source
	if toID != fromID && toID != "" {
		target = maps.Clone(next.DAVProperties[toID])
		if target == nil {
			target = map[string][]webdav.Property{}
		}
	}
	changed := false
	for p, props := range old {
		if storageWithin(from, p) {
			delete(source, p)
			if toID != "" {
				target[path.Join(to, strings.TrimPrefix(p, from))] = props
			}
			changed = true
		}
	}
	if !changed {
		return nil
	}
	next.DAVProperties[fromID] = source
	if toID != "" {
		next.DAVProperties[toID] = target
	}
	return s.saveRegistry(next)
}

func (f *storageDAVFile) Read(buf []byte) (int, error) {
	if f.info.IsDir || f.writing {
		return 0, fs.ErrInvalid
	}
	if f.stream == nil {
		body, _, _, err := f.fs.store.open(f.ctx, f.volume, f.p, f.offset, -1)
		if err != nil {
			return 0, davFSError(err)
		}
		f.stream = body
	}
	n, err := f.stream.Read(buf)
	f.offset += int64(n)
	return n, err
}

func (f *storageDAVFile) Seek(offset int64, whence int) (int64, error) {
	switch whence {
	case io.SeekStart:
	case io.SeekCurrent:
		offset += f.offset
	case io.SeekEnd:
		offset += f.info.Size
	default:
		return 0, fs.ErrInvalid
	}
	if offset < 0 {
		return 0, fs.ErrInvalid
	}
	if f.stream != nil && offset != f.offset {
		f.stream.Close()
		f.stream = nil
	}
	f.offset = offset
	return offset, nil
}

func (f *storageDAVFile) Write(data []byte) (int, error) {
	return 0, fs.ErrInvalid
}

func (f *storageDAVFile) ReadFrom(src io.Reader) (int64, error) {
	if !f.writing || f.attempted {
		return 0, fs.ErrInvalid
	}
	f.attempted = true
	info, err := f.fs.store.put(f.ctx, f.volume, f.p, src, true, "")
	if err == nil {
		f.info = info
	}
	return info.Size, davFSError(err)
}

func (f *storageDAVFile) Close() error {
	if f.stream != nil {
		return f.stream.Close()
	}
	if f.writing && !f.attempted {
		_, err := f.ReadFrom(strings.NewReader(""))
		return err
	}
	return nil
}

func (f *storageDAVFile) Readdir(count int) ([]os.FileInfo, error) {
	if !f.info.IsDir {
		return nil, fs.ErrInvalid
	}
	if f.entries == nil {
		f.entries = []os.FileInfo{}
		if f.volume.ID == "" {
			for _, slug := range sortedKeys(f.fs.volumes) {
				v := f.fs.volumes[slug]
				f.entries = append(f.entries, davStorageInfo{StorageEntry{Name: slug, IsDir: true, Mtime: v.CreatedAt}})
			}
		} else {
			entries, err := f.fs.store.list(f.ctx, f.volume, f.p)
			if err != nil {
				return nil, davFSError(err)
			}
			for _, entry := range entries {
				f.entries = append(f.entries, davStorageInfo{entry})
			}
		}
	}
	end := len(f.entries)
	if count > 0 {
		if f.pos == end {
			return nil, io.EOF
		}
		end = min(end, f.pos+count)
	}
	out := f.entries[f.pos:end]
	f.pos = end
	return out, nil
}
