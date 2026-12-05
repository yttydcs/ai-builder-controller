package agentplatform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"path"
	"strconv"
	"strings"
	"unicode/utf8"
)

const storageAPI = "/api/v1/storage"
const storageTextLimit = 2 << 20

func (s *Server) storageRoutes() {
	for _, pattern := range []string{"GET /drivers", "GET /overview", "GET /devices", "POST /devices", "POST /devices/{id}", "POST /devices/{id}/delete", "POST /devices/{id}/test",
		"GET /policies", "POST /policies", "POST /policies/{id}", "POST /policies/{id}/delete", "POST /policies/{id}/sync",
		"GET /implementations", "POST /implementations", "POST /implementations/{id}", "POST /implementations/{id}/delete",
		"GET /volumes", "POST /volumes", "POST /volumes/{id}", "POST /volumes/{id}/delete",
		"GET /mirrors", "POST /mirrors", "POST /mirrors/{id}", "POST /mirrors/{id}/delete",
		"POST /oauth/google/authorize-url", "POST /oauth/google/exchange"} {
		method, resource, _ := strings.Cut(pattern, " ")
		s.mux.HandleFunc(method+" "+storageAPI+resource, s.storageManagementHTTP)
	}
	for _, pattern := range []string{"GET /entries", "POST /mkdir", "PUT /upload", "GET /content", "GET /text", "PUT /text", "POST /move", "POST /delete", "POST /register-skill"} {
		method, action, _ := strings.Cut(pattern, " ")
		// The management delete route and the explorer delete route share the
		// same method and URI. A path in the payload selects the file operation.
		if pattern == "POST /delete" {
			continue
		}
		s.mux.HandleFunc(method+" "+storageAPI+"/volumes/{id}"+action, s.storageExplorerHTTP)
	}
	s.mux.HandleFunc("GET /api/v1/machines/{id}/storage-relay", s.storageNodeRelayHTTP)
	s.mux.HandleFunc("POST /api/v1/node/storage-transfers/{transferId}", s.storageTransferHTTP)
	s.mux.HandleFunc("GET /api/v1/node/storage-transfers/{transferId}", s.storageTransferHTTP)
	s.mux.HandleFunc("POST /api/v1/node/storage-transfers/{transferId}/complete", s.storageTransferHTTP)
	s.storageGatewayRoutes()
}

func readStorageJSON(w http.ResponseWriter, r *http.Request, out any) error {
	maxBytes := int64(1 << 20)
	if strings.HasSuffix(r.URL.Path, "/text") {
		maxBytes = 6*storageTextLimit + (1 << 16)
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return problem(413, "BODY_TOO_LARGE", "Storage JSON metadata is too large.")
		}
		return invalid("Could not read storage JSON.")
	}
	if len(body) == 0 {
		body = []byte("{}")
	}
	if err := strictDecode(body, out); err != nil {
		return invalid("Invalid storage JSON or unsupported field.")
	}
	return nil
}

func storageMutationMethod(method string) bool {
	return method != http.MethodGet && method != http.MethodHead && method != "PROPFIND" && method != http.MethodOptions
}

func (s *Server) storageAccess(st *state, r *http.Request, write, delete bool) (assetAccess, error) {
	a, err := s.authorizeAssets(st, r)
	if err != nil {
		return a, err
	}
	if a.token != nil && (write && a.token.Mode != "write" || delete && !a.token.AllowDelete) {
		return a, problem(403, "FORBIDDEN", "The personal access token lacks the requested file write or delete permission.")
	}
	return a, nil
}

func storageOwnerVisible(st *state, user string, scope StorageScope, owner string) bool {
	return user != "" && (scope == storageGlobal && isSiteAdmin(st, user) || scope == storagePersonal && owner == user)
}

func (s *storageStore) authorizedVolume(st *state, a assetAccess, id string, write bool) (StorageVolume, error) {
	s.mu.Lock()
	v, ok := s.registry.Volumes[id]
	s.mu.Unlock()
	if !ok {
		return v, missing()
	}
	if v.Scope != storageProject && !storageOwnerVisible(st, a.userID, v.Scope, v.OwnerID) {
		return v, missing()
	}
	if err := a.authorizeScope(st, v.ProjectID, write); err != nil {
		return v, err
	}
	v.Writable = v.Writable && (v.ProjectID == "" || editable(projectRole(st, a.userID, v.ProjectID))) && (a.token == nil || a.token.Mode == "write")
	if write && !v.Writable {
		return v, problem(403, "STORAGE_VOLUME_READ_ONLY", "This storage volume is read-only.")
	}
	return s.volumeQuota(v), nil
}

func (s *storageStore) volumeQuota(v StorageVolume) StorageVolume {
	s.mu.Lock()
	defer s.mu.Unlock()
	impl := s.registry.Implementations[v.RootImplID]
	p := s.registry.Policies[impl.PolicyID]
	if len(p.DeviceIDs) == 1 {
		d := s.deviceViewLocked(s.registry.Devices[p.DeviceIDs[0]])
		if d.Quota != nil && d.Quota.TotalBytes > 0 {
			q := *d.Quota
			v.Quota = &q
		}
	}
	return v
}

func (s *storageStore) accessibleVolumes(st *state, a assetAccess) []StorageVolume {
	s.mu.Lock()
	ids := sortedKeys(s.registry.Volumes)
	s.mu.Unlock()
	out := []StorageVolume{}
	for _, id := range ids {
		if v, err := s.authorizedVolume(st, a, id, false); err == nil {
			out = append(out, v)
		}
	}
	return out
}

func storageExplorerAction(r *http.Request) string {
	return path.Base(r.URL.Path)
}

func (s *Server) storageExplorerHTTP(w http.ResponseWriter, r *http.Request) {
	action := storageExplorerAction(r)
	write := storageMutationMethod(r.Method)
	s.store.mu.Lock()
	st := &s.store.state
	a, err := s.storageAccess(st, r, write, action == "delete")
	var v StorageVolume
	if err == nil {
		err = s.storage.reconcileStorageWithState(st)
	}
	if err == nil {
		v, err = s.storage.authorizedVolume(st, a, r.PathValue("id"), write)
	}
	s.store.mu.Unlock()
	if err != nil {
		writeError(w, err)
		return
	}
	if action == "register-skill" {
		s.registerStorageSkillHTTP(w, r, a, v)
		return
	}
	result, err := s.storageExplorer(w, r, v, action)
	if err != nil {
		writeError(w, err)
		return
	}
	if a.session != nil && write && (action == "upload" || action == "text") {
		entry := result.(map[string]any)["entry"].(StorageEntry)
		s.publishSessionResourceActivity(a.session.Session.ID, driveFileActivity(v, entry.Path, "uploaded", entry))
	}
	if result != nil {
		writeJSON(w, 200, result)
	}
}

type storagePathInput struct {
	Path string `json:"path"`
}

func (s *Server) storageExplorer(w http.ResponseWriter, r *http.Request, v StorageVolume, action string) (any, error) {
	storage := s.storage
	ctx := r.Context()
	if r.Method == http.MethodGet || r.Method == http.MethodHead || action == "upload" {
		p, err := storagePath(r.URL.Query().Get("path"))
		if err != nil {
			return nil, err
		}
		switch action {
		case "entries":
			entries, err := storage.list(ctx, v, p)
			if err != nil {
				return nil, err
			}
			binding := s.annotateStorageSkills(v.ID, p, entries)
			result := map[string]any{"volume": v, "path": p, "entries": entries}
			if binding != nil {
				result["parentSkillBinding"] = binding
			}
			return result, nil
		case "upload":
			overwrite, err := storageQueryBool(r, "overwrite")
			if err != nil {
				return nil, err
			}
			entry, err := storage.put(ctx, v, p, r.Body, overwrite, "")
			return map[string]any{"ok": true, "entry": entry}, err
		case "content":
			return nil, s.serveStorageContent(w, r, v, p, r.URL.Query().Get("inline") == "1", true)
		case "text":
			return storage.readText(ctx, v, p)
		}
	}
	switch action {
	case "mkdir":
		var in storagePathInput
		if err := readStorageJSON(w, r, &in); err != nil {
			return nil, err
		}
		p, err := storagePath(in.Path)
		if err != nil {
			return nil, err
		}
		return map[string]bool{"ok": true}, storage.mkdir(ctx, v, p)
	case "text":
		var in struct {
			Path         string `json:"path"`
			Content      string `json:"content"`
			ExpectedETag string `json:"expectedEtag"`
		}
		if err := readStorageJSON(w, r, &in); err != nil {
			return nil, err
		}
		p, err := storagePath(in.Path)
		if err != nil {
			return nil, err
		}
		if _, _, editable := storageMediaType(p); !editable {
			return nil, problem(415, "STORAGE_NOT_TEXT", "This file type is not editable as text.")
		}
		if len(in.Content) > storageTextLimit {
			return nil, problem(413, "BODY_TOO_LARGE", "Inline storage text is limited to 2 MiB.")
		}
		entry, err := storage.put(ctx, v, p, strings.NewReader(in.Content), true, in.ExpectedETag)
		return map[string]any{"entry": entry}, err
	case "move":
		var in struct {
			FromPath  string `json:"fromPath"`
			ToPath    string `json:"toPath"`
			Copy      bool   `json:"copy"`
			Overwrite bool   `json:"overwrite"`
		}
		if err := readStorageJSON(w, r, &in); err != nil {
			return nil, err
		}
		from, err := storagePath(in.FromPath)
		if err != nil {
			return nil, err
		}
		to, err := storagePath(in.ToPath)
		if err != nil {
			return nil, err
		}
		if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer amem_") && (!in.Copy || in.Overwrite) {
			token, _, err := s.authenticatePAT(r, "files")
			if err != nil {
				return nil, err
			}
			if !token.Token.AllowDelete {
				return nil, problem(403, "FORBIDDEN", "This personal access token does not allow replacing or moving files.")
			}
		}
		if err := storage.move(ctx, v, from, to, in.Copy, in.Overwrite); err != nil {
			return nil, err
		}
		if !in.Copy && from != to {
			if err := storage.moveDAVProperties(v.ID, from, v.ID, to); err != nil {
				return nil, err
			}
		}
		return map[string]bool{"ok": true}, nil
	}
	return nil, missing()
}

func storageQueryBool(r *http.Request, key string) (bool, error) {
	if value := r.URL.Query().Get(key); value != "" {
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			return false, invalid(key + " must be true or false.")
		}
		return parsed, nil
	}
	return false, nil
}

func (s *storageStore) readText(ctx context.Context, v StorageVolume, p string) (any, error) {
	info, err := s.stat(ctx, v, p)
	if err != nil {
		return nil, err
	}
	if !info.EditableText || info.Size > storageTextLimit {
		return nil, problem(415, "STORAGE_NOT_TEXT", "Inline editing requires a UTF-8 text file no larger than 2 MiB.")
	}
	body, info, _, err := s.open(ctx, v, p, 0, storageTextLimit+1)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	raw, err := io.ReadAll(io.LimitReader(body, storageTextLimit+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > storageTextLimit || !utf8.Valid(raw) || strings.ContainsRune(string(raw), 0) {
		return nil, problem(415, "STORAGE_NOT_TEXT", "Inline editing requires a UTF-8 text file no larger than 2 MiB.")
	}
	return map[string]any{"path": p, "content": string(raw), "etag": info.ETag, "size": info.Size, "mtime": info.Mtime, "mediaType": info.MediaType}, nil
}

func storageETag(tag string) string {
	if tag == "" {
		return ""
	}
	return strconv.Quote(tag)
}

func storageMatchETag(value, etag string) bool {
	for _, tag := range strings.Split(value, ",") {
		tag = strings.TrimSpace(tag)
		if tag == "*" || strings.TrimPrefix(tag, "W/") == etag {
			return true
		}
	}
	return false
}

func storageInlineSafe(media string) bool {
	switch media {
	case "image/png", "image/jpeg", "image/gif", "image/webp", "application/pdf", "text/plain":
		return true
	}
	return strings.HasPrefix(media, "audio/") || strings.HasPrefix(media, "video/")
}

func storageContentHeaders(w http.ResponseWriter, entry StorageEntry, inline bool) {
	w.Header().Set("Accept-Ranges", "bytes")
	w.Header().Set("Content-Type", entry.MediaType)
	w.Header().Set("ETag", storageETag(entry.ETag))
	if !entry.Mtime.IsZero() {
		w.Header().Set("Last-Modified", entry.Mtime.UTC().Format(http.TimeFormat))
	}
	disposition := "attachment"
	if inline && storageInlineSafe(entry.MediaType) {
		disposition = "inline"
	}
	w.Header().Set("Content-Disposition", mime.FormatMediaType(disposition, map[string]string{"filename": entry.Name}))
	w.Header().Set("Content-Security-Policy", "sandbox")
}

type storageByteRange struct{ start, length int64 }

func parseStorageRanges(value string, size int64) ([]storageByteRange, error) {
	value, ok := strings.CutPrefix(value, "bytes=")
	if !ok || size <= 0 {
		return nil, storageRangeProblem()
	}
	var ranges []storageByteRange
	for _, spec := range strings.Split(value, ",") {
		left, right, ok := strings.Cut(strings.TrimSpace(spec), "-")
		if !ok {
			return nil, storageRangeProblem()
		}
		if left == "" {
			suffix, err := strconv.ParseInt(right, 10, 64)
			if err != nil || suffix <= 0 {
				return nil, storageRangeProblem()
			}
			suffix = min(suffix, size)
			ranges = append(ranges, storageByteRange{size - suffix, suffix})
			continue
		}
		start, err := strconv.ParseInt(left, 10, 64)
		if err != nil || start < 0 {
			return nil, storageRangeProblem()
		}
		end := size - 1
		if right != "" {
			end, err = strconv.ParseInt(right, 10, 64)
			if err != nil || end < start {
				return nil, storageRangeProblem()
			}
			end = min(end, size-1)
		}
		if start < size {
			ranges = append(ranges, storageByteRange{start, end - start + 1})
		}
	}
	if len(ranges) == 0 {
		return nil, storageRangeProblem()
	}
	return ranges, nil
}

func (s *Server) serveStorageContent(w http.ResponseWriter, r *http.Request, v StorageVolume, p string, inline, redirect bool) error {
	info, err := s.storage.stat(r.Context(), v, p)
	if err != nil {
		return err
	}
	if info.IsDir {
		return missing()
	}
	storageContentHeaders(w, info, inline)
	etag := storageETag(info.ETag)
	if v := r.Header.Get("If-None-Match"); v != "" && storageMatchETag(v, etag) {
		w.WriteHeader(http.StatusNotModified)
		return nil
	}
	if r.Header.Get("If-None-Match") == "" && !info.Mtime.IsZero() {
		if since, err := http.ParseTime(r.Header.Get("If-Modified-Since")); err == nil && info.Mtime.Unix() <= since.Unix() {
			w.WriteHeader(http.StatusNotModified)
			return nil
		}
	}
	value := r.Header.Get("Range")
	if validator := r.Header.Get("If-Range"); validator != "" && validator != etag {
		if date, err := http.ParseTime(validator); err != nil || info.Mtime.IsZero() || info.Mtime.Unix() > date.Unix() {
			value = ""
		}
	}
	var ranges []storageByteRange
	if value != "" {
		ranges, err = parseStorageRanges(value, info.Size)
		if err != nil {
			w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", info.Size))
			return err
		}
	}
	return s.streamStorageRanges(w, r, v, p, info, ranges, redirect)
}

func storageContentRange(b storageByteRange, size int64) string {
	return fmt.Sprintf("bytes %d-%d/%d", b.start, b.start+b.length-1, size)
}

func (s *Server) streamStorageRanges(w http.ResponseWriter, r *http.Request, v StorageVolume, p string, info StorageEntry, ranges []storageByteRange, redirect bool) error {
	status := http.StatusOK
	b := storageByteRange{0, -1}
	size := info.Size
	if len(ranges) > 1 {
		return s.streamStorageMultipart(w, r, v, p, info, ranges)
	}
	if len(ranges) == 1 {
		b = ranges[0]
		w.Header().Set("Content-Range", storageContentRange(b, info.Size))
		status, size = http.StatusPartialContent, b.length
	}
	if r.Method == http.MethodHead {
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
		w.WriteHeader(status)
		return nil
	}
	ctx := r.Context()
	if redirect && len(ranges) == 0 {
		ctx = context.WithValue(ctx, storageRedirectKey{}, true)
	}
	rc, _, target, err := s.storage.open(ctx, v, p, b.start, b.length)
	if err != nil {
		return err
	}
	if target != "" {
		http.Redirect(w, r, target, http.StatusFound)
		return nil
	}
	defer rc.Close()
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	w.WriteHeader(status)
	_, _ = io.CopyN(w, rc, size)
	return nil
}

func (s *Server) annotateStorageSkills(volumeID, p string, entries []StorageEntry) *storageSkill {
	s.resources.mu.Lock()
	defer s.resources.mu.Unlock()
	var parent *storageSkill
	byPath := map[string]*storageSkill{}
	for id, rec := range s.resources.state.Records {
		if b := rec.StorageBinding; isCloudSkillRecord(rec) && b != nil && b.VolumeID == volumeID && (b.Path == p || path.Dir(b.Path) == p) {
			skill := &storageSkill{SkillID: id, Slug: rec.SkillSlug, Name: rec.Name}
			if b.Path == p {
				parent = skill
			} else {
				byPath[b.Path] = skill
			}
		}
	}
	for i := range entries {
		entries[i].SkillBinding = byPath[entries[i].Path]
	}
	return parent
}

func storageJSONRaw(value any) json.RawMessage {
	raw, _ := json.Marshal(value)
	return raw
}
