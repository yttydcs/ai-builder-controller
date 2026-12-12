package storagehttp

import (
	"context"
	"fmt"
	"io"
	"mime"
	"net/http"
	"path"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/ai-builder/controller/internal/capabilities/resources"
	"github.com/ai-builder/controller/internal/capabilities/storage"
)

func storageMutationMethod(method string) bool {
	return method != http.MethodGet && method != http.MethodHead && method != "PROPFIND" && method != http.MethodOptions
}

func storageExplorerAction(r *http.Request) string {
	return path.Base(r.URL.Path)
}

func (s *Handler) Explorer(w http.ResponseWriter, r *http.Request) {
	action := storageExplorerAction(r)
	write := storageMutationMethod(r.Method)
	s.control.Lock()
	st := s.control.View()
	a, err := s.control.Access(r, write, action == "delete")
	var v storage.StorageVolume
	if err == nil {
		err = s.storage.Reconcile(st)
	}
	if err == nil {
		v, err = s.storage.AuthorizeVolume(st, a, r.PathValue("id"), write)
	}
	s.control.Unlock()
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
	if a.SessionID != "" && write && (action == "upload" || action == "text") {
		entry := result.(map[string]any)["entry"].(storage.StorageEntry)
		s.control.Activity(a.SessionID, v, entry.Path, "uploaded", entry)
	}
	if result != nil {
		writeJSON(w, 200, result)
	}
}

type storagePathInput struct {
	Path string `json:"path"`
}

func (s *Handler) storageExplorer(w http.ResponseWriter, r *http.Request, v storage.StorageVolume, action string) (any, error) {
	store := s.storage
	ctx := r.Context()
	if r.Method == http.MethodGet || r.Method == http.MethodHead || action == "upload" {
		p, err := storage.Path(r.URL.Query().Get("path"))
		if err != nil {
			return nil, err
		}
		switch action {
		case "entries":
			entries, err := store.List(ctx, v, p)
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
			entry, err := store.Put(ctx, v, p, r.Body, overwrite, "")
			return map[string]any{"ok": true, "entry": entry}, err
		case "content":
			return nil, s.serveStorageContent(w, r, v, p, r.URL.Query().Get("inline") == "1", true)
		case "text":
			return s.readText(ctx, v, p)
		}
	}
	switch action {
	case "mkdir":
		var in storagePathInput
		if err := ReadJSON(w, r, &in); err != nil {
			return nil, err
		}
		p, err := storage.Path(in.Path)
		if err != nil {
			return nil, err
		}
		return map[string]bool{"ok": true}, store.Mkdir(ctx, v, p)
	case "text":
		var in struct {
			Path         string `json:"path"`
			Content      string `json:"content"`
			ExpectedETag string `json:"expectedEtag"`
		}
		if err := ReadJSON(w, r, &in); err != nil {
			return nil, err
		}
		p, err := storage.Path(in.Path)
		if err != nil {
			return nil, err
		}
		if _, _, editable := storage.StorageMediaType(p); !editable {
			return nil, problem(415, "STORAGE_NOT_TEXT", "This file type is not editable as text.")
		}
		if len(in.Content) > TextLimit {
			return nil, problem(413, "BODY_TOO_LARGE", "Inline storage text is limited to 2 MiB.")
		}
		entry, err := store.Put(ctx, v, p, strings.NewReader(in.Content), true, in.ExpectedETag)
		return map[string]any{"entry": entry}, err
	case "move":
		var in struct {
			FromPath  string `json:"fromPath"`
			ToPath    string `json:"toPath"`
			Copy      bool   `json:"copy"`
			Overwrite bool   `json:"overwrite"`
		}
		if err := ReadJSON(w, r, &in); err != nil {
			return nil, err
		}
		from, err := storage.Path(in.FromPath)
		if err != nil {
			return nil, err
		}
		to, err := storage.Path(in.ToPath)
		if err != nil {
			return nil, err
		}
		if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer amem_") && (!in.Copy || in.Overwrite) {
			token, _, err := s.control.PAT(r)
			if err != nil {
				return nil, err
			}
			if !token.AllowDelete {
				return nil, problem(403, "FORBIDDEN", "This personal access token does not allow replacing or moving files.")
			}
		}
		if err := store.Move(ctx, v, from, to, in.Copy, in.Overwrite); err != nil {
			return nil, err
		}
		if !in.Copy && from != to {
			if err := store.MoveDAVProperties(v.ID, from, v.ID, to); err != nil {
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

func (s *Handler) readText(ctx context.Context, v storage.StorageVolume, p string) (any, error) {
	info, err := s.storage.Stat(ctx, v, p)
	if err != nil {
		return nil, err
	}
	if !info.EditableText || info.Size > TextLimit {
		return nil, problem(415, "STORAGE_NOT_TEXT", "Inline editing requires a UTF-8 text file no larger than 2 MiB.")
	}
	body, info, _, err := s.storage.Open(ctx, v, p, 0, TextLimit+1)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	raw, err := io.ReadAll(io.LimitReader(body, TextLimit+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > TextLimit || !utf8.Valid(raw) || strings.ContainsRune(string(raw), 0) {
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

func storageContentHeaders(w http.ResponseWriter, entry storage.StorageEntry, inline bool) {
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
		return nil, storage.StorageRangeProblem()
	}
	var ranges []storageByteRange
	for _, spec := range strings.Split(value, ",") {
		left, right, ok := strings.Cut(strings.TrimSpace(spec), "-")
		if !ok {
			return nil, storage.StorageRangeProblem()
		}
		if left == "" {
			suffix, err := strconv.ParseInt(right, 10, 64)
			if err != nil || suffix <= 0 {
				return nil, storage.StorageRangeProblem()
			}
			suffix = min(suffix, size)
			ranges = append(ranges, storageByteRange{size - suffix, suffix})
			continue
		}
		start, err := strconv.ParseInt(left, 10, 64)
		if err != nil || start < 0 {
			return nil, storage.StorageRangeProblem()
		}
		end := size - 1
		if right != "" {
			end, err = strconv.ParseInt(right, 10, 64)
			if err != nil || end < start {
				return nil, storage.StorageRangeProblem()
			}
			end = min(end, size-1)
		}
		if start < size {
			ranges = append(ranges, storageByteRange{start, end - start + 1})
		}
	}
	if len(ranges) == 0 {
		return nil, storage.StorageRangeProblem()
	}
	return ranges, nil
}

func (s *Handler) serveStorageContent(w http.ResponseWriter, r *http.Request, v storage.StorageVolume, p string, inline, redirect bool) error {
	info, err := s.storage.Stat(r.Context(), v, p)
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

func (s *Handler) streamStorageRanges(w http.ResponseWriter, r *http.Request, v storage.StorageVolume, p string, info storage.StorageEntry, ranges []storageByteRange, redirect bool) error {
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
		ctx = storage.WithRedirect(ctx)
	}
	rc, _, target, err := s.storage.Open(ctx, v, p, b.start, b.length)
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

func (s *Handler) annotateStorageSkills(volumeID, p string, entries []storage.StorageEntry) *storage.StorageSkill {
	s.resources.Lock()
	defer s.resources.Unlock()
	var parent *storage.StorageSkill
	byPath := map[string]*storage.StorageSkill{}
	for id, rec := range s.resources.Current().Records {
		if b := rec.StorageBinding; resources.IsCloudSkill(rec) && b != nil && b.VolumeID == volumeID && (b.Path == p || path.Dir(b.Path) == p) {
			skill := &storage.StorageSkill{SkillID: id, Slug: rec.SkillSlug, Name: rec.Name}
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
