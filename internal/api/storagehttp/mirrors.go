package storagehttp

import (
	"fmt"
	"html/template"
	"io"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"path"
	"strings"

	"github.com/ai-builder/controller/internal/capabilities/storage"
)

type mirrorIndexRow struct {
	Name, URL, Size, Modified, HashURL string
}

type mirrorIndex struct {
	Title, Description, Path, Parent string
	Breadcrumbs                      []mirrorIndexRow
	Rows                             []mirrorIndexRow
}

var mirrorIndexTemplate = template.Must(template.New("mirror").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}} · AI Builder Mirrors</title><style>
:root{color-scheme:light dark;--accent:#237186;--line:light-dark(#d9e2e5,#334650);--muted:light-dark(#53666d,#a9bbc2)}
*{box-sizing:border-box}body{margin:0;font:15px system-ui,sans-serif;background:Canvas;color:CanvasText}main{max-width:1080px;padding:clamp(20px,5vw,64px) 24px;margin:auto}
header{border-top:4px solid var(--accent);padding:24px 0 16px}h1{font-size:clamp(1.7rem,4vw,2.6rem);margin:0 0 10px}p,nav,time{color:var(--muted)}a{color:LinkText;text-decoration:none}a:hover,a:focus{text-decoration:underline}
table{border-collapse:collapse;width:100%;margin-top:24px;text-align:left}td,th{border-bottom:1px solid var(--line);padding:12px 8px;overflow-wrap:anywhere}th{font-size:.84rem;color:var(--muted)}.number{white-space:nowrap;text-align:right;font-variant-numeric:tabular-nums}small{margin-left:12px}
@media(max-width:540px){.date{display:none}td,th{padding:10px 4px}}
</style></head><body><main><header><h1>{{.Title}}</h1>{{if .Description}}<p>{{.Description}}</p>{{end}}
<nav aria-label="Breadcrumb"><a href="/mirrors/">Mirrors</a>{{range .Breadcrumbs}} / <a href="{{.URL}}">{{.Name}}</a>{{end}}</nav></header>
<table><thead><tr><th scope="col">Name</th><th scope="col" class="number">Size</th><th scope="col" class="date">Modified (UTC)</th></tr></thead><tbody>
{{if .Parent}}<tr><td><a href="{{.Parent}}">../</a></td><td class="number">–</td><td class="date"></td></tr>{{end}}
{{range .Rows}}<tr><td><a href="{{.URL}}">{{.Name}}</a>{{if .HashURL}}<small><a href="{{.HashURL}}">.sha256</a></small>{{end}}</td>
<td class="number">{{.Size}}</td><td class="date">{{.Modified}}</td></tr>{{end}}</tbody></table></main></body></html>`))

func mirrorDownloadURL(slug, p string, dir bool) string {
	u := url.URL{Path: "/mirrors/" + slug}
	if p != "" && p != "/" {
		u.Path += p
	}
	if dir {
		u.Path += "/"
	}
	return u.EscapedPath()
}

func mirrorHumanSize(size int64) string {
	if size < 1024 {
		return fmt.Sprintf("%d B", size)
	}
	value := float64(size)
	for _, unit := range []string{"KiB", "MiB", "GiB", "TiB", "PiB", "EiB"} {
		value /= 1024
		if value < 1024 {
			return fmt.Sprintf("%.1f %s", value, unit)
		}
	}
	return fmt.Sprintf("%d B", size)
}

func (s *Handler) Mirror(w http.ResponseWriter, r *http.Request) {
	part := strings.TrimPrefix(r.URL.Path, "/mirrors/")
	slug, relative, _ := strings.Cut(part, "/")
	mirrors, volumes := s.storage.MirrorCatalog()
	if slug == "" {
		s.control.Lock()
		st := s.control.View()
		a, _ := s.control.Access(storageBasicBearer(r), false, false)
		items := []map[string]string{}
		view := mirrorIndex{Title: "AI Builder Mirrors"}
		for _, id := range sortedKeys(mirrors) {
			m := mirrors[id]
			if !m.Enabled || m.Visibility == "authenticated" && !s.canReadAuthenticatedMirror(st, a, m) {
				continue
			}
			link := mirrorDownloadURL(m.Slug, "/", true)
			view.Rows = append(view.Rows, mirrorIndexRow{Name: m.Title, URL: link})
			items = append(items, map[string]string{"slug": m.Slug, "title": m.Title, "description": m.Description, "url": link})
		}
		s.control.Unlock()
		if r.URL.Query().Get("format") == "json" {
			writeJSON(w, 200, map[string]any{"mirrors": items})
			return
		}
		writeMirrorIndex(w, r, view)
		return
	}
	var mirror storage.StorageMirror
	for _, m := range mirrors {
		if m.Enabled && m.Slug == slug {
			mirror = m
			break
		}
	}
	if mirror.ID == "" {
		writeError(w, missing())
		return
	}
	v, ok := volumes[mirror.VolumeID]
	if !ok {
		writeError(w, missing())
		return
	}
	if mirror.Visibility == "authenticated" {
		s.control.Lock()
		st := s.control.View()
		a, err := s.control.Access(storageBasicBearer(r), false, false)
		allowed := err == nil && s.canReadAuthenticatedMirror(st, a, mirror)
		s.control.Unlock()
		if !allowed {
			if err != nil {
				w.Header().Set("WWW-Authenticate", `Basic realm="AI Builder Mirrors", charset="UTF-8"`)
				err = memoryUnauthorized()
			} else {
				err = missing()
			}
			writeError(w, err)
			return
		}
	}
	rel, err := storage.Path(relative)
	if err != nil {
		writeError(w, err)
		return
	}
	p := path.Join(mirror.BasePath, rel)
	info, err := s.storage.Stat(r.Context(), v, p)
	if storage.IsNotFound(err) && rel != "/" && strings.HasSuffix(rel, ".sha256") {
		baseRel := strings.TrimSuffix(rel, ".sha256")
		if baseRel != "" && baseRel != "/" {
			original := path.Join(mirror.BasePath, baseRel)
			if origInfo, statErr := s.storage.Stat(r.Context(), v, original); statErr == nil && !origInfo.IsDir {
				if err := s.serveMirrorChecksum(w, r, v, origInfo); err != nil {
					writeError(w, err)
				}
				return
			}
		}
	}
	if err != nil {
		writeError(w, err)
		return
	}
	if !info.IsDir {
		if err := s.serveStorageContent(w, r, v, p, false, false); err != nil {
			writeError(w, err)
		}
		return
	}
	entries, err := s.storage.List(r.Context(), v, p)
	if err != nil {
		writeError(w, err)
		return
	}
	if r.URL.Query().Get("format") == "json" {
		for i := range entries {
			entries[i].Path = path.Join(rel, entries[i].Name)
		}
		writeJSON(w, 200, map[string]any{"slug": slug, "title": mirror.Title, "path": rel, "entries": entries})
		return
	}
	view := mirrorIndex{Title: mirror.Title, Description: mirror.Description, Path: rel}
	view.Breadcrumbs = append(view.Breadcrumbs, mirrorIndexRow{Name: mirror.Title, URL: mirrorDownloadURL(slug, "/", true)})
	if rel != "/" {
		view.Parent = mirrorDownloadURL(slug, path.Dir(rel), true)
		current := ""
		for _, component := range strings.Split(storage.RelativePath(rel), "/") {
			current += "/" + component
			view.Breadcrumbs = append(view.Breadcrumbs, mirrorIndexRow{Name: component, URL: mirrorDownloadURL(slug, current, true)})
		}
	}
	for _, entry := range entries {
		row := mirrorIndexRow{Name: entry.Name, URL: mirrorDownloadURL(slug, path.Join(rel, entry.Name), entry.IsDir), Size: "–"}
		if !entry.Mtime.IsZero() {
			row.Modified = entry.Mtime.UTC().Format("2006-01-02 15:04:05")
		}
		if entry.IsDir {
			row.Name += "/"
		} else {
			row.Size = mirrorHumanSize(entry.Size)
			row.HashURL = row.URL + ".sha256"
		}
		view.Rows = append(view.Rows, row)
	}
	writeMirrorIndex(w, r, view)
}

func (s *Handler) canReadAuthenticatedMirror(st storage.View, a storage.Access, m storage.StorageMirror) bool {
	if a.UserID == "" || a.Runtime {
		return false
	}
	volume, exists := s.storage.Volume(m.VolumeID)
	return exists && (a.PAT == nil || a.Authorize(volume.ProjectID, false) == nil)
}

func writeMirrorIndex(w http.ResponseWriter, r *http.Request, view mirrorIndex) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'")
	if r.Method == http.MethodHead {
		w.WriteHeader(200)
		return
	}
	_ = mirrorIndexTemplate.Execute(w, view)
}

func (s *Handler) serveMirrorChecksum(w http.ResponseWriter, r *http.Request, v storage.StorageVolume, info storage.StorageEntry) error {
	hash, err := s.storage.MirrorChecksum(r.Context(), v, info)
	if err != nil {
		return err
	}
	body := strings.NewReader(hash + "  " + info.Name + "\n")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("ETag", storageETag(hash))
	http.ServeContent(w, r, info.Name+".sha256", info.Mtime, body)
	return nil
}

func (s *Handler) streamStorageMultipart(w http.ResponseWriter, r *http.Request, v storage.StorageVolume, p string, info storage.StorageEntry, ranges []storageByteRange) error {
	writer := multipart.NewWriter(w)
	w.Header().Set("Content-Type", "multipart/byteranges; boundary="+writer.Boundary())
	w.WriteHeader(http.StatusPartialContent)
	if r.Method == http.MethodHead {
		return nil
	}
	for _, span := range ranges {
		rc, _, _, err := s.storage.Open(r.Context(), v, p, span.start, span.length)
		if err != nil {
			return nil
		}
		h := textproto.MIMEHeader{"Content-Type": {info.MediaType}, "Content-Range": {storageContentRange(span, info.Size)}}
		part, err := writer.CreatePart(h)
		if err == nil {
			_, err = io.CopyN(part, rc, span.length)
		}
		rc.Close()
		if err != nil {
			return nil
		}
	}
	_ = writer.Close()
	return nil
}
