package agentplatform

import (
	"context"
	"encoding/xml"
	"io"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
)

type upstreamWebDAV struct {
	endpoint                 *url.URL
	client                   *http.Client
	username, password, root string
}

func webdavStorageDriver() builtinStorageDriver {
	d := storageDescriptor("webdav", "WebDAV", "protocol", "WebDAV-compatible remote filesystem",
		StorageDriverField{Key: "endpointUrl", Label: "Endpoint URL", Type: "text", Required: true},
		StorageDriverField{Key: "username", Label: "Username", Type: "text"},
		StorageDriverField{Key: "password", Label: "Password", Type: "password", Secret: true},
		StorageDriverField{Key: "rootPath", Label: "Root path", Type: "text", DefaultValue: "/"})
	return builtinStorageDriver{descriptor: d, validate: func(c map[string]any) error {
		if _, err := storageEndpoint(setting(c, "endpointUrl", "")); err != nil {
			return err
		}
		_, err := storagePath(setting(c, "rootPath", "/"))
		return err
	}, open: func(s *storageStore, id string, c map[string]any) (StorageInstance, error) {
		u, err := storageEndpoint(setting(c, "endpointUrl", ""))
		if err != nil {
			return nil, err
		}
		root, err := storagePath(setting(c, "rootPath", "/"))
		if err != nil {
			return nil, err
		}
		return &upstreamWebDAV{endpoint: u, client: s.http, username: setting(c, "username", ""), password: setting(c, "password", ""), root: root}, nil
	}}
}

func (d *upstreamWebDAV) urlFor(p string) string {
	u := *d.endpoint
	u.Path = path.Join(u.Path, d.root, p)
	u.RawPath = ""
	return u.String()
}

func (d *upstreamWebDAV) request(ctx context.Context, method, p string, body io.Reader, headers http.Header) (*http.Response, error) {
	if headers == nil {
		headers = make(http.Header)
	}
	if d.username != "" || d.password != "" {
		req := http.Request{Header: headers}
		req.SetBasicAuth(d.username, d.password)
	}
	return storageRequest(ctx, d.client, method, d.urlFor(p), body, headers)
}

type davProperties struct {
	Directory *struct{} `xml:"resourcetype>collection"`
	Size      int64     `xml:"getcontentlength"`
	Modified  string    `xml:"getlastmodified"`
	ETag      string    `xml:"getetag"`
	Free      string    `xml:"quota-available-bytes"`
	Used      string    `xml:"quota-used-bytes"`
}

type davUpstreamResponse struct {
	Href       string `xml:"href"`
	Properties []struct {
		Status string        `xml:"status"`
		Prop   davProperties `xml:"prop"`
	} `xml:"propstat"`
}

func (d *upstreamWebDAV) propfind(ctx context.Context, p, depth string) (map[string]davProperties, error) {
	const fields = `<?xml version="1.0"?><propfind xmlns="DAV:"><prop><resourcetype/><getcontentlength/><getlastmodified/><getetag/><quota-available-bytes/><quota-used-bytes/></prop></propfind>`
	h := http.Header{"Depth": {depth}, "Content-Type": {"application/xml; charset=utf-8"}}
	resp, err := d.request(ctx, "PROPFIND", p, strings.NewReader(fields), h)
	if err != nil {
		return nil, err
	}
	if err := successfulStorageResponse(resp); err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	decoder := xml.NewDecoder(resp.Body)
	out := map[string]davProperties{}
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, problem(502, "STORAGE_UPSTREAM_ERROR", "WebDAV returned invalid PROPFIND XML.")
		}
		start, ok := token.(xml.StartElement)
		if !ok || start.Name.Local != "response" {
			continue
		}
		var item davUpstreamResponse
		if err := decoder.DecodeElement(&item, &start); err != nil {
			return nil, problem(502, "STORAGE_UPSTREAM_ERROR", "WebDAV returned invalid entry metadata.")
		}
		href, err := url.Parse(item.Href)
		if err != nil {
			continue
		}
		if !strings.HasPrefix(href.Path, "/") {
			base, _ := url.Parse(d.urlFor(p))
			base.Path = strings.TrimSuffix(base.Path, "/") + "/"
			href = base.ResolveReference(href)
		}
		for _, props := range item.Properties {
			if strings.Contains(props.Status, " 200 ") {
				out[strings.TrimSuffix(href.Path, "/")] = props.Prop
				break
			}
		}
	}
	return out, nil
}

func (d *upstreamWebDAV) Quota(ctx context.Context) (*StorageQuota, error) {
	props, err := d.propfind(ctx, "/", "0")
	if err != nil {
		return nil, err
	}
	for _, p := range props {
		free, _ := strconv.ParseUint(p.Free, 10, 64)
		used, _ := strconv.ParseUint(p.Used, 10, 64)
		return &StorageQuota{TotalBytes: free + used, FreeBytes: free, UsedBytes: used}, nil
	}
	return nil, missing()
}

func upstreamDAVEntry(name string, p davProperties) RawEntryInfo {
	t, _ := http.ParseTime(p.Modified)
	entry := RawEntryInfo{Name: name, IsDir: p.Directory != nil, Size: p.Size, ETag: p.ETag}
	if !t.IsZero() {
		entry.ModTimeUnixMS = t.UnixMilli()
	}
	return entry
}

func (d *upstreamWebDAV) Stat(ctx context.Context, p string) (RawEntryInfo, error) {
	props, err := d.propfind(ctx, p, "0")
	if err != nil {
		return RawEntryInfo{}, err
	}
	u, _ := url.Parse(d.urlFor(p))
	info, ok := props[strings.TrimSuffix(u.Path, "/")]
	if !ok {
		return RawEntryInfo{}, missing()
	}
	return upstreamDAVEntry(storageName(p), info), nil
}

func (d *upstreamWebDAV) ReadDir(ctx context.Context, p string) ([]RawEntryInfo, error) {
	props, err := d.propfind(ctx, p, "1")
	if err != nil {
		return nil, err
	}
	u, _ := url.Parse(d.urlFor(p))
	base := strings.TrimSuffix(u.Path, "/")
	out := []RawEntryInfo{}
	for href, p := range props {
		name, ok := strings.CutPrefix(href, base+"/")
		if ok && name != "" && !strings.Contains(name, "/") {
			out = append(out, upstreamDAVEntry(name, p))
		}
	}
	return out, nil
}

func (d *upstreamWebDAV) MkdirAll(ctx context.Context, p string) error {
	for current := ""; p != "" && p != "/"; {
		part, rest, _ := strings.Cut(relativeStoragePath(p), "/")
		current += "/" + part
		resp, err := d.request(ctx, "MKCOL", current, nil, nil)
		if err != nil {
			return err
		}
		if resp.StatusCode == http.StatusMethodNotAllowed {
			resp.Body.Close()
			info, err := d.Stat(ctx, current)
			if err != nil {
				return err
			}
			if !info.IsDir {
				return conflict("A file occupies the storage directory path.")
			}
		} else {
			if err := successfulStorageResponse(resp); err != nil {
				return err
			}
			resp.Body.Close()
		}
		p = rest
	}
	return nil
}

func (d *upstreamWebDAV) Delete(ctx context.Context, p string, recursive bool) error {
	if p == "" || p == "/" {
		return invalid("Cannot delete a storage root.")
	}
	if !recursive {
		info, err := d.Stat(ctx, p)
		if err != nil {
			return err
		}
		if info.IsDir {
			list, err := d.ReadDir(ctx, p)
			if err != nil {
				return err
			}
			if len(list) > 0 {
				return conflict("The directory is not empty.")
			}
		}
	}
	resp, err := d.request(ctx, "DELETE", p, nil, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return successfulStorageResponse(resp)
}

func (d *upstreamWebDAV) Rename(ctx context.Context, from, to string) error {
	if err := d.MkdirAll(ctx, path.Dir(to)); err != nil {
		return err
	}
	resp, err := d.request(ctx, "MOVE", from, nil, http.Header{"Destination": {d.urlFor(to)}, "Overwrite": {"T"}})
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return successfulStorageResponse(resp)
}

func (d *upstreamWebDAV) OpenRange(ctx context.Context, p string, offset, length int64) (io.ReadCloser, RawEntryInfo, string, error) {
	h := make(http.Header)
	if value := storageRangeHeader(offset, length); value != "" {
		h.Set("Range", value)
	}
	resp, err := d.request(ctx, "GET", p, nil, h)
	if err != nil {
		return nil, RawEntryInfo{}, "", err
	}
	if err := successfulStorageResponse(resp); err != nil {
		return nil, RawEntryInfo{}, "", err
	}
	body, err := storageRangeBody(resp, offset, length)
	return body, s3Info(storageName(p), resp.Header), "", err
}

func (d *upstreamWebDAV) PutStream(ctx context.Context, p string, r io.Reader, overwrite bool) (RawEntryInfo, error) {
	if err := d.MkdirAll(ctx, path.Dir(p)); err != nil {
		return RawEntryInfo{}, err
	}
	headers := http.Header{"Content-Type": {"application/octet-stream"}}
	if !overwrite {
		headers.Set("If-None-Match", "*")
	}
	resp, err := d.request(ctx, "PUT", p, r, headers)
	if err != nil {
		return RawEntryInfo{}, err
	}
	if err := successfulStorageResponse(resp); err != nil {
		return RawEntryInfo{}, err
	}
	resp.Body.Close()
	return d.Stat(ctx, p)
}
