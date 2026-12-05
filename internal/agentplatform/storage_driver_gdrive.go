package agentplatform

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
)

const googleFolderMIME = "application/vnd.google-apps.folder"
const googleFileFields = "id,name,mimeType,size,modifiedTime,sha256Checksum,parents"

type googleToken struct {
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token"`
	ExpiresIn    int64     `json:"expires_in"`
	Expiry       time.Time `json:"expiry"`
	ClientID     string    `json:"client_id"`
	ClientSecret string    `json:"client_secret"`
}

type googleStorage struct {
	store                                  *storageStore
	deviceID, clientID, clientSecret, root string
	tokenURL, apiURL, uploadURL            string
	qps                                    float64
	mu                                     sync.Mutex
	token                                  googleToken
	next                                   time.Time
	folders                                map[string]string
	refresh                                singleflight.Group
	folderMu                               sync.Mutex
}

func googleStorageDriver() builtinStorageDriver {
	d := storageDescriptor("google_drive", "Google Drive", "cloud_drive", "Google Drive with account storage quota",
		StorageDriverField{Key: "clientId", Label: "OAuth client ID", Type: "text"},
		StorageDriverField{Key: "clientSecret", Label: "OAuth client secret", Type: "password", Secret: true},
		StorageDriverField{Key: "refreshToken", Label: "OAuth refresh token", Type: "password", Secret: true},
		StorageDriverField{Key: "rcloneTokenJson", Label: "rclone token JSON", Type: "password", Secret: true},
		StorageDriverField{Key: "accessToken", Label: "OAuth access token", Type: "password", Secret: true},
		StorageDriverField{Key: "tokenExpiry", Label: "OAuth token expiry", Type: "password", Secret: true},
		StorageDriverField{Key: "rootFolderPath", Label: "Drive root", Type: "text", DefaultValue: "/AIBuilder-Storage"},
		StorageDriverField{Key: "qpsLimit", Label: "Requests per second", Type: "number", DefaultValue: 2})
	d.Capabilities.QuotaReport = true
	d.Capabilities.OAuthProvider = "google_drive"
	return builtinStorageDriver{descriptor: d, validate: func(c map[string]any) error {
		_, _, err := parseGoogleSettings(c)
		return err
	}, open: func(s *storageStore, id string, c map[string]any) (StorageInstance, error) {
		token, root, err := parseGoogleSettings(c)
		if err != nil {
			return nil, err
		}
		qps, _ := c["qpsLimit"].(float64)
		if qps == 0 {
			qps = 2
		}
		return &googleStorage{store: s, deviceID: id, clientID: token.ClientID, clientSecret: token.ClientSecret, root: root, qps: qps,
			tokenURL: s.googleTokenURL, apiURL: s.googleAPIURL, uploadURL: s.googleUploadURL, token: token, folders: map[string]string{}}, nil
	}}
}

func parseGoogleSettings(c map[string]any) (googleToken, string, error) {
	var token googleToken
	if raw := setting(c, "rcloneTokenJson", ""); raw != "" {
		if err := json.Unmarshal([]byte(raw), &token); err != nil {
			return token, "", invalid("Invalid rclone OAuth token JSON.")
		}
	}
	token.ClientID = setting(c, "clientId", token.ClientID)
	token.ClientSecret = setting(c, "clientSecret", token.ClientSecret)
	token.RefreshToken = setting(c, "refreshToken", token.RefreshToken)
	token.AccessToken = setting(c, "accessToken", token.AccessToken)
	if raw := setting(c, "tokenExpiry", ""); raw != "" {
		expiry, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			return token, "", invalid("Invalid Google OAuth token expiry.")
		}
		token.Expiry = expiry
	}
	if token.ClientID == "" || token.RefreshToken == "" {
		return token, "", invalid("Google Drive requires an OAuth client ID and refresh token.")
	}
	if qps, ok := c["qpsLimit"].(float64); ok && (qps <= 0 || qps > 1000) {
		return token, "", invalid("Google Drive qpsLimit must be greater than zero and at most 1000.")
	}
	root, err := storagePath(setting(c, "rootFolderPath", "/AIBuilder-Storage"))
	return token, root, err
}

func requestGoogleToken(ctx context.Context, client *http.Client, target string, fields url.Values) (googleToken, error) {
	var token googleToken
	resp, err := storageRequest(ctx, client, "POST", target, strings.NewReader(fields.Encode()), http.Header{"Content-Type": {"application/x-www-form-urlencoded"}})
	if err != nil {
		return token, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 || json.NewDecoder(resp.Body).Decode(&token) != nil || token.AccessToken == "" {
		return googleToken{}, problem(502, "GOOGLE_OAUTH_ERROR", "Google did not issue an access token. Check the OAuth client and authorization.")
	}
	return token, nil
}

func (d *googleStorage) accessToken(ctx context.Context) (string, error) {
	d.mu.Lock()
	token := d.token
	d.mu.Unlock()
	if token.AccessToken != "" && token.Expiry.After(d.store.now().Add(30*time.Second)) {
		return token.AccessToken, nil
	}
	ch := d.refresh.DoChan("google-token", func() (any, error) {
		d.mu.Lock()
		old := d.token
		d.mu.Unlock()
		if old.AccessToken != "" && old.Expiry.After(d.store.now().Add(30*time.Second)) {
			return old.AccessToken, nil
		}
		refreshCtx, cancel := context.WithTimeout(d.store.ctx, 30*time.Second)
		defer cancel()
		newToken, err := requestGoogleToken(refreshCtx, d.store.http, d.tokenURL, url.Values{"client_id": {d.clientID}, "client_secret": {d.clientSecret}, "grant_type": {"refresh_token"}, "refresh_token": {old.RefreshToken}})
		if err != nil {
			return nil, err
		}
		if newToken.RefreshToken == "" {
			newToken.RefreshToken = old.RefreshToken
		}
		if newToken.ExpiresIn <= 0 {
			newToken.ExpiresIn = 3600
		}
		newToken.Expiry = d.store.now().Add(time.Duration(newToken.ExpiresIn) * time.Second)
		if err := d.persistToken(newToken); err != nil {
			return nil, err
		}
		d.mu.Lock()
		d.token = newToken
		d.mu.Unlock()
		return newToken.AccessToken, nil
	})
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case res := <-ch:
		if res.Err != nil {
			return "", res.Err
		}
		return res.Val.(string), nil
	}
}

func (d *googleStorage) persistToken(token googleToken) error {
	s := d.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.instances[d.deviceID] != d {
		return nil
	}
	dev, ok := s.registry.Devices[d.deviceID]
	if !ok {
		return missing()
	}
	config, err := s.deviceConfig(d.deviceID, dev)
	if err != nil {
		return err
	}
	config["accessToken"], config["refreshToken"], config["tokenExpiry"] = token.AccessToken, token.RefreshToken, token.Expiry.Format(time.RFC3339Nano)
	dev, err = s.protectDevice(dev.StorageDevice, config)
	if err != nil {
		return err
	}
	next := s.registry.clone()
	next.Devices[d.deviceID] = dev
	return s.saveRegistry(next)
}

func (d *googleStorage) wait(ctx context.Context) error {
	d.mu.Lock()
	now := time.Now()
	at := d.next
	if !at.After(now) {
		at = now
	}
	d.next = at.Add(time.Duration(float64(time.Second) / d.qps))
	d.mu.Unlock()
	if !at.After(now) {
		return ctx.Err()
	}
	timer := time.NewTimer(at.Sub(now))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (d *googleStorage) request(ctx context.Context, method, target string, body io.Reader, headers http.Header) (*http.Response, error) {
	token, err := d.accessToken(ctx)
	if err != nil {
		return nil, err
	}
	if err := d.wait(ctx); err != nil {
		return nil, err
	}
	if headers == nil {
		headers = make(http.Header)
	}
	headers.Set("Authorization", "Bearer "+token)
	return storageRequest(ctx, d.store.http, method, target, body, headers)
}

func (d *googleStorage) jsonRequest(ctx context.Context, method, target string, input, output any) error {
	var body io.Reader
	headers := make(http.Header)
	if input != nil {
		raw, err := json.Marshal(input)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
		headers.Set("Content-Type", "application/json")
	}
	resp, err := d.request(ctx, method, target, body, headers)
	if err != nil {
		return err
	}
	if err := successfulStorageResponse(resp); err != nil {
		return err
	}
	defer resp.Body.Close()
	if output != nil && json.NewDecoder(resp.Body).Decode(output) != nil {
		return problem(502, "STORAGE_UPSTREAM_ERROR", "Google Drive returned invalid metadata.")
	}
	return nil
}

func (d *googleStorage) Quota(ctx context.Context) (*StorageQuota, error) {
	var out struct {
		StorageQuota struct {
			Limit uint64 `json:"limit,string"`
			Usage uint64 `json:"usage,string"`
		}
	}
	err := d.jsonRequest(ctx, "GET", d.apiURL+"/about?fields=storageQuota%2Cuser", nil, &out)
	if err != nil {
		return nil, err
	}
	q := out.StorageQuota
	var free uint64
	if q.Limit > q.Usage {
		free = q.Limit - q.Usage
	}
	return &StorageQuota{TotalBytes: q.Limit, UsedBytes: q.Usage, FreeBytes: free}, nil
}

type googleFile struct {
	ID             string
	Name           string
	MimeType       string
	Size           int64 `json:"size,string"`
	ModifiedTime   time.Time
	SHA256Checksum string
	Parents        []string
}

func (f googleFile) entry() RawEntryInfo {
	out := RawEntryInfo{Name: f.Name, IsDir: f.MimeType == googleFolderMIME, Size: f.Size, SHA256: f.SHA256Checksum, ETag: f.SHA256Checksum}
	if !f.ModifiedTime.IsZero() {
		out.ModTimeUnixMS = f.ModifiedTime.UnixMilli()
	}
	return out
}

func googleQueryValue(v string) string {
	return "'" + strings.NewReplacer("\\", "\\\\", "'", "\\'").Replace(v) + "'"
}

func (d *googleStorage) list(ctx context.Context, parent, name string) ([]googleFile, error) {
	query := googleQueryValue(parent) + " in parents and trashed = false"
	if name != "" {
		query += " and name = " + googleQueryValue(name)
	}
	q := url.Values{"q": {query}, "fields": {"nextPageToken,files(" + googleFileFields + ")"}, "pageSize": {"1000"}}
	var files []googleFile
	for {
		var page struct {
			Files         []googleFile
			NextPageToken string
		}
		if err := d.jsonRequest(ctx, "GET", d.apiURL+"/files?"+q.Encode(), nil, &page); err != nil {
			return nil, err
		}
		files = append(files, page.Files...)
		if page.NextPageToken == "" {
			return files, nil
		}
		if q.Get("pageToken") == page.NextPageToken {
			return nil, problem(502, "STORAGE_UPSTREAM_ERROR", "Google Drive returned an invalid page token.")
		}
		q.Set("pageToken", page.NextPageToken)
	}
}

func (d *googleStorage) child(ctx context.Context, parent, name string) (googleFile, error) {
	files, err := d.list(ctx, parent, name)
	if err != nil {
		return googleFile{}, err
	}
	if len(files) == 0 {
		return googleFile{}, missing()
	}
	if len(files) != 1 {
		return googleFile{}, conflict("Google Drive contains multiple entries with this name.")
	}
	return files[0], nil
}

func (d *googleStorage) folder(ctx context.Context, p string, create bool) (string, error) {
	d.folderMu.Lock()
	defer d.folderMu.Unlock()
	full := path.Join(d.root, p)
	current, id := "", "root"
	for _, part := range strings.Split(relativeStoragePath(full), "/") {
		if part == "" {
			continue
		}
		current += "/" + part
		if cached := d.folders[current]; cached != "" {
			id = cached
			continue
		}
		file, err := d.child(ctx, id, part)
		if storageNotFound(err) && (create || storageWithin(current, d.root)) {
			err = d.jsonRequest(ctx, "POST", d.apiURL+"/files?fields="+url.QueryEscape(googleFileFields),
				map[string]any{"name": part, "parents": []string{id}, "mimeType": googleFolderMIME}, &file)
		}
		if err != nil {
			return "", err
		}
		if file.MimeType != googleFolderMIME || file.ID == "" {
			return "", conflict("A file occupies the Google Drive folder path.")
		}
		id = file.ID
		d.folders[current] = id
	}
	return id, nil
}

func (d *googleStorage) invalidate(p string) {
	d.folderMu.Lock()
	defer d.folderMu.Unlock()
	full := path.Join(d.root, p)
	for folder := range d.folders {
		if storageWithin(full, folder) {
			delete(d.folders, folder)
		}
	}
}

func (d *googleStorage) find(ctx context.Context, p string) (googleFile, error) {
	if p == "/" || p == "" {
		id, err := d.folder(ctx, "/", true)
		return googleFile{ID: id, Name: "/", MimeType: googleFolderMIME}, err
	}
	parent, err := d.folder(ctx, path.Dir(p), false)
	if err != nil {
		return googleFile{}, err
	}
	return d.child(ctx, parent, path.Base(p))
}

func (d *googleStorage) Stat(ctx context.Context, p string) (RawEntryInfo, error) {
	file, err := d.find(ctx, p)
	return file.entry(), err
}

func (d *googleStorage) ReadDir(ctx context.Context, p string) ([]RawEntryInfo, error) {
	id, err := d.folder(ctx, p, false)
	if err != nil {
		return nil, err
	}
	files, err := d.list(ctx, id, "")
	if err != nil {
		if storageNotFound(err) {
			d.invalidate(p)
		}
		return nil, err
	}
	out := make([]RawEntryInfo, 0, len(files))
	for _, file := range files {
		out = append(out, file.entry())
	}
	return out, nil
}

func (d *googleStorage) MkdirAll(ctx context.Context, p string) error {
	_, err := d.folder(ctx, p, true)
	return err
}

func (d *googleStorage) Delete(ctx context.Context, p string, recursive bool) error {
	if p == "" || p == "/" {
		return invalid("Cannot delete a storage root.")
	}
	file, err := d.find(ctx, p)
	if err != nil {
		return err
	}
	if file.MimeType == googleFolderMIME && !recursive {
		children, err := d.list(ctx, file.ID, "")
		if err != nil {
			return err
		}
		if len(children) > 0 {
			return conflict("The directory is not empty.")
		}
	}
	err = d.jsonRequest(ctx, "DELETE", d.apiURL+"/files/"+url.PathEscape(file.ID), nil, nil)
	if err == nil {
		d.invalidate(p)
	}
	return err
}

func (d *googleStorage) Rename(ctx context.Context, from, to string) error {
	if from == "/" || to == "/" {
		return invalid("Cannot rename a storage root.")
	}
	file, err := d.find(ctx, from)
	if err != nil {
		return err
	}
	sourceParent, err := d.folder(ctx, path.Dir(from), false)
	if err != nil {
		return err
	}
	destParent, err := d.folder(ctx, path.Dir(to), true)
	if err != nil {
		return err
	}
	existing, err := d.child(ctx, destParent, path.Base(to))
	if err == nil && existing.ID != file.ID {
		if existing.MimeType != file.MimeType && (existing.MimeType == googleFolderMIME || file.MimeType == googleFolderMIME) {
			return conflict("The storage destination has a different entry type.")
		}
		if err := d.Delete(ctx, to, false); err != nil {
			return err
		}
	} else if err != nil && !storageNotFound(err) {
		return err
	}
	q := url.Values{}
	if sourceParent != destParent {
		q.Set("addParents", destParent)
		q.Set("removeParents", sourceParent)
	}
	if err := d.jsonRequest(ctx, "PATCH", d.apiURL+"/files/"+url.PathEscape(file.ID)+"?"+q.Encode(), map[string]string{"name": path.Base(to)}, nil); err != nil {
		return err
	}
	d.invalidate(from)
	d.invalidate(to)
	return nil
}

func (d *googleStorage) OpenRange(ctx context.Context, p string, offset, length int64) (io.ReadCloser, RawEntryInfo, string, error) {
	file, err := d.find(ctx, p)
	if err != nil {
		return nil, RawEntryInfo{}, "", err
	}
	if file.MimeType == googleFolderMIME {
		return nil, RawEntryInfo{}, "", missing()
	}
	h := make(http.Header)
	if value := storageRangeHeader(offset, length); value != "" {
		h.Set("Range", value)
	}
	resp, err := d.request(ctx, "GET", d.apiURL+"/files/"+url.PathEscape(file.ID)+"?alt=media", nil, h)
	if err != nil {
		return nil, RawEntryInfo{}, "", err
	}
	if err := successfulStorageResponse(resp); err != nil {
		return nil, RawEntryInfo{}, "", err
	}
	body, err := storageRangeBody(resp, offset, length)
	return body, file.entry(), "", err
}

const googleUploadChunk = 8 << 20

func (d *googleStorage) PutStream(ctx context.Context, p string, r io.Reader, overwrite bool) (RawEntryInfo, error) {
	parent, err := d.folder(ctx, path.Dir(p), true)
	if err != nil {
		return RawEntryInfo{}, err
	}
	file, err := d.child(ctx, parent, path.Base(p))
	target := d.uploadURL + "/files"
	method := "POST"
	metadata := map[string]any{"name": path.Base(p), "parents": []string{parent}}
	if err == nil {
		if !overwrite || file.MimeType == googleFolderMIME {
			return RawEntryInfo{}, conflict("The destination already exists.")
		}
		method, target = "PATCH", target+"/"+url.PathEscape(file.ID)
		delete(metadata, "parents")
	} else if !storageNotFound(err) {
		return RawEntryInfo{}, err
	}
	raw, err := json.Marshal(metadata)
	if err != nil {
		return RawEntryInfo{}, err
	}
	q := url.Values{"uploadType": {"resumable"}, "fields": {googleFileFields}}
	resp, err := d.request(ctx, method, target+"?"+q.Encode(), bytes.NewReader(raw), http.Header{"Content-Type": {"application/json"}, "X-Upload-Content-Type": {"application/octet-stream"}})
	if err != nil {
		return RawEntryInfo{}, err
	}
	if err := successfulStorageResponse(resp); err != nil {
		return RawEntryInfo{}, err
	}
	location, err := resp.Location()
	resp.Body.Close()
	base, _ := url.Parse(d.uploadURL)
	if err != nil || location.User != nil || location.Scheme != base.Scheme || !strings.EqualFold(location.Host, base.Host) {
		return RawEntryInfo{}, problem(502, "STORAGE_UPSTREAM_ERROR", "Google Drive returned an invalid resumable upload location.")
	}
	reader := bufio.NewReader(storageContextReader{ctx, r})
	buf := make([]byte, googleUploadChunk)
	var offset int64
	for {
		n, err := io.ReadFull(reader, buf)
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return RawEntryInfo{}, err
		}
		_, nextErr := reader.Peek(1)
		if nextErr != nil && nextErr != io.EOF {
			return RawEntryInfo{}, nextErr
		}
		last := nextErr == io.EOF
		total := "*"
		if last {
			total = strconv.FormatInt(offset+int64(n), 10)
		}
		headers := http.Header{"Content-Type": {"application/octet-stream"}}
		if n > 0 {
			headers.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%s", offset, offset+int64(n)-1, total))
		}
		resp, err := d.request(ctx, "PUT", location.String(), bytes.NewReader(buf[:n]), headers)
		if err != nil {
			return RawEntryInfo{}, err
		}
		if resp.StatusCode == 308 && !last {
			ack := resp.Header.Get("Range")
			resp.Body.Close()
			offset += int64(n)
			if ack != fmt.Sprintf("bytes=0-%d", offset-1) {
				return RawEntryInfo{}, problem(502, "STORAGE_UPSTREAM_ERROR", "Google Drive acknowledged an incomplete upload chunk.")
			}
			continue
		}
		if err := successfulStorageResponse(resp); err != nil {
			return RawEntryInfo{}, err
		}
		err = json.NewDecoder(resp.Body).Decode(&file)
		resp.Body.Close()
		if !last || err != nil {
			return RawEntryInfo{}, problem(502, "STORAGE_UPSTREAM_ERROR", "Google Drive did not confirm the uploaded file.")
		}
		info := file.entry()
		info.Size = offset + int64(n)
		return info, nil
	}
}
