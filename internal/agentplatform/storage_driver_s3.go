package agentplatform

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"io"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
)

type s3Storage struct {
	url                                    *url.URL
	client                                 *http.Client
	now                                    func() time.Time
	bucket, region, access, secret, prefix string
	pathStyle, redirect                    bool
}

func s3StorageDriver() builtinStorageDriver {
	d := storageDescriptor("s3", "S3 compatible", "object", "AWS S3, MinIO and S3-compatible object storage",
		StorageDriverField{Key: "endpoint", Label: "Endpoint", Type: "text", Required: true},
		StorageDriverField{Key: "region", Label: "Region", Type: "text", DefaultValue: "us-east-1"},
		StorageDriverField{Key: "bucket", Label: "Bucket", Type: "text", Required: true},
		StorageDriverField{Key: "accessKeyId", Label: "Access key ID", Type: "text", Required: true},
		StorageDriverField{Key: "secretAccessKey", Label: "Secret access key", Type: "password", Required: true, Secret: true},
		StorageDriverField{Key: "rootPrefix", Label: "Object prefix", Type: "text"},
		StorageDriverField{Key: "forcePathStyle", Label: "Path-style addressing", Type: "boolean", DefaultValue: true},
		StorageDriverField{Key: "transferMode", Label: "Download mode", Type: "select", DefaultValue: "proxy", Options: []storageFieldOption{{"proxy", "Proxy through Controller"}, {"redirect", "Presigned redirect"}}})
	d.Capabilities.DirectRedirect = true
	return builtinStorageDriver{descriptor: d, validate: func(c map[string]any) error {
		if _, err := storageEndpoint(setting(c, "endpoint", "")); err != nil {
			return err
		}
		if !safeID(setting(c, "bucket", "")) || !safeID(setting(c, "region", "us-east-1")) || !label(setting(c, "accessKeyId", ""), 512) || strings.ContainsAny(setting(c, "accessKeyId", ""), "/, ") {
			return invalid("S3 requires a valid bucket, region and access key ID.")
		}
		_, err := storagePath(setting(c, "rootPrefix", ""))
		return err
	}, open: func(s *storageStore, id string, c map[string]any) (StorageInstance, error) {
		u, err := storageEndpoint(setting(c, "endpoint", ""))
		if err != nil {
			return nil, err
		}
		style, ok := c["forcePathStyle"].(bool)
		return &s3Storage{url: u, client: s.http, now: s.now, bucket: setting(c, "bucket", ""), region: setting(c, "region", "us-east-1"), access: setting(c, "accessKeyId", ""), secret: setting(c, "secretAccessKey", ""), prefix: strings.Trim(setting(c, "rootPrefix", ""), "/"), pathStyle: !ok || style, redirect: setting(c, "transferMode", "proxy") == "redirect"}, nil
	}}
}

func s3Escape(value string) string {
	return strings.ReplaceAll(url.QueryEscape(value), "+", "%20")
}

func s3CanonicalQuery(query url.Values) string {
	keys := sortedKeys(query)
	var values []string
	for _, key := range keys {
		entries := slices.Clone(query[key])
		slices.SortFunc(entries, func(a, b string) int { return strings.Compare(s3Escape(a), s3Escape(b)) })
		for _, value := range entries {
			values = append(values, s3Escape(key)+"="+s3Escape(value))
		}
	}
	return strings.Join(values, "&")
}

func s3Hash(value []byte) string {
	hash := sha256.Sum256(value)
	return hex.EncodeToString(hash[:])
}

func s3HMAC(key []byte, value string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(value))
	return h.Sum(nil)
}

func (d *s3Storage) objectKey(p string) string {
	key := path.Join(d.prefix, relativeStoragePath(p))
	if key == "." {
		return ""
	}
	return key
}

func (d *s3Storage) urlFor(key string) url.URL {
	u := *d.url
	u.Path = strings.TrimSuffix(u.Path, "/")
	if d.pathStyle {
		u.Path += "/" + d.bucket
	} else {
		u.Host = d.bucket + "." + u.Host
	}
	if key != "" || u.Path == "" {
		u.Path += "/" + key
	}
	parts := strings.Split(u.Path, "/")
	for i := range parts {
		parts[i] = s3Escape(parts[i])
	}
	u.RawPath = strings.Join(parts, "/")
	return u
}

func (d *s3Storage) signature(method string, u url.URL, query url.Values, headers, signed, hash string, now time.Time) string {
	date := now.Format("20060102")
	scope := date + "/" + d.region + "/s3/aws4_request"
	canonical := method + "\n" + u.EscapedPath() + "\n" + s3CanonicalQuery(query) + "\n" + headers + "\n" + signed + "\n" + hash
	message := "AWS4-HMAC-SHA256\n" + now.Format("20060102T150405Z") + "\n" + scope + "\n" + s3Hash([]byte(canonical))
	key := s3HMAC([]byte("AWS4"+d.secret), date)
	key = s3HMAC(key, d.region)
	key = s3HMAC(key, "s3")
	key = s3HMAC(key, "aws4_request")
	return hex.EncodeToString(s3HMAC(key, message))
}

func (d *s3Storage) request(ctx context.Context, method, key string, q url.Values, headers http.Header, data []byte) (*http.Response, error) {
	u := d.urlFor(key)
	u.RawQuery = s3CanonicalQuery(q)
	if headers == nil {
		headers = make(http.Header)
	}
	payloadHash := s3Hash(data)
	now := d.now().UTC()
	stamp := now.Format("20060102T150405Z")
	headers.Set("X-Amz-Date", stamp)
	headers.Set("X-Amz-Content-Sha256", payloadHash)
	signed := "host;x-amz-content-sha256;x-amz-date"
	canonical := "host:" + u.Host + "\nx-amz-content-sha256:" + payloadHash + "\nx-amz-date:" + stamp + "\n"
	sig := d.signature(method, u, q, canonical, signed, payloadHash, now)
	headers.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+d.access+"/"+now.Format("20060102")+"/"+d.region+"/s3/aws4_request, SignedHeaders="+signed+", Signature="+sig)
	var body io.Reader
	if data != nil {
		body = bytes.NewReader(data)
	}
	resp, err := storageRequest(ctx, d.client, method, u.String(), body, headers)
	if err != nil {
		return nil, err
	}
	if err := successfulStorageResponse(resp); err != nil {
		return nil, err
	}
	return resp, nil
}

func (d *s3Storage) presigned(key string) string {
	u := d.urlFor(key)
	now := d.now().UTC()
	q := url.Values{"X-Amz-Algorithm": {"AWS4-HMAC-SHA256"}, "X-Amz-Credential": {d.access + "/" + now.Format("20060102") + "/" + d.region + "/s3/aws4_request"}, "X-Amz-Date": {now.Format("20060102T150405Z")}, "X-Amz-Expires": {"300"}, "X-Amz-SignedHeaders": {"host"},
		"response-content-type": {"application/octet-stream"}, "response-content-disposition": {"attachment"}}
	q.Set("X-Amz-Signature", d.signature("GET", u, q, "host:"+u.Host+"\n", "host", "UNSIGNED-PAYLOAD", now))
	u.RawQuery = s3CanonicalQuery(q)
	return u.String()
}

type s3Object struct {
	Key          string
	Size         int64
	ETag         string
	LastModified time.Time
}

type s3List struct {
	Contents              []s3Object
	CommonPrefixes        []struct{ Prefix string }
	IsTruncated           bool
	NextContinuationToken string
}

func (d *s3Storage) list(ctx context.Context, prefix, delimiter string, visit func(s3List) error) error {
	q := url.Values{"list-type": {"2"}, "prefix": {prefix}}
	if delimiter != "" {
		q.Set("delimiter", delimiter)
	}
	for {
		resp, err := d.request(ctx, "GET", "", q, nil, nil)
		if err != nil {
			return err
		}
		var page s3List
		err = xml.NewDecoder(resp.Body).Decode(&page)
		resp.Body.Close()
		if err != nil {
			return problem(502, "STORAGE_UPSTREAM_ERROR", "S3 returned an invalid object listing.")
		}
		if err := visit(page); err != nil {
			return err
		}
		if !page.IsTruncated {
			return nil
		}
		next := page.NextContinuationToken
		if next == "" || next == q.Get("continuation-token") {
			return problem(502, "STORAGE_UPSTREAM_ERROR", "S3 returned an invalid continuation token.")
		}
		q.Set("continuation-token", next)
	}
}

func s3DirPrefix(key string) string {
	if key == "" {
		return ""
	}
	return strings.TrimSuffix(key, "/") + "/"
}

func (d *s3Storage) Quota(ctx context.Context) (*StorageQuota, error) {
	q := url.Values{"list-type": {"2"}, "prefix": {s3DirPrefix(d.objectKey("/"))}, "max-keys": {"1"}}
	resp, err := d.request(ctx, "GET", "", q, nil, nil)
	if err != nil {
		return nil, err
	}
	resp.Body.Close()
	return &StorageQuota{}, nil
}

func s3Info(name string, h http.Header) RawEntryInfo {
	size, _ := strconv.ParseInt(h.Get("Content-Length"), 10, 64)
	if _, total, ok := strings.Cut(h.Get("Content-Range"), "/"); ok {
		if n, err := strconv.ParseInt(total, 10, 64); err == nil {
			size = n
		}
	}
	mtime, _ := http.ParseTime(h.Get("Last-Modified"))
	info := RawEntryInfo{Name: name, Size: size, ETag: h.Get("ETag")}
	if !mtime.IsZero() {
		info.ModTimeUnixMS = mtime.UnixMilli()
	}
	return info
}

func (d *s3Storage) Stat(ctx context.Context, p string) (RawEntryInfo, error) {
	if p == "/" || p == "" {
		return RawEntryInfo{Name: "/", IsDir: true}, nil
	}
	resp, err := d.request(ctx, "HEAD", d.objectKey(p), nil, nil, nil)
	if err == nil {
		resp.Body.Close()
		return s3Info(storageName(p), resp.Header), nil
	}
	if !storageNotFound(err) {
		return RawEntryInfo{}, err
	}
	resp, err = d.request(ctx, "GET", "", url.Values{"list-type": {"2"}, "prefix": {s3DirPrefix(d.objectKey(p))}, "max-keys": {"1"}}, nil, nil)
	if err != nil {
		return RawEntryInfo{}, err
	}
	defer resp.Body.Close()
	var page s3List
	if err := xml.NewDecoder(resp.Body).Decode(&page); err != nil {
		return RawEntryInfo{}, problem(502, "STORAGE_UPSTREAM_ERROR", "S3 returned an invalid object listing.")
	}
	if len(page.Contents) == 0 {
		return RawEntryInfo{}, missing()
	}
	return RawEntryInfo{Name: storageName(p), IsDir: true}, nil
}

func (d *s3Storage) ReadDir(ctx context.Context, p string) ([]RawEntryInfo, error) {
	prefix := s3DirPrefix(d.objectKey(p))
	out := []RawEntryInfo{}
	found := false
	err := d.list(ctx, prefix, "/", func(page s3List) error {
		for _, object := range page.Contents {
			found = true
			if name := strings.TrimPrefix(object.Key, prefix); name != "" && !strings.Contains(name, "/") {
				out = append(out, RawEntryInfo{Name: name, Size: object.Size, ModTimeUnixMS: object.LastModified.UnixMilli(), ETag: object.ETag})
			}
		}
		for _, dir := range page.CommonPrefixes {
			found = true
			out = append(out, RawEntryInfo{Name: path.Base(strings.TrimSuffix(dir.Prefix, "/")), IsDir: true})
		}
		return nil
	})
	if err == nil && !found && p != "" && p != "/" {
		err = missing()
	}
	return out, err
}

func (d *s3Storage) MkdirAll(ctx context.Context, p string) error {
	if p == "/" || p == "" {
		return nil
	}
	resp, err := d.request(ctx, "PUT", s3DirPrefix(d.objectKey(p)), nil, nil, []byte{})
	if err == nil {
		resp.Body.Close()
	}
	return err
}

func (d *s3Storage) deleteKey(ctx context.Context, key string) error {
	resp, err := d.request(ctx, "DELETE", key, nil, nil, nil)
	if err == nil {
		resp.Body.Close()
	}
	return err
}

func (d *s3Storage) Delete(ctx context.Context, p string, recursive bool) error {
	if p == "" || p == "/" {
		return invalid("Cannot delete a storage root.")
	}
	info, err := d.Stat(ctx, p)
	if err != nil {
		return err
	}
	key := d.objectKey(p)
	if !info.IsDir {
		return d.deleteKey(ctx, key)
	}
	prefix := s3DirPrefix(key)
	if !recursive {
		entries, err := d.ReadDir(ctx, p)
		if err != nil {
			return err
		}
		if len(entries) > 0 {
			return conflict("The directory is not empty.")
		}
		return d.deleteKey(ctx, prefix)
	}
	return d.list(ctx, prefix, "", func(page s3List) error {
		for _, object := range page.Contents {
			if !strings.HasPrefix(object.Key, prefix) {
				return problem(502, "STORAGE_UPSTREAM_ERROR", "S3 returned an object outside the requested prefix.")
			}
			if err := d.deleteKey(ctx, object.Key); err != nil {
				return err
			}
		}
		return nil
	})
}

func (d *s3Storage) Rename(ctx context.Context, from, to string) error {
	return copyStorageInstance(ctx, d, from, d, to, true, true)
}

func (d *s3Storage) OpenRange(ctx context.Context, p string, offset, length int64) (io.ReadCloser, RawEntryInfo, string, error) {
	key := d.objectKey(p)
	if d.redirect && storageRedirectAllowed(ctx) {
		info, err := d.Stat(ctx, p)
		if err != nil {
			return nil, info, "", err
		}
		return nil, info, d.presigned(key), nil
	}
	h := make(http.Header)
	if value := storageRangeHeader(offset, length); value != "" {
		h.Set("Range", value)
	}
	resp, err := d.request(ctx, "GET", key, nil, h, nil)
	if err != nil {
		return nil, RawEntryInfo{}, "", err
	}
	body, err := storageRangeBody(resp, offset, length)
	return body, s3Info(storageName(p), resp.Header), "", err
}

const s3PartBytes = 16 << 20

func (d *s3Storage) PutStream(ctx context.Context, p string, r io.Reader, overwrite bool) (RawEntryInfo, error) {
	key := d.objectKey(p)
	if !overwrite {
		if _, err := d.Stat(ctx, p); err == nil {
			return RawEntryInfo{}, conflict("The destination already exists.")
		} else if !storageNotFound(err) {
			return RawEntryInfo{}, err
		}
	}
	buf := make([]byte, s3PartBytes)
	reader := bufio.NewReader(storageContextReader{ctx, r})
	n, err := io.ReadFull(reader, buf)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return RawEntryInfo{}, err
	}
	_, more := reader.Peek(1)
	if more != nil && more != io.EOF {
		return RawEntryInfo{}, more
	}
	if more == io.EOF {
		h := make(http.Header)
		if !overwrite {
			h.Set("If-None-Match", "*")
		}
		resp, err := d.request(ctx, "PUT", key, nil, h, buf[:n])
		if err != nil {
			return RawEntryInfo{}, err
		}
		resp.Body.Close()
		return RawEntryInfo{Name: storageName(p), Size: int64(n), ETag: resp.Header.Get("ETag"), ModTimeUnixMS: d.now().UnixMilli()}, nil
	}
	return d.multipart(ctx, key, reader, buf, n, overwrite)
}

type s3Part struct {
	PartNumber int
	ETag       string
}

func (d *s3Storage) multipart(ctx context.Context, key string, r io.Reader, buf []byte, n int, overwrite bool) (RawEntryInfo, error) {
	resp, err := d.request(ctx, "POST", key, url.Values{"uploads": {""}}, nil, nil)
	if err != nil {
		return RawEntryInfo{}, err
	}
	var init struct {
		UploadID string `xml:"UploadId"`
	}
	err = xml.NewDecoder(resp.Body).Decode(&init)
	resp.Body.Close()
	if err != nil || init.UploadID == "" {
		return RawEntryInfo{}, problem(502, "STORAGE_UPSTREAM_ERROR", "S3 did not initialize multipart upload.")
	}
	q := url.Values{"uploadId": {init.UploadID}}
	completed := false
	defer func() {
		if !completed {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			defer cancel()
			resp, err := d.request(cleanup, "DELETE", key, q, nil, nil)
			if err == nil {
				resp.Body.Close()
			}
		}
	}()
	manifest := struct {
		XMLName xml.Name `xml:"CompleteMultipartUpload"`
		Parts   []s3Part `xml:"Part"`
	}{}
	var size int64
	for number := 1; n > 0; number++ {
		part := url.Values{"uploadId": {init.UploadID}, "partNumber": {strconv.Itoa(number)}}
		resp, err = d.request(ctx, "PUT", key, part, nil, buf[:n])
		if err != nil {
			return RawEntryInfo{}, err
		}
		resp.Body.Close()
		tag := resp.Header.Get("ETag")
		if tag == "" {
			return RawEntryInfo{}, problem(502, "STORAGE_UPSTREAM_ERROR", "S3 did not acknowledge an upload part.")
		}
		manifest.Parts = append(manifest.Parts, s3Part{number, tag})
		size += int64(n)
		n, err = io.ReadFull(r, buf)
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return RawEntryInfo{}, err
		}
	}
	body, err := xml.Marshal(manifest)
	if err != nil {
		return RawEntryInfo{}, err
	}
	headers := make(http.Header)
	if !overwrite {
		headers.Set("If-None-Match", "*")
	}
	resp, err = d.request(ctx, "POST", key, q, headers, body)
	if err != nil {
		return RawEntryInfo{}, err
	}
	defer resp.Body.Close()
	var result struct {
		XMLName xml.Name
		ETag    string
	}
	if err := xml.NewDecoder(resp.Body).Decode(&result); err != nil || result.XMLName.Local != "CompleteMultipartUploadResult" {
		return RawEntryInfo{}, problem(502, "STORAGE_UPSTREAM_ERROR", "S3 did not complete multipart upload.")
	}
	completed = true
	return RawEntryInfo{Name: storageName(key), Size: size, ETag: result.ETag, ModTimeUnixMS: d.now().UnixMilli()}, nil
}
