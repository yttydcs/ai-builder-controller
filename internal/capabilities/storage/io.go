package storage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ai-builder/controller/internal/contract"
)

type StorageQuota struct {
	TotalBytes uint64 `json:"totalBytes,omitempty"`
	FreeBytes  uint64 `json:"freeBytes,omitempty"`
	UsedBytes  uint64 `json:"usedBytes,omitempty"`
}

type RawEntryInfo struct {
	Name          string `json:"name"`
	IsDir         bool   `json:"isDir"`
	Size          int64  `json:"size"`
	ModTimeUnixMS int64  `json:"mtimeUnixMs"`
	ETag          string `json:"etag,omitempty"`
	SHA256        string `json:"sha256,omitempty"`
}

type Instance interface {
	Quota(context.Context) (*StorageQuota, error)
	Stat(context.Context, string) (RawEntryInfo, error)
	ReadDir(context.Context, string) ([]RawEntryInfo, error)
	MkdirAll(context.Context, string) error
	Delete(context.Context, string, bool) error
	Rename(context.Context, string, string) error
	OpenRange(context.Context, string, int64, int64) (io.ReadCloser, RawEntryInfo, string, error)
	PutStream(context.Context, string, io.Reader, bool) (RawEntryInfo, error)
}

func Endpoint(value string) (*url.URL, error) {
	u, err := url.Parse(value)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, invalid("Storage endpoint must be an HTTP or HTTPS URL without credentials, query or fragment.")
	}
	return u, nil
}

func Path(value string) (string, error) {
	if value == "" {
		return "/", nil
	}
	if !utf8.ValidString(value) || utf8.RuneCountInString(value) > 4096 || strings.ContainsFunc(value, unicode.IsControl) || strings.ContainsAny(value, `\:`) {
		return "", invalid("Invalid storage path.")
	}
	for _, part := range strings.Split(strings.Trim(value, "/"), "/") {
		if part == ".." || part == "." || (part == "" && strings.Trim(value, "/") != "") {
			return "", invalid("Storage paths cannot contain empty or dot segments.")
		}
		if strings.HasPrefix(strings.ToLower(part), ".aib-tmp-") || strings.HasPrefix(strings.ToLower(part), ".aib-stage-") {
			return "", invalid("This storage path uses a reserved temporary file name.")
		}
	}
	return "/" + strings.Trim(value, "/"), nil
}

func Within(parent, candidate string) bool {
	return parent == "/" || candidate == parent || strings.HasPrefix(candidate, parent+"/")
}

func RelativePath(p string) string { return strings.TrimPrefix(p, "/") }

func RangeHeader(offset, length int64) string {
	if length < 0 {
		if offset == 0 {
			return ""
		}
		return fmt.Sprintf("bytes=%d-", offset)
	}
	return fmt.Sprintf("bytes=%d-%d", offset, offset+length-1)
}

func UpstreamError(status int) error {
	switch status {
	case http.StatusNotFound:
		return missing()
	case http.StatusConflict, http.StatusPreconditionFailed:
		return conflict("The storage destination changed or already exists.")
	case http.StatusRequestedRangeNotSatisfiable:
		return problem(status, "INVALID_RANGE", "The range is outside the file.")
	default:
		return problem(502, "STORAGE_UPSTREAM_ERROR", fmt.Sprintf("Storage upstream returned HTTP %d.", status))
	}
}

func Request(ctx context.Context, client *http.Client, method, target string, body io.Reader, headers http.Header) (*http.Response, error) {
	r, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return nil, problem(502, "STORAGE_UPSTREAM_ERROR", "Could not build storage upstream request.")
	}
	for key, values := range headers {
		r.Header[key] = values
	}
	if length := r.Header.Get("Content-Length"); length != "" {
		r.ContentLength, _ = strconv.ParseInt(length, 10, 64)
	}
	resp, err := client.Do(r)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, problem(502, "STORAGE_UPSTREAM_ERROR", "Could not reach the storage upstream.")
	}
	return resp, nil
}

func CheckResponse(resp *http.Response) error {
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	resp.Body.Close()
	return UpstreamError(resp.StatusCode)
}

func IsNotFound(err error) bool {
	var api *contract.Problem
	return errors.As(err, &api) && api.Status == http.StatusNotFound
}

func EntryName(p string) string {
	if p == "" || p == "/" {
		return "/"
	}
	return path.Base(p)
}

type storageLimitedReadCloser struct {
	io.Reader
	io.Closer
}

func RangeBody(resp *http.Response, offset, length int64) (io.ReadCloser, error) {
	if resp.StatusCode == http.StatusOK && offset > 0 {
		if _, err := io.CopyN(io.Discard, resp.Body, offset); err != nil {
			resp.Body.Close()
			return nil, err
		}
	}
	if length >= 0 {
		return storageLimitedReadCloser{Reader: io.LimitReader(resp.Body, length), Closer: resp.Body}, nil
	}
	return resp.Body, nil
}

func PublicEntryName(name string) bool {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\:") || strings.HasPrefix(name, ".aib-tmp-") || strings.HasPrefix(name, ".aib-stage-") {
		return false
	}
	_, err := Path(name)
	return err == nil
}

func Copy(ctx context.Context, source Instance, from string, target Instance, to string, overwrite, remove bool) error {
	info, err := source.Stat(ctx, from)
	if err != nil {
		return err
	}
	if info.IsDir {
		children, err := source.ReadDir(ctx, from)
		if err != nil {
			return err
		}
		if err := target.MkdirAll(ctx, to); err != nil {
			return err
		}
		for _, child := range children {
			if !PublicEntryName(child.Name) {
				continue
			}
			if err := Copy(ctx, source, path.Join(from, child.Name), target, path.Join(to, child.Name), overwrite, false); err != nil {
				return err
			}
		}
	} else {
		rc, _, redirect, err := source.OpenRange(ctx, from, 0, -1)
		if err != nil {
			return err
		}
		if rc == nil || redirect != "" {
			return errors.New("internal storage copy requires a streaming source")
		}
		_, writeErr := target.PutStream(ctx, to, rc, overwrite)
		if err := errors.Join(writeErr, rc.Close()); err != nil {
			return err
		}
	}
	if remove {
		return source.Delete(ctx, from, true)
	}
	return nil
}

type redirectKey struct{}

func WithRedirect(ctx context.Context) context.Context {
	return context.WithValue(ctx, redirectKey{}, true)
}

func redirectAllowed(ctx context.Context) bool {
	allowed, _ := ctx.Value(redirectKey{}).(bool)
	return allowed
}

func problem(status int, code contract.ErrorCode, message string) error {
	return contract.NewProblem(status, code, message)
}

func invalid(message string) error  { return problem(400, "INVALID_ARGUMENT", message) }
func conflict(message string) error { return problem(409, "STATE_CONFLICT", message) }
func missing() error                { return problem(404, "NOT_FOUND", "The requested resource does not exist.") }

func setting(c map[string]any, key, fallback string) string {
	if value, ok := c[key].(string); ok && value != "" {
		return value
	}
	return fallback
}
