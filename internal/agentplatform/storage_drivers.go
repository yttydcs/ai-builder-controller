package agentplatform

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
)

type StorageDriverField struct {
	Key          string               `json:"key"`
	Label        string               `json:"label"`
	Type         string               `json:"type"`
	Required     bool                 `json:"required,omitempty"`
	DefaultValue any                  `json:"defaultValue,omitempty"`
	Placeholder  string               `json:"placeholder,omitempty"`
	HelpText     string               `json:"helpText,omitempty"`
	Secret       bool                 `json:"secret,omitempty"`
	AdminOnly    bool                 `json:"adminOnly,omitempty"`
	Options      []storageFieldOption `json:"options,omitempty"`
}

type storageFieldOption struct {
	Value string `json:"value"`
	Label string `json:"label"`
}

type StorageDriverCapabilities struct {
	NativeDir      bool   `json:"nativeDir"`
	RangeRead      bool   `json:"rangeRead"`
	StreamingWrite bool   `json:"streamingWrite"`
	DirectRedirect bool   `json:"directRedirect"`
	QuotaReport    bool   `json:"quotaReport"`
	OAuthProvider  string `json:"oauthProvider,omitempty"`
}

type StorageDriverDescriptor struct {
	ID           string                    `json:"id"`
	Name         string                    `json:"name"`
	Category     string                    `json:"category"`
	Description  string                    `json:"description"`
	AdminOnly    bool                      `json:"adminOnly,omitempty"`
	Capabilities StorageDriverCapabilities `json:"capabilities"`
	Fields       []StorageDriverField      `json:"fields"`
	SetupGuide   []string                  `json:"setupGuide,omitempty"`
}

type StorageDriver interface {
	Descriptor() StorageDriverDescriptor
	ValidateConfig(map[string]any) error
	OpenInstance(*storageStore, string, map[string]any) (StorageInstance, error)
}

type StorageInstance interface {
	Quota(context.Context) (*StorageQuota, error)
	Stat(context.Context, string) (RawEntryInfo, error)
	ReadDir(context.Context, string) ([]RawEntryInfo, error)
	MkdirAll(context.Context, string) error
	Delete(context.Context, string, bool) error
	Rename(context.Context, string, string) error
	OpenRange(context.Context, string, int64, int64) (io.ReadCloser, RawEntryInfo, string, error)
	PutStream(context.Context, string, io.Reader, bool) (RawEntryInfo, error)
}

type builtinStorageDriver struct {
	descriptor StorageDriverDescriptor
	validate   func(map[string]any) error
	open       func(*storageStore, string, map[string]any) (StorageInstance, error)
}

func (d builtinStorageDriver) Descriptor() StorageDriverDescriptor { return d.descriptor }

func (d builtinStorageDriver) ValidateConfig(config map[string]any) error {
	fields := make(map[string]StorageDriverField, len(d.descriptor.Fields))
	for _, field := range d.descriptor.Fields {
		fields[field.Key] = field
		if field.Required && (config[field.Key] == nil || config[field.Key] == "") {
			return invalid("Storage driver requires " + field.Key + ".")
		}
	}
	for key, value := range config {
		field, ok := fields[key]
		if !ok {
			return invalid("Unknown storage driver field.")
		}
		switch field.Type {
		case "boolean":
			if _, ok := value.(bool); ok {
				continue
			}
		case "number":
			if _, ok := value.(float64); ok {
				continue
			}
		default:
			if text, ok := value.(string); ok && bounded(text, 64<<10) {
				if field.Type != "select" {
					continue
				}
				for _, option := range field.Options {
					if text == option.Value {
						goto nextField
					}
				}
			}
		}
		return invalid("Invalid storage driver field " + key + ".")
	nextField:
	}
	if d.validate != nil {
		return d.validate(config)
	}
	return nil
}

func (d builtinStorageDriver) OpenInstance(s *storageStore, id string, config map[string]any) (StorageInstance, error) {
	return d.open(s, id, config)
}

func storageDrivers() map[string]StorageDriver {
	drivers := map[string]StorageDriver{}
	for _, driver := range []builtinStorageDriver{localStorageDriver(), nodeStorageDriver(), s3StorageDriver(), googleStorageDriver(), webdavStorageDriver()} {
		drivers[driver.descriptor.ID] = driver
	}
	return drivers
}

func storageDescriptor(id, name, category, description string, fields ...StorageDriverField) StorageDriverDescriptor {
	return StorageDriverDescriptor{ID: id, Name: name, Category: category, Description: description,
		Fields: fields, Capabilities: StorageDriverCapabilities{NativeDir: true, RangeRead: true, StreamingWrite: true}}
}

func setting(c map[string]any, key, fallback string) string {
	if value, ok := c[key].(string); ok && value != "" {
		return value
	}
	return fallback
}

func storageEndpoint(value string) (*url.URL, error) {
	u, err := url.Parse(value)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, invalid("Storage endpoint must be an HTTP or HTTPS URL without credentials, query or fragment.")
	}
	return u, nil
}

func storagePath(value string) (string, error) {
	if value == "" {
		return "/", nil
	}
	if !bounded(value, 4096) || strings.ContainsFunc(value, unicode.IsControl) || strings.ContainsAny(value, `\:`) {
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

func storageWithin(parent, candidate string) bool {
	return parent == "/" || candidate == parent || strings.HasPrefix(candidate, parent+"/")
}

func relativeStoragePath(p string) string { return strings.TrimPrefix(p, "/") }

func storageRangeHeader(offset, length int64) string {
	if length < 0 {
		if offset == 0 {
			return ""
		}
		return fmt.Sprintf("bytes=%d-", offset)
	}
	return fmt.Sprintf("bytes=%d-%d", offset, offset+length-1)
}

func storageUpstreamError(status int) error {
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

func storageRequest(ctx context.Context, client *http.Client, method, target string, body io.Reader, headers http.Header) (*http.Response, error) {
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

func successfulStorageResponse(resp *http.Response) error {
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	resp.Body.Close()
	return storageUpstreamError(resp.StatusCode)
}

func storageNotFound(err error) bool {
	var api *apiError
	return errors.As(err, &api) && api.status == http.StatusNotFound
}

func storageName(p string) string {
	if p == "" || p == "/" {
		return "/"
	}
	return path.Base(p)
}

type storageLimitedReadCloser struct {
	io.Reader
	io.Closer
}

func storageRangeBody(resp *http.Response, offset, length int64) (io.ReadCloser, error) {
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
