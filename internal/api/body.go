package api

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
)

type BodyPolicy struct {
	Limit           int64
	RequireJSON     bool
	SkipContentType bool
	AllowGzip       bool
	EmptyObject     bool
	LimitMessage    string
	ReadError       string
}

func ReadJSON(w http.ResponseWriter, r *http.Request, policy BodyPolicy) ([]byte, error) {
	contentType := r.Header.Get("Content-Type")
	if !policy.SkipContentType && (contentType != "" || policy.RequireJSON) {
		media, _, err := mime.ParseMediaType(contentType)
		if err != nil || media != "application/json" {
			return nil, problem(415, "UNSUPPORTED_MEDIA_TYPE", "Send a JSON request body.")
		}
	}
	large := func() error {
		return problem(413, "BODY_TOO_LARGE", policy.LimitMessage)
	}
	readError := func(err error) error {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return large()
		}
		return invalid(policy.ReadError)
	}
	var reader io.Reader = http.MaxBytesReader(w, r.Body, policy.Limit)
	if policy.AllowGzip {
		if r.ContentLength > policy.Limit {
			return nil, large()
		}
		encoding := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Encoding")))
		if len(r.Header.Values("Content-Encoding")) > 1 || encoding != "" && encoding != "identity" && encoding != "gzip" {
			return nil, problem(415, "UNSUPPORTED_CONTENT_ENCODING", "Use identity or gzip content encoding.")
		}
		if encoding == "gzip" {
			gz, err := gzip.NewReader(reader)
			if err != nil {
				return nil, readError(err)
			}
			defer gz.Close()
			reader = io.LimitReader(gz, policy.Limit+1)
		}
	}
	raw, err := io.ReadAll(reader)
	if err != nil {
		return nil, readError(err)
	}
	if int64(len(raw)) > policy.Limit {
		return nil, large()
	}
	if len(raw) == 0 && policy.EmptyObject {
		raw = []byte("{}")
	}
	return raw, nil
}

func DecodeJSON(data []byte, target any) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return errors.New("a JSON object is required")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return errors.New("exactly one JSON value is required")
	}
	return nil
}

var AutomationJSON = BodyPolicy{
	Limit: 1 << 20, EmptyObject: true, LimitMessage: "Request body exceeds 1 MiB.", ReadError: "Unable to read the JSON request body.",
}
