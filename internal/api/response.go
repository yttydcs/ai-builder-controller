package api

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/ai-builder/controller/internal/contract"
)

type jsonResponseWriter struct {
	http.ResponseWriter
	gzip bool
}

func (w *jsonResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *jsonResponseWriter) Flush() { _ = w.FlushError() }

func (w *jsonResponseWriter) FlushError() error {
	return http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *jsonResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return http.NewResponseController(w.ResponseWriter).Hijack()
}

func acceptsGzip(values []string) bool {
	for _, value := range values {
		for _, encoding := range strings.Split(value, ",") {
			name, params, _ := strings.Cut(encoding, ";")
			if !strings.EqualFold(strings.TrimSpace(name), "gzip") {
				continue
			}
			if params == "" {
				return true
			}
			key, value, _ := strings.Cut(strings.TrimSpace(params), "=")
			quality, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
			return strings.EqualFold(strings.TrimSpace(key), "q") && err == nil && quality > 0 && quality <= 1
		}
	}
	return false
}

var jsonGzipWriters = sync.Pool{New: func() any {
	w, _ := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed)
	return w
}}

func WriteJSON(w http.ResponseWriter, status int, value any) {
	data, err := json.Marshal(value)
	if err != nil {
		WriteError(w, err)
		return
	}
	header := w.Header()
	if header.Get("Content-Type") == "" {
		header.Set("Content-Type", "application/json; charset=utf-8")
	}
	mediaType, _, _ := strings.Cut(header.Get("Content-Type"), ";")
	if response, ok := w.(*jsonResponseWriter); ok && len(data) >= 1024 && mediaType == "application/json" && header.Get("Content-Encoding") == "" {
		header.Add("Vary", "Accept-Encoding")
		if response.gzip {
			header.Set("Content-Encoding", "gzip")
			header.Del("Content-Length")
			w.WriteHeader(status)
			zw := jsonGzipWriters.Get().(*gzip.Writer)
			zw.Reset(w)
			_, _ = zw.Write(data)
			_ = zw.Close()
			zw.Reset(io.Discard)
			jsonGzipWriters.Put(zw)
			return
		}
	}
	w.WriteHeader(status)
	_, _ = w.Write(data)
}
func WriteError(w http.ResponseWriter, err error) {
	problem := &contract.Problem{Status: 500, Code: "INTERNAL_ERROR", Message: "The controller could not complete the request; check its local diagnostics."}
	var declared *contract.Problem
	if errors.As(err, &declared) {
		problem = declared
	}
	failure := map[string]any{"code": problem.Code, "message": problem.Message}
	for k, v := range problem.Details {
		failure[k] = v
	}
	WriteJSON(w, problem.Status, map[string]any{"error": failure})
}

// ReleaseBeforeWrite releases a snapshot lock before response I/O can block.
func ReleaseBeforeWrite(w http.ResponseWriter, release func()) http.ResponseWriter {
	return &releaseWriter{ResponseWriter: w, release: sync.OnceFunc(release)}
}

type releaseWriter struct {
	http.ResponseWriter
	release func()
}

func (w *releaseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *releaseWriter) WriteHeader(status int) {
	w.release()
	w.ResponseWriter.WriteHeader(status)
}

func (w *releaseWriter) Write(value []byte) (int, error) {
	w.release()
	return w.ResponseWriter.Write(value)
}
