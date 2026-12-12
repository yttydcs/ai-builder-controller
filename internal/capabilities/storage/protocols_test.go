package storage

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func CheckStorageHTTP(t *testing.T, w *httptest.ResponseRecorder, status int, contains string) {
	t.Helper()
	if w.Code != status || !strings.Contains(w.Body.String(), contains) {
		t.Fatalf("expected %d / %q, got %d / %s", status, contains, w.Code, w.Body.String())
	}
}
