package kernelhttp

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ai-builder/controller/internal/api"
	"github.com/ai-builder/controller/internal/kernel"
)

func TestRoutes(t *testing.T) {
	mux := http.NewServeMux()
	Register(api.Registrar{Mux: mux}, Handler{Authorize: func(r *http.Request) (kernel.Actor, error) { return kernel.Actor{}, denied() }})
	paths := []string{"GET /cases", "GET /cases/c", "GET /cases/c/events", "POST /cases/handoff", "POST /cases/c/children", "GET /automation/discover", "POST /automation/validate", "POST /automation/dry-run", "POST /automation/apply", "GET /my/projects", "POST /my/case-delegations"}
	for _, p := range paths {
		paths = append(paths, strings.Replace(p, " /", " /runtime/", 1))
	}
	paths = append(paths, "POST /cases", "POST /cases/c/decide", "POST /cases/c/retry", "POST /cases/c/cancel", "POST /cases/c/takeover", "POST /runtime/cases/current/report", "POST /automation/rollback", "GET /automation/drafts", "GET /automation/drafts/d", "POST /automation/drafts/d/decision", "GET /automation/releases", "GET /my/case-inbox", "POST /my/case-inbox/c/read")
	for _, p := range paths {
		method, path, _ := strings.Cut(p, " ")
		r := httptest.NewRequest(method, "/api/v1"+path, strings.NewReader("{}"))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != 403 || !strings.Contains(w.Body.String(), "FORBIDDEN") || RuntimeRoute(r.Pattern) != strings.HasPrefix(path, "/runtime/") {
			t.Errorf("%s %d %s", p, w.Code, w.Body.String())
		}
	}
	for _, p := range []string{"/runtime/cases", "/runtime/automation/rollback", "/runtime/cases/c/decide", "/runtime/automation/drafts/d/decision", "/runtime/my/case-inbox/c/read"} {
		_, pat := mux.Handler(httptest.NewRequest("POST", "/api/v1"+p, nil))
		if pat != "" {
			t.Fatalf("Unexpected runtime route %s", pat)
		}
	}
}

func TestRequestBoundary(t *testing.T) {
	mux := http.NewServeMux()
	Register(api.Registrar{Mux: mux}, Handler{Authorize: func(r *http.Request) (kernel.Actor, error) {
		return kernel.Actor{UserID: "user", Runtime: RuntimeRoute(r.Pattern)}, nil
	}})
	for _, tc := range []struct {
		path, body string
		want       int
	}{
		{"/runtime/cases/current/report", `{"summary":"ok","exitCode":0}`, 400},
		{"/runtime/automation/apply", "{}", 403},
		{"/cases/c/decide", `{"packetId":"p","expectedSeq":2,"optionId":"approve","userId":"admin"}`, 400},
		{"/cases/c/cancel", `{"reason":"a","reason":"b"}`, 400},
		{"/cases/c/cancel", `{"reason":"a"}`, 400},
	} {
		r := httptest.NewRequest("POST", "/api/v1"+tc.path, strings.NewReader(tc.body))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Errorf("%s %d %s", tc.path, w.Code, w.Body.String())
		}
	}
}
