package api

import (
	"context"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/ai-builder/controller/internal/contract"
)

const ExpectedActorHeader = "X-AIBuilder-Expected-Actor"
const ActorIDHeader = "X-AIBuilder-Actor-Id"

type actorResponseHeaderKey struct{}

func SetActorHeader(r *http.Request, userID string) {
	if header, ok := r.Context().Value(actorResponseHeaderKey{}).(http.Header); ok {
		header.Set(ActorIDHeader, userID)
	}
}

type PathPolicy struct {
	Gateway bool
	Storage bool
	Stream  bool
}

type Transport struct {
	AllowedOrigin        func(*http.Request, string) bool
	Classify             func(*http.Request) PathPolicy
	AllowQueryCredential func(*http.Request) bool
}

func (s Transport) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		policy := s.Classify(r)
		if policy.Stream {
			controller := http.NewResponseController(w)
			_ = controller.SetReadDeadline(time.Time{})
			_ = controller.SetWriteDeadline(time.Time{})
		}
		if !policy.Stream && r.Header.Get("Upgrade") == "" && !strings.HasSuffix(r.URL.Path, "/events") && !strings.HasSuffix(r.URL.Path, "/stream") {
			w = &jsonResponseWriter{ResponseWriter: w, gzip: acceptsGzip(r.Header.Values("Accept-Encoding"))}
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		canonical := r.URL.Path
		if policy.Gateway {
			canonical = strings.TrimSuffix(canonical, "/")
		}
		if path.Clean(canonical) != canonical {
			WriteError(w, invalid("Use a canonical API path without duplicate separators or dot segments."))
			return
		}
		origin := r.Header.Get("Origin")
		if origin != "" {
			w.Header().Add("Vary", "Origin")
			if !s.AllowedOrigin(r, origin) {
				WriteError(w, problem(403, "ORIGIN_DENIED", "This browser origin is not allowed."))
				return
			}
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			if r.Method == http.MethodOptions && !policy.Gateway {
				method := r.Header.Get("Access-Control-Request-Method")
				settingsAPIRequest := r.URL.Path == "/api/v1/system-settings"
				if method != "GET" && method != "POST" && method != "PATCH" && method != "DELETE" && !(policy.Storage && (method == "PUT" || method == "HEAD")) && !(settingsAPIRequest && method == "PUT") {
					WriteError(w, problem(405, "METHOD_NOT_ALLOWED", "Only GET, POST, PATCH and DELETE are supported."))
					return
				}
				for _, h := range strings.Split(r.Header.Get("Access-Control-Request-Headers"), ",") {
					h = strings.ToLower(strings.TrimSpace(h))
					if policy.Storage && (h == "range" || h == "if-none-match" || h == "if-range") {
						continue
					}
					if h != "" && h != "authorization" && h != "content-type" && h != "idempotency-key" && h != "x-csrf-token" && h != "x-aibuilder-request" && h != "mcp-protocol-version" && h != "x-share-view-token" && h != "x-aibuilder-client" && h != "content-encoding" && h != "x-aibuilder-expected-actor" {
						WriteError(w, invalid("Unsupported browser request header."))
						return
					}
				}
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Idempotency-Key, X-CSRF-Token, X-AIBuilder-Request, MCP-Protocol-Version, X-Share-View-Token, X-AIBuilder-Client, Content-Encoding, "+ExpectedActorHeader)
				if settingsAPIRequest {
					w.Header().Set("Access-Control-Allow-Methods", "GET, PUT, OPTIONS")
				}
				if policy.Storage {
					w.Header().Set("Access-Control-Allow-Methods", "GET, HEAD, POST, PATCH, PUT, DELETE, OPTIONS")
					w.Header().Add("Access-Control-Allow-Headers", "Range, If-None-Match, If-Range")
				}
				w.Header().Set("Access-Control-Max-Age", "600")
				w.WriteHeader(http.StatusNoContent)
				return
			}
			exposed := ActorIDHeader
			if policy.Storage {
				exposed += ", ETag, Accept-Ranges, Content-Range, Content-Disposition"
			}
			w.Header().Set("Access-Control-Expose-Headers", exposed)
		}
		queryCredentials := strings.Contains(strings.ToLower(r.URL.RawQuery), "token")
		if policy.Storage || policy.Gateway {
			queryCredentials = false
			for key := range r.URL.Query() {
				if strings.Contains(strings.ToLower(key), "token") {
					queryCredentials = true
				}
			}
		}
		if queryCredentials && !s.AllowQueryCredential(r) {
			WriteError(w, invalid("Credentials must only be sent in Authorization headers."))
			return
		}
		// Only the actual Cookie authentication path publishes the actor; an
		// incidental cookie on a public or bearer route is not authentication.
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), actorResponseHeaderKey{}, w.Header())))
	})
}

func problem(status int, code contract.ErrorCode, message string) error {
	return contract.NewProblem(status, code, message)
}

func invalid(message string) error {
	return problem(400, "INVALID_ARGUMENT", message)
}
