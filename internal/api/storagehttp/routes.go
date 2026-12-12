package storagehttp

import (
	"net/http"
	"strings"

	"github.com/ai-builder/controller/internal/api"
	"golang.org/x/net/webdav"
)

const Prefix = "/api/v1/storage"

type Routes struct {
	Management http.HandlerFunc
	Explorer   http.HandlerFunc
	NodeRelay  http.HandlerFunc
	Transfer   http.HandlerFunc
	WebDAV     func(http.ResponseWriter, *http.Request, webdav.LockSystem)
	Mirror     http.HandlerFunc
}

func Register(r api.Registrar, handlers Routes) {
	for _, pattern := range []string{"GET /drivers", "GET /overview", "GET /devices", "POST /devices", "POST /devices/{id}", "POST /devices/{id}/delete", "POST /devices/{id}/test",
		"GET /policies", "POST /policies", "POST /policies/{id}", "POST /policies/{id}/delete", "POST /policies/{id}/sync",
		"GET /implementations", "POST /implementations", "POST /implementations/{id}", "POST /implementations/{id}/delete",
		"GET /volumes", "POST /volumes", "POST /volumes/{id}", "POST /volumes/{id}/delete",
		"GET /mirrors", "POST /mirrors", "POST /mirrors/{id}", "POST /mirrors/{id}/delete",
		"POST /oauth/google/authorize-url", "POST /oauth/google/exchange"} {
		method, resource, _ := strings.Cut(pattern, " ")
		r.HandleHTTP(method+" "+Prefix+resource, handlers.Management)
	}
	for _, pattern := range []string{"GET /entries", "POST /mkdir", "PUT /upload", "GET /content", "GET /text", "PUT /text", "POST /move", "POST /register-skill"} {
		method, action, _ := strings.Cut(pattern, " ")
		r.HandleHTTP(method+" "+Prefix+"/volumes/{id}"+action, handlers.Explorer)
	}
	r.HandleHTTP("GET /api/v1/machines/{id}/storage-relay", handlers.NodeRelay)
	r.HandleHTTP("POST /api/v1/node/storage-transfers/{transferId}", handlers.Transfer)
	r.HandleHTTP("GET /api/v1/node/storage-transfers/{transferId}", handlers.Transfer)
	r.HandleHTTP("POST /api/v1/node/storage-transfers/{transferId}/complete", handlers.Transfer)
	locks := webdav.NewMemLS()
	r.HandleHTTP("/dav", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/dav/", http.StatusPermanentRedirect)
	})
	r.HandleHTTP("/dav/", func(w http.ResponseWriter, r *http.Request) { handlers.WebDAV(w, r, locks) })
	r.HandleHTTP("GET /mirrors", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/mirrors/", http.StatusPermanentRedirect)
	})
	r.HandleHTTP("GET /mirrors/", handlers.Mirror)
}

func PathPolicy(r *http.Request) api.PathPolicy {
	path := r.URL.Path
	gateway := strings.HasPrefix(path, "/dav/") || strings.HasPrefix(path, "/mirrors/")
	storage := strings.HasPrefix(path, Prefix+"/")
	return api.PathPolicy{
		Gateway: gateway,
		Storage: storage,
		Stream: gateway || strings.HasPrefix(path, "/api/v1/node/storage-transfers/") ||
			storage && (strings.HasSuffix(path, "/upload") || strings.HasSuffix(path, "/content")),
	}
}

func OwnsPath(r *http.Request) bool {
	path := r.URL.Path
	policy := PathPolicy(r)
	return policy.Storage || policy.Gateway || path == "/dav" || path == "/mirrors" ||
		strings.HasPrefix(path, "/api/v1/node/storage-transfers/") || strings.HasSuffix(path, "/storage-relay")
}
