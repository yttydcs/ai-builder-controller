package storagehttp

import (
	"context"
	"encoding/json"
	"github.com/ai-builder/controller/internal/api"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/ai-builder/controller/internal/capabilities/storage"
)

func (s *Handler) Management(w http.ResponseWriter, r *http.Request) {
	resource, rest, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, Prefix+"/"), "/")
	id := r.PathValue("id")
	action := ""
	if id != "" {
		_, action, _ = strings.Cut(rest, "/")
	}
	write := storageMutationMethod(r.Method)
	s.control.Lock()
	release := sync.OnceFunc(s.control.Unlock)
	defer release()
	w = api.ReleaseBeforeWrite(w, release)
	st := s.control.View()
	a, err := s.control.Access(r, write, action == "delete")
	if err == nil {
		err = s.storage.Reconcile(st)
	}
	if err != nil {
		release()
		writeError(w, err)
		return
	}

	// The volume and file deletion API share a URI. A path field
	// distinguishes a file deletion from a management deletion.
	if resource == "volumes" && action == "delete" {
		var in struct {
			Path      json.RawMessage `json:"path"`
			Recursive *bool           `json:"recursive"`
		}
		if err := ReadJSON(w, r, &in); err != nil {
			release()
			writeError(w, err)
			return
		}
		if in.Path != nil || in.Recursive != nil {
			v, err := s.storage.AuthorizeVolume(st, a, id, true)
			release()
			var candidate string
			if err == nil {
				var name string
				if json.Unmarshal(in.Path, &name) != nil || name == "" {
					err = invalid("A file deletion requires a storage path.")
				} else {
					candidate, err = storage.Path(name)
				}
				if err == nil {
					err = s.storage.Delete(r.Context(), v, candidate, in.Recursive != nil && *in.Recursive)
				}
				if err == nil {
					err = s.storage.MoveDAVProperties(v.ID, candidate, "", "")
				}
			}
			if err != nil {
				writeError(w, err)
			} else {
				if a.SessionID != "" {
					s.control.Activity(a.SessionID, v, candidate, "deleted", storage.StorageEntry{})
				}
				writeJSON(w, 200, map[string]bool{"ok": true})
			}
			return
		}
	}
	if (a.Runtime) && resource != "volumes" {
		release()
		writeError(w, problem(403, "RUNTIME_SCOPE_DENIED", "Runtime credentials only allow file access within their scope."))
		return
	}
	if write && (a.Runtime) {
		release()
		writeError(w, problem(403, "RUNTIME_SCOPE_DENIED", "Runtime credentials cannot manage storage."))
		return
	}
	if !write {
		if resource != "drivers" && resource != "volumes" {
			if err := a.Authorize("", false); err != nil {
				release()
				writeError(w, err)
				return
			}
		}
		scope := storage.StorageScope(r.URL.Query().Get("scope"))
		if scope != "" && scope != storage.StorageGlobal && scope != storage.StoragePersonal {
			release()
			writeError(w, invalid("Storage scope must be personal or global."))
			return
		}
		if resource == "drivers" {
			release()
			drivers := s.storage.DriverDescriptors()
			writeJSON(w, 200, map[string]any{"drivers": drivers})
			return
		}
		view := s.storage.Overview(st, a, scope, s.origin)
		release()
		var result any
		switch resource {
		case "overview":
			result = view
		case "devices":
			result = map[string]any{"devices": view.Devices}
		case "policies":
			result = map[string]any{"policies": view.Policies}
		case "implementations":
			result = map[string]any{"implementations": view.Implementations}
		case "volumes":
			result = map[string]any{"volumes": view.Volumes}
		case "mirrors":
			result = map[string]any{"mirrors": view.Mirrors}
		}
		writeJSON(w, 200, result)
		return
	}
	if resource == "oauth" {
		release()
		s.storageGoogleOAuth(w, r)
		return
	}
	if action == "test" || action == "sync" {
		own, policy := s.storage.ConfigurationTarget(action, id)
		allowed := own.ID != "" && storage.OwnerVisible(st, a.UserID, own.Scope, own.OwnerID) && a.Authorize("", true) == nil
		release()
		if !allowed {
			writeError(w, missing())
			return
		}
		if action == "test" {
			s.storageTestDevice(w, r, id)
			return
		}
		s.storage.RequestReplicaRepair(id)
		writeJSON(w, 202, map[string]any{"policy": s.storage.StoragePolicyView(policy), "ok": true})
		return
	}
	defer release()
	if err := a.Authorize("", true); err != nil {
		writeError(w, err)
		return
	}
	var raw map[string]json.RawMessage
	if !(resource == "volumes" && action == "delete") {
		if err := ReadJSON(w, r, &raw); err != nil {
			writeError(w, err)
			return
		}
	}
	out, status, err := s.storage.Manage(st, a.UserID, resource, id, action, raw)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, status, out)
}

func (s *Handler) storageTestDevice(w http.ResponseWriter, r *http.Request, id string) {
	device, ok, err := s.storage.CheckDevice(r.Context(), id)
	if err != nil {
		writeError(w, err)
		return
	}
	out := map[string]any{"device": device, "ok": ok}
	if !ok {
		out["error"] = "Could not connect to the storage device. Check its settings and availability."
	}
	writeJSON(w, 200, out)
}

func (s *Handler) storageGoogleOAuth(w http.ResponseWriter, r *http.Request) {
	var input struct {
		ClientID     string `json:"clientId"`
		ClientSecret string `json:"clientSecret"`
		RedirectURI  string `json:"redirectUri"`
		Code         string `json:"code"`
	}
	if err := ReadJSON(w, r, &input); err != nil {
		writeError(w, err)
		return
	}
	uri, err := url.Parse(input.RedirectURI)
	if !label(input.ClientID, 512) || err != nil || uri.Hostname() == "" || uri.User != nil || uri.Fragment != "" || (uri.Scheme != "https" && !(uri.Scheme == "http" && loopbackHost(uri.Hostname()))) {
		writeError(w, invalid("Google OAuth requires a client ID and an HTTPS or loopback redirect URI."))
		return
	}
	if path.Base(r.URL.Path) == "authorize-url" {
		q := url.Values{"client_id": {input.ClientID}, "redirect_uri": {input.RedirectURI}, "scope": {"https://www.googleapis.com/auth/drive"}, "access_type": {"offline"}, "prompt": {"consent"}, "response_type": {"code"}}
		writeJSON(w, 200, map[string]string{"url": "https://accounts.google.com/o/oauth2/v2/auth?" + q.Encode()})
		return
	}
	if !label(input.Code, 4096) {
		writeError(w, invalid("Google OAuth authorization code is required."))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	token, err := s.storage.ExchangeGoogleCode(ctx, url.Values{"client_id": {input.ClientID}, "client_secret": {input.ClientSecret}, "code": {input.Code}, "redirect_uri": {input.RedirectURI}, "grant_type": {"authorization_code"}})
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"refreshToken": token.RefreshToken, "accessToken": token.AccessToken, "expiresIn": token.ExpiresIn})
}
