package controlhttp

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/ai-builder/controller/internal/api"
	"github.com/ai-builder/controller/internal/capabilities/knowledge"
	"github.com/ai-builder/controller/internal/control/identity"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
)

const accountCookie = "ai_builder_session"
const secureCookie = "__Host-ai_builder_session"

type browserSecurity struct {
	origins       map[string]bool
	publicOrigin  string
	allowInsecure bool
	adminHash     string
}

func (h *Handler) AllowsOrigin(r *http.Request, value string) bool {
	if value == "" {
		return false
	}
	if _, err := exactOrigin(value); err != nil {
		return false
	}
	if h.security.origins[value] || value == h.security.publicOrigin {
		return true
	}
	if h.security.publicOrigin != "" {
		return false
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return value == scheme+"://"+r.Host
}

func (s browserSecurity) cookie(r *http.Request) string {
	cookie, err := r.Cookie(secureCookie)
	if err != nil {
		if r.TLS != nil || strings.HasPrefix(s.publicOrigin, "https://") {
			return ""
		}
		cookie, err = r.Cookie(accountCookie)
	}
	if err != nil || len(cookie.Value) < 24 || len(cookie.Value) > 256 {
		return ""
	}
	return cookie.Value
}

func (s browserSecurity) secure(r *http.Request) (bool, error) {
	origin := s.publicOrigin
	if origin == "" {
		origin = r.Header.Get("Origin")
	}
	if origin == "" && r.TLS != nil {
		return true, nil
	}
	if origin == "" {
		origin = "http://" + r.Host
	}
	u, err := exactOrigin(origin)
	if err != nil {
		return false, err
	}
	if u.Scheme == "https" {
		return true, nil
	}
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") || net.ParseIP(host).IsLoopback() || s.allowInsecure {
		return false, nil
	}
	return false, problem(400, "HTTPS_REQUIRED", "Use HTTPS to sign in outside loopback.")
}

func (s browserSecurity) csrf(token string) string {
	h := hmac.New(sha256.New, []byte(s.adminHash))
	h.Write([]byte("account-csrf-v1:" + token))
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

func bearer(r *http.Request) string {
	values := r.Header.Values("Authorization")
	if len(values) != 1 || len(values[0]) > 4096 {
		return ""
	}
	value, _ := strings.CutPrefix(values[0], "Bearer ")
	if value == values[0] {
		return ""
	}
	return value
}

func (h *Handler) BrowserRequest(r *http.Request, requireHeader, skipJSON bool) error {
	return api.CheckBrowser(r, h.AllowsOrigin, requireHeader, skipJSON)
}

func (h *Handler) PAT(r *http.Request, a Actor) (identity.PAT, error) {
	return h.Control.Identity.Token(r.Context(), a.Principal, a.Module, h.now())
}

func (h *Handler) Actor(r *http.Request, module string) (Actor, error) {
	if r.Header.Get("Authorization") != "" {
		token := bearer(r)
		if module == "" || !strings.HasPrefix(token, "amem_") {
			return Actor{}, problem(401, "UNAUTHORIZED", "A current account or scoped personal access token is required.")
		}
		p, err := h.Control.Identity.Authenticate(r.Context(), token, module, h.now())
		if err != nil {
			return Actor{}, err
		}
		user, err := h.Control.Identity.User(r.Context(), p.UserID)
		return Actor{Principal: p, Module: module, Token: token, PAT: true, SiteAdmin: user.IsSiteAdmin}, err
	}
	token := h.security.cookie(r)
	p, err := h.Control.Identity.Authenticate(r.Context(), token, "", h.now())
	if err != nil {
		return Actor{}, err
	}
	user, err := h.Control.Identity.User(r.Context(), p.UserID)
	if err != nil {
		return Actor{}, err
	}
	return h.browserActor(r, Actor{Principal: p, Token: token, SiteAdmin: user.IsSiteAdmin})
}

func (h *Handler) browserActor(r *http.Request, a Actor) (Actor, error) {
	write := r.Method != http.MethodGet && r.Method != http.MethodHead
	if write {
		content := strings.ToLower(r.Header.Get("Content-Type"))
		raw := strings.HasPrefix(content, "multipart/form-data;") || strings.HasPrefix(r.URL.Path, "/api/v1/storage/") && r.Method == http.MethodPut
		if err := h.BrowserRequest(r, false, raw || r.Method == http.MethodDelete && r.ContentLength == 0); err != nil {
			return Actor{}, err
		}
	}
	expected := r.Header.Values(api.ExpectedActorHeader)
	if len(expected) > 0 && (len(expected) != 1 || expected[0] != a.Principal.UserID) {
		api.SetActorHeader(r, a.Principal.UserID)
		return Actor{}, problem(409, "AUTH_ACTOR_MISMATCH", "The signed-in account has changed.")
	}
	if write {
		if err := api.CheckCSRF(r, h.security.csrf(a.Token)); err != nil {
			return Actor{}, err
		}
	}
	api.SetActorHeader(r, a.Principal.UserID)
	return a, nil
}

type authInput struct {
	Email       string `json:"email"`
	Name        string `json:"name"`
	Password    string `json:"password"`
	InviteToken string `json:"inviteToken"`
}

func (h *Handler) registerAuth(r api.Registrar) {
	r.HandleHTTP("GET /api/v1/auth/status", func(w http.ResponseWriter, req *http.Request) {
		id, err := h.Control.Identity.BootstrapUserID(req.Context())
		respond(w, 200, map[string]any{"setupRequired": id == "", "registration": "invitation", "loginMethods": []string{"password"}}, err)
	})
	for _, mode := range []string{"login", "register", "bootstrap"} {
		r.Handle("POST /api/v1/auth/"+mode, controlJSON, func(w http.ResponseWriter, req *http.Request, raw []byte) { h.signIn(w, req, mode, raw) })
	}
	r.HandleHTTP("GET /api/v1/auth/me", func(w http.ResponseWriter, req *http.Request) {
		a, err := h.Actor(req, "")
		if err != nil {
			api.WriteError(w, err)
			return
		}
		user, err := h.Control.Identity.User(req.Context(), a.Principal.UserID)
		respond(w, 200, h.authResponse(user, a.Token), err)
	})
	r.HandleHTTP("POST /api/v1/auth/logout", func(w http.ResponseWriter, req *http.Request) {
		a, err := h.Actor(req, "")
		if err != nil {
			api.WriteError(w, err)
			return
		}
		secure, err := h.security.secure(req)
		if err == nil {
			err = h.Control.RevokeBrowser(req.Context(), a.Principal)
		}
		if err != nil {
			api.WriteError(w, err)
			return
		}
		setCookie(w, secure, "", time.Time{}, -1)
		api.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
	r.Handle("POST /api/v1/invitations/preview", controlJSON, func(w http.ResponseWriter, req *http.Request, raw []byte) {
		if err := h.BrowserRequest(req, true, false); err != nil {
			api.WriteError(w, err)
			return
		}
		var in struct {
			InviteToken string `json:"inviteToken"`
		}
		if err := decode(raw, &in); err != nil {
			api.WriteError(w, err)
			return
		}
		v, err := h.Control.Identity.PreviewInvitation(req.Context(), in.InviteToken, h.now())
		respond(w, 200, v, err)
	})
	h.account(r, "POST /api/v1/auth/avatar", Account, true, func(req *http.Request, a Actor, raw []byte) (int, any, error) {
		var in struct {
			Avatar *string `json:"avatar"`
		}
		if len(raw) > 256<<10 {
			return 0, nil, problem(413, "BODY_TOO_LARGE", "Avatar request body exceeds 256 KiB.")
		}
		if err := decode(raw, &in); err != nil {
			return 0, nil, err
		}
		if in.Avatar == nil {
			return 0, nil, invalid("Send an avatar string.")
		}
		if err := validateAvatar(*in.Avatar); err != nil {
			return 0, nil, err
		}
		user, err := h.Control.Identity.SetAvatar(req.Context(), a.Principal, *in.Avatar, h.now())
		return 200, h.authResponse(user, a.Token), err
	})
	for _, prefix := range []string{"/api/v1/account/tokens", "/api/v1/memory/tokens"} {
		if h.knowledgeDisabled && prefix == "/api/v1/memory/tokens" {
			disabled := func(w http.ResponseWriter, _ *http.Request) { api.WriteError(w, unavailable()) }
			r.HandleHTTP("GET "+prefix, disabled)
			r.HandleHTTP("POST "+prefix, disabled)
			r.HandleHTTP("POST "+prefix+"/{id}/revoke", disabled)
			continue
		}
		h.account(r, "GET "+prefix, Account, false, h.listTokens)
		h.account(r, "POST "+prefix, Account, true, h.issueToken)
		h.account(r, "POST "+prefix+"/{id}/revoke", Account, true, h.revokeToken)
	}
}

func (h *Handler) signIn(w http.ResponseWriter, r *http.Request, mode string, raw []byte) {
	if err := h.BrowserRequest(r, true, false); err != nil {
		api.WriteError(w, err)
		return
	}
	secure, err := h.security.secure(r)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	var in authInput
	if err := decode(raw, &in); err != nil {
		api.WriteError(w, err)
		return
	}
	if mode == "bootstrap" && subtle.ConstantTimeCompare([]byte(digest([]byte(bearer(r)))), []byte(h.security.adminHash)) != 1 {
		api.WriteError(w, problem(401, "BOOTSTRAP_PROOF_REQUIRED", "The owner credential is required to initialize this installation."))
		return
	}
	release, err := h.budget.acquire(r, in.Email, h.now())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	defer release()
	ids := h.Control.Identity
	stamp := h.now()
	expires := stamp.Add(12 * time.Hour)
	var user identity.User
	var token string
	if mode == "login" {
		user, token, err = ids.Login(r.Context(), in.Email, in.Password, stamp, expires)
	} else {
		err = pgutil.WithTransaction(r.Context(), h.mutation.Pool, func(ctx context.Context, _ pgx.Tx) error {
			account := identity.AccountInput{Email: in.Email, Name: in.Name, Password: in.Password}
			if mode == "bootstrap" {
				user, err = ids.Bootstrap(ctx, account, stamp)
			} else {
				user, err = ids.Register(ctx, account, in.InviteToken, stamp)
			}
			if err != nil {
				return err
			}
			token, err = ids.IssueBrowser(ctx, user.ID, expires)
			return err
		})
	}
	if err != nil {
		api.WriteError(w, err)
		return
	}
	setCookie(w, secure, token, expires, int(expires.Sub(stamp).Seconds()))
	api.SetActorHeader(r, user.ID)
	respond(w, 200, h.authResponse(user, token), nil)
}

func setCookie(w http.ResponseWriter, secure bool, value string, expires time.Time, maxAge int) {
	name := accountCookie
	if secure {
		name = secureCookie
	}
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", Expires: expires, MaxAge: maxAge, Secure: secure, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}

func (h *Handler) authResponse(u identity.User, token string) any {
	return map[string]any{"user": u, "csrfToken": h.security.csrf(token)}
}
func (h *Handler) listTokens(r *http.Request, a Actor, _ []byte) (int, any, error) {
	values, err := h.Control.Identity.ListPATs(r.Context(), a.Principal, h.now())
	return 200, map[string]any{"tokens": values, "limits": knowledge.DefaultLimits()}, err
}
func (h *Handler) issueToken(r *http.Request, a Actor, raw []byte) (int, any, error) {
	var input identity.PAT
	if err := decode(raw, &input); err != nil {
		return 0, nil, err
	}
	if len(input.Scopes) == 0 && strings.HasPrefix(r.URL.Path, "/api/v1/memory/") {
		input.Scopes = []string{"memory"}
	}
	value, secret, err := h.Control.Identity.IssuePAT(r.Context(), a.Principal, input, h.now())
	return 201, map[string]any{"token": value, "secret": secret}, err
}
func (h *Handler) revokeToken(r *http.Request, a Actor, _ []byte) (int, any, error) {
	value, err := h.Control.Identity.RevokePAT(r.Context(), a.Principal, r.PathValue("id"), h.now())
	return 200, map[string]any{"token": value}, err
}

type loginAttempt struct {
	count   int
	expires time.Time
}
type loginBudget struct {
	mu       sync.Mutex
	attempts map[string]loginAttempt
	work     chan struct{}
}

func newLoginBudget() *loginBudget {
	return &loginBudget{attempts: map[string]loginAttempt{}, work: make(chan struct{}, 4)}
}
func (b *loginBudget) acquire(r *http.Request, email string, now time.Time) (func(), error) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	keys := []string{"ip:" + host, "email:" + strings.ToLower(strings.TrimSpace(email))}
	denied := problem(429, "AUTH_RATE_LIMITED", "Too many sign-in attempts. Try again later.")
	b.mu.Lock()
	for key, v := range b.attempts {
		if !v.expires.After(now) {
			delete(b.attempts, key)
		}
	}
	if len(b.attempts) >= 10000 || b.attempts[keys[0]].count >= 48 || b.attempts[keys[1]].count >= 12 {
		b.mu.Unlock()
		return nil, denied
	}
	for _, key := range keys {
		v := b.attempts[key]
		if v.count == 0 {
			v.expires = now.Add(time.Minute)
		}
		v.count++
		b.attempts[key] = v
	}
	b.mu.Unlock()
	select {
	case b.work <- struct{}{}:
		return func() { <-b.work }, nil
	default:
		return nil, denied
	}
}

func validateAvatar(value string) error {
	if value == "" {
		return nil
	}
	prefix, encoded, ok := strings.Cut(value, ",")
	mime, known := strings.CutPrefix(prefix, "data:")
	mime, valid := strings.CutSuffix(mime, ";base64")
	if !ok || !known || !valid || mime != "image/png" && mime != "image/jpeg" && mime != "image/webp" {
		return invalid("Avatar must be a PNG, JPEG or WebP base64 data URL.")
	}
	if strings.ContainsAny(encoded, "\r\n") {
		return invalid("Avatar base64 must not contain whitespace.")
	}
	content, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(content) == 0 || len(content) > 128<<10 || http.DetectContentType(content) != mime {
		return invalid("Avatar must contain a matching image of at most 128 KiB.")
	}
	return nil
}
