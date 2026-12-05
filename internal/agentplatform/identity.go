package agentplatform

import (
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const sessionCookie = "ai_builder_session"
const secureSessionCookie = "__Host-ai_builder_session"
const passwordIterations = 600000

type actorKey struct{}
type principal struct {
	UserID, CookieToken string
	Legacy              bool
}
type authAttempt struct {
	Count int
	Until time.Time
}
type authRuntime struct {
	mu            sync.Mutex
	attempts      map[string]authAttempt
	slots         chan struct{}
	publicOrigin  string
	allowInsecure bool
}

func newAuthRuntime(cfg Config) (*authRuntime, error) {
	if cfg.PublicOrigin != "" {
		u, err := url.Parse(cfg.PublicOrigin)
		if err != nil || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || (u.Scheme != "https" && u.Scheme != "http") {
			return nil, errors.New("AI_BUILDER_PUBLIC_ORIGIN must be an exact http(s) origin")
		}
		if u.Scheme == "http" && !loopbackHost(u.Hostname()) && !cfg.AllowInsecureHTTP {
			return nil, errors.New("account cookies require HTTPS outside loopback; explicitly configure insecure HTTP only on a trusted private network")
		}
	}
	return &authRuntime{attempts: map[string]authAttempt{}, slots: make(chan struct{}, 4), publicOrigin: cfg.PublicOrigin, allowInsecure: cfg.AllowInsecureHTTP}, nil
}
func actor(r *http.Request) principal { p, _ := r.Context().Value(actorKey{}).(principal); return p }
func withActor(r *http.Request, p principal) {
	*r = *r.WithContext(context.WithValue(r.Context(), actorKey{}, p))
}
func legacyOwner(st *state) string {
	if st.BootstrapUserID != "" {
		return st.BootstrapUserID
	}
	return legacyOwnerID
}
func isSiteAdmin(st *state, userID string) bool {
	return userID != "" && userID == legacyOwner(st)
}
func loopbackHost(host string) bool {
	return strings.EqualFold(host, "localhost") || net.ParseIP(host) != nil && net.ParseIP(host).IsLoopback()
}
func (s *Server) allowedOrigin(r *http.Request, origin string) bool {
	if origin == "" {
		return false
	}
	if s.origins[origin] || s.auth.publicOrigin == origin {
		return true
	}
	if s.auth.publicOrigin != "" {
		return false
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return origin == scheme+"://"+r.Host
}
func (s *Server) browserRequest(r *http.Request, beforeLogin bool) error {
	if !s.allowedOrigin(r, r.Header.Get("Origin")) {
		return problem(403, "ORIGIN_DENIED", "This browser origin is not allowed.")
	}
	if strings.HasPrefix(r.Header.Get("Sec-Fetch-Site"), "cross-site") {
		return problem(403, "ORIGIN_DENIED", "Cross-site account requests are not supported.")
	}
	storageUpload := r.Method == http.MethodPut &&
		strings.HasPrefix(r.URL.Path, storageAPI+"/volumes/") && strings.HasSuffix(r.URL.Path, "/upload")
	if !storageUpload && !strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
		return problem(415, "UNSUPPORTED_MEDIA_TYPE", "Send a JSON request body.")
	}
	if beforeLogin && r.Header.Get("X-AIBuilder-Request") != "1" {
		return problem(403, "BROWSER_HEADER_REQUIRED", "Send X-AIBuilder-Request: 1 from the application.")
	}
	return nil
}
func (s *Server) cookieSecure(r *http.Request) (bool, error) {
	origin := s.auth.publicOrigin
	if origin == "" {
		origin = r.Header.Get("Origin")
	}
	if origin != "" {
		u, err := url.Parse(origin)
		if err != nil {
			return false, invalid("Invalid browser origin.")
		}
		if u.Scheme == "https" {
			return true, nil
		}
		if loopbackHost(u.Hostname()) || s.auth.allowInsecure {
			return false, nil
		}
		return false, problem(400, "HTTPS_REQUIRED", "Use HTTPS to sign in outside loopback.")
	}
	if r.TLS != nil {
		return true, nil
	}
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = r.Host
	}
	if loopbackHost(host) || s.auth.allowInsecure {
		return false, nil
	}
	return false, problem(400, "HTTPS_REQUIRED", "Use HTTPS to sign in outside loopback.")
}
func (s *Server) csrf(token string) string {
	h := hmac.New(sha256.New, []byte(s.adminHash))
	h.Write([]byte("account-csrf-v1:" + token))
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

const expectedActorHeader = "X-AIBuilder-Expected-Actor"
const actorIDHeader = "X-AIBuilder-Actor-Id"

type actorResponseHeaderKey struct{}

func (s *Server) authenticate(st *state, r *http.Request) (principal, error) {
	if auth := r.Header.Get("Authorization"); auth != "" {
		if !strings.HasPrefix(auth, "Bearer ") || len(auth) > 4096 || subtle.ConstantTimeCompare([]byte(digest([]byte(strings.TrimPrefix(auth, "Bearer ")))), []byte(s.adminHash)) != 1 {
			return principal{}, problem(401, "UNAUTHORIZED", "A valid account or owner credential is required.")
		}
		return principal{UserID: legacyOwner(st), Legacy: true}, nil
	}
	p, err := s.authenticateCookie(st, r)
	if err != nil {
		return principal{}, err
	}
	write := r.Method != "GET" && r.Method != "HEAD"
	if write {
		if err := s.browserRequest(r, false); err != nil {
			return principal{}, err
		}
	}
	expected := r.Header.Values(expectedActorHeader)
	mismatch := len(expected) != 0 && (len(expected) != 1 || expected[0] != p.UserID)
	// On an account switch the caller may also have the old account's CSRF
	// token. Report the actor mismatch first, but never authorize the write.
	if !mismatch && write && subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(s.csrf(p.CookieToken))) != 1 {
		return principal{}, problem(403, "CSRF_INVALID", "Refresh the application before retrying this action.")
	}
	if header, ok := r.Context().Value(actorResponseHeaderKey{}).(http.Header); ok {
		header.Set(actorIDHeader, p.UserID)
	}
	if mismatch {
		return principal{}, problem(409, "AUTH_ACTOR_MISMATCH", "The signed-in account has changed.")
	}
	return p, nil
}

func (s *Server) authenticateCookie(st *state, r *http.Request) (principal, error) {
	cookie, err := r.Cookie(secureSessionCookie)
	if err != nil {
		if r.TLS != nil || strings.HasPrefix(strings.ToLower(s.auth.publicOrigin), "https://") {
			return principal{}, problem(401, "UNAUTHORIZED", "Sign in to continue.")
		}
		cookie, err = r.Cookie(sessionCookie)
	}
	if err != nil || len(cookie.Value) < 32 || len(cookie.Value) > 256 {
		return principal{}, problem(401, "UNAUTHORIZED", "Sign in to continue.")
	}
	session, ok := st.AccountSessions[digest([]byte(cookie.Value))]
	if !ok || !s.now().Before(session.ExpiresAt) || st.Users[session.UserID] == nil {
		return principal{}, problem(401, "UNAUTHORIZED", "Your account session has expired; sign in again.")
	}
	return principal{UserID: session.UserID, CookieToken: cookie.Value}, nil
}
func normalizedEmail(value string) (string, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	parsed, err := mail.ParseAddress(value)
	if err != nil || parsed.Address != value || parsed.Name != "" || len(value) > 254 {
		return "", invalid("Enter a valid email address.")
	}
	return value, nil
}
func passwordValid(password string) bool {
	return utf8.ValidString(password) && utf8.RuneCountInString(password) >= 15 && utf8.RuneCountInString(password) <= 128 && len(password) <= 1024
}
func validateAvatar(value string) error {
	if value == "" {
		return nil
	}
	prefix, encoded, ok := strings.Cut(value, ",")
	var mime string
	switch prefix {
	case "data:image/png;base64":
		mime = "image/png"
	case "data:image/jpeg;base64":
		mime = "image/jpeg"
	case "data:image/webp;base64":
		mime = "image/webp"
	default:
		return invalid("Avatar must be a PNG, JPEG or WebP base64 data URL.")
	}
	// DecodeString ignores CR/LF; reject them to disallow all whitespace.
	if !ok || strings.ContainsAny(encoded, "\r\n") {
		return invalid("Avatar must contain valid base64 without whitespace.")
	}
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return invalid("Avatar must contain valid base64 without whitespace.")
	}
	if len(decoded) == 0 || len(decoded) > 128*1024 {
		return invalid("Avatar image must be non-empty and at most 128 KiB.")
	}
	if http.DetectContentType(decoded) != mime {
		return invalid("Avatar image bytes must match the declared PNG, JPEG or WebP type.")
	}
	return nil
}
func hashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := pbkdf2.Key(sha256.New, password, salt, passwordIterations, 32)
	if err != nil {
		return "", err
	}
	return "pbkdf2-sha256$v1$" + strconv.Itoa(passwordIterations) + "$" + base64.RawStdEncoding.EncodeToString(salt) + "$" + base64.RawStdEncoding.EncodeToString(key), nil
}
func validPasswordHash(value string) bool {
	parts := strings.Split(value, "$")
	if len(parts) != 5 || parts[0] != "pbkdf2-sha256" || parts[1] != "v1" {
		return false
	}
	iterations, err := strconv.Atoi(parts[2])
	if err != nil || iterations < passwordIterations || iterations > 1200000 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || len(salt) != 16 {
		return false
	}
	key, err := base64.RawStdEncoding.DecodeString(parts[4])
	return err == nil && len(key) == 32
}
func verifyPassword(value, password string) bool {
	if !validPasswordHash(value) {
		return false
	}
	parts := strings.Split(value, "$")
	n, _ := strconv.Atoi(parts[2])
	salt, _ := base64.RawStdEncoding.DecodeString(parts[3])
	expected, _ := base64.RawStdEncoding.DecodeString(parts[4])
	actual, err := pbkdf2.Key(sha256.New, password, salt, n, 32)
	return err == nil && subtle.ConstantTimeCompare(expected, actual) == 1
}
func (s *Server) authBudget(r *http.Request, email string) (func(), error) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	keys := []string{"ip:" + host, "email:" + email}
	s.auth.mu.Lock()
	now := s.now()
	for key, a := range s.auth.attempts {
		if !now.Before(a.Until) {
			delete(s.auth.attempts, key)
		}
	}
	if len(s.auth.attempts) > 4096 {
		s.auth.mu.Unlock()
		return nil, problem(429, "AUTH_RATE_LIMIT", "Too many authentication attempts; try again later.")
	}
	for _, key := range keys {
		a := s.auth.attempts[key]
		if a.Count >= 20 && now.Before(a.Until) {
			s.auth.mu.Unlock()
			return nil, problem(429, "AUTH_RATE_LIMIT", "Too many authentication attempts; try again later.")
		}
	}
	for _, key := range keys {
		a := s.auth.attempts[key]
		if a.Until.IsZero() {
			a.Until = now.Add(15 * time.Minute)
		}
		a.Count++
		s.auth.attempts[key] = a
	}
	s.auth.mu.Unlock()
	select {
	case s.auth.slots <- struct{}{}:
		return func() { <-s.auth.slots }, nil
	default:
		return nil, problem(429, "AUTH_BUSY", "Authentication is busy; retry shortly.")
	}
}
func (s *Server) persistIdentity(next state) error {
	data, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if len(data) > maxStateBytes {
		return errStateLimit
	}
	return s.store.save(next, data)
}
func (s *Server) setAccountCookie(w http.ResponseWriter, r *http.Request, token string, expires time.Time) error {
	secure, err := s.cookieSecure(r)
	if err != nil {
		return err
	}
	name := sessionCookie
	if secure {
		name = secureSessionCookie
	}
	http.SetCookie(w, &http.Cookie{Name: name, Value: token, Path: "/", HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode, Expires: expires, MaxAge: int(expires.Sub(s.now()).Seconds())})
	return nil
}
func userByEmail(st *state, email string) *userRecord {
	for _, u := range st.Users {
		if u.User.Email == email {
			return u
		}
	}
	return nil
}
func (s *Server) authResponse(st *state, user User, token string) any {
	user.IsSiteAdmin = isSiteAdmin(st, user.ID)
	return map[string]any{"user": user, "csrfToken": s.csrf(token)}
}
func (s *Server) issueAccountSession(st *state, userID string) (string, time.Time, error) {
	for key, session := range st.AccountSessions {
		if !s.now().Before(session.ExpiresAt) {
			delete(st.AccountSessions, key)
		}
	}
	if len(st.AccountSessions) >= 10000 {
		return "", time.Time{}, errStateLimit
	}
	token, err := newID("account_")
	if err != nil {
		return "", time.Time{}, err
	}
	expires := s.now().UTC().Add(12 * time.Hour)
	st.AccountSessions[digest([]byte(token))] = accountSession{UserID: userID, ExpiresAt: expires}
	return token, expires, nil
}
func (s *Server) authRoutes() {
	s.mux.HandleFunc("POST /api/v1/auth/avatar", s.updateAvatar)
	s.mux.HandleFunc("GET /api/v1/auth/status", func(w http.ResponseWriter, r *http.Request) {
		s.store.mu.Lock()
		defer s.store.mu.Unlock()
		writeJSON(w, 200, map[string]any{"setupRequired": s.store.state.BootstrapUserID == "", "registration": "invitation", "loginMethods": []string{"password"}})
	})
	s.mux.HandleFunc("GET /api/v1/auth/me", func(w http.ResponseWriter, r *http.Request) {
		s.store.mu.Lock()
		defer s.store.mu.Unlock()
		p, err := s.authenticate(&s.store.state, r)
		if err != nil {
			writeError(w, err)
			return
		}
		u := s.store.state.Users[p.UserID]
		if u == nil || p.CookieToken == "" {
			writeError(w, problem(401, "ACCOUNT_REQUIRED", "Sign in with your account."))
			return
		}
		writeJSON(w, 200, s.authResponse(&s.store.state, u.User, p.CookieToken))
	})
	for _, mode := range []string{"bootstrap", "login", "register"} {
		s.mux.HandleFunc("POST /api/v1/auth/"+mode, func(w http.ResponseWriter, r *http.Request) { s.accountEntry(w, r, mode) })
	}
	s.mux.HandleFunc("POST /api/v1/auth/logout", func(w http.ResponseWriter, r *http.Request) {
		if err := s.browserRequest(r, false); err != nil {
			writeError(w, err)
			return
		}
		s.store.mu.Lock()
		defer s.store.mu.Unlock()
		p, err := s.authenticate(&s.store.state, r)
		if err != nil {
			writeError(w, err)
			return
		}
		if p.CookieToken == "" {
			writeError(w, invalid("A browser account session is required."))
			return
		}
		next, err := cloneState(s.store.state)
		if err == nil {
			delete(next.AccountSessions, digest([]byte(p.CookieToken)))
			err = s.persistIdentity(next)
		}
		if err != nil {
			writeError(w, err)
			return
		}
		secure, _ := s.cookieSecure(r)
		name := sessionCookie
		if secure {
			name = secureSessionCookie
		}
		http.SetCookie(w, &http.Cookie{Name: name, Path: "/", Value: "", MaxAge: -1, HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode})
		writeJSON(w, 200, map[string]bool{"ok": true})
	})
	s.mux.HandleFunc("POST /api/v1/invitations/preview", func(w http.ResponseWriter, r *http.Request) {
		if err := s.browserRequest(r, true); err != nil {
			writeError(w, err)
			return
		}
		var input struct {
			InviteToken string `json:"inviteToken"`
		}
		if err := decodeAuthBody(w, r, &input); err != nil {
			writeError(w, err)
			return
		}
		s.store.mu.Lock()
		defer s.store.mu.Unlock()
		inv, err := s.invitationByToken(&s.store.state, input.InviteToken)
		if err != nil {
			writeError(w, err)
			return
		}
		p := s.store.state.Projects[inv.Invitation.ProjectID]
		i := inv.Invitation
		writeJSON(w, 200, map[string]any{"project": map[string]string{"id": p.Project.ID, "name": p.Project.Name}, "role": i.Role, "email": i.Email, "expiresAt": i.ExpiresAt, "permanent": i.Permanent, "maxUses": i.MaxUses, "unlimitedUses": i.UnlimitedUses, "usedCount": i.UsedCount})
	})
}
func (s *Server) updateAvatar(w http.ResponseWriter, r *http.Request) {
	if err := s.browserRequest(r, false); err != nil {
		writeError(w, err)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
	defer r.Body.Close()
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeError(w, problem(413, "BODY_TOO_LARGE", "Avatar request body exceeds 256 KiB."))
		} else {
			writeError(w, invalid("Unable to read avatar request JSON."))
		}
		return
	}
	var input struct {
		Avatar *string `json:"avatar"`
	}
	if err := strictDecode(raw, &input); err != nil || input.Avatar == nil {
		writeError(w, invalid("Send one JSON object with an avatar string."))
		return
	}
	if err := validateAvatar(*input.Avatar); err != nil {
		writeError(w, err)
		return
	}
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	p, err := s.authenticate(&s.store.state, r)
	if err != nil {
		writeError(w, err)
		return
	}
	if p.Legacy || p.CookieToken == "" || s.store.state.Users[p.UserID] == nil {
		writeError(w, problem(403, "ACCOUNT_REQUIRED", "Sign in with your account."))
		return
	}
	next, err := cloneState(s.store.state)
	if err == nil {
		next.Users[p.UserID].User.Avatar = *input.Avatar
		err = s.persistIdentity(next)
	}
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, 200, s.authResponse(&next, next.Users[p.UserID].User, p.CookieToken))
}
func decodeAuthBody(w http.ResponseWriter, r *http.Request, target any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	defer r.Body.Close()
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil {
		return invalid("Invalid account request JSON.")
	}
	var extra any
	if dec.Decode(&extra) != io.EOF {
		return invalid("Send exactly one JSON object.")
	}
	return nil
}
