// Package admin implements the OIDC-protected management plane: login,
// server-side sessions, RBAC checks, CSRF protection, the policy API and a
// small console. Every admin action is written to the audit log.
package admin

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hassan200503/viaduct/internal/audit"
	"github.com/hassan200503/viaduct/internal/config"
	"github.com/hassan200503/viaduct/internal/policy"
	"github.com/hassan200503/viaduct/internal/rbac"
)

const (
	sessionCookieName = "viaduct_admin_session"
	stateCookieName   = "viaduct_admin_state"
	stateTTL          = 10 * time.Minute
	maxSessionCount   = 10000
	maxPolicyBody     = 2 << 20
	maxPolicyCheckReq = 16 << 10
)

// Principal is an authenticated administrator.
type Principal struct {
	Subject string   `json:"subject"`
	Email   string   `json:"email,omitempty"`
	Name    string   `json:"name,omitempty"`
	Roles   []string `json:"roles"`
}

// session is stored under the SHA-256 hash of its random cookie token, never
// the raw token. That keeps the in-memory map and an optional on-disk session
// store from holding a directly usable bearer credential.
type session struct {
	ID string `json:"id_hash"`
	Principal
	CSRF    string    `json:"csrf"`
	Expires time.Time `json:"expires"`
}

const sessionStoreVersion = 1

var errSessionLimit = errors.New("admin: session limit reached")

type sessionStoreFile struct {
	Version  int        `json:"version"`
	Sessions []*session `json:"sessions"`
}

func sessionKey(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

type pendingLogin struct {
	Nonce    string
	Verifier string
	Next     string
	Expires  time.Time
}

// Server is the admin HTTP handler and session store.
type Server struct {
	cfg    *config.AdminConfig
	engine *policy.Engine
	audit  *audit.Logger
	log    *slog.Logger
	oidc   *oidcProvider
	ttl    time.Duration
	secure bool
	now    func() time.Time

	mu       sync.Mutex
	sessions map[string]*session
	pending  map[string]*pendingLogin

	policyMu        sync.Mutex
	breakGlassMu    sync.Mutex
	loginLimiter    *failureLimiter
	breakGlassLimit *failureLimiter
}

// New prepares the admin server. The policy engine and audit log are shared
// with the relay. Config validation normally runs in config.LoadRelay; New
// re-checks the essential OIDC fields so direct callers fail closed.
func New(cfg *config.AdminConfig, engine *policy.Engine, auditLog *audit.Logger, logger *slog.Logger) (*Server, error) {
	if cfg == nil {
		return nil, errors.New("admin: nil config")
	}
	if engine == nil {
		return nil, errors.New("admin: policy engine is required")
	}
	if logger == nil {
		logger = slog.Default()
	}
	if strings.TrimSpace(cfg.OIDC.Issuer) == "" || strings.TrimSpace(cfg.OIDC.ClientID) == "" || strings.TrimSpace(cfg.OIDC.RedirectURL) == "" {
		return nil, errors.New("admin: oidc issuer, client_id and redirect_url are required")
	}
	ttl := time.Duration(cfg.SessionTTLSeconds) * time.Second
	if ttl <= 0 {
		ttl = 8 * time.Hour
	}
	s := &Server{
		cfg:             cfg,
		engine:          engine,
		audit:           auditLog,
		log:             logger,
		oidc:            newOIDCProvider(cfg.OIDC),
		ttl:             ttl,
		secure:          cfg.TLSCert != "",
		now:             time.Now,
		sessions:        make(map[string]*session),
		pending:         make(map[string]*pendingLogin),
		loginLimiter:    newFailureLimiter(20, 5*time.Minute),
		breakGlassLimit: newFailureLimiter(5, 5*time.Minute),
	}
	if err := validateBreakGlassStartup(s.cfg.BreakGlassFile); err != nil {
		return nil, err
	}
	if err := s.loadSessions(); err != nil {
		return nil, err
	}
	return s, nil
}

// loadSessions loads durable admin sessions when admin.session_store is set.
// Invalid or truncated stores fail startup instead of silently changing who
// is signed in. Expired entries are dropped and the pruned store is written
// back so an idle deployment does not retain dead sessions on disk.
func (s *Server) loadSessions() error {
	store := strings.TrimSpace(s.cfg.SessionStore)
	if store == "" {
		return nil
	}
	data, err := os.ReadFile(store)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("admin: read session store: %w", err)
	}
	var sf sessionStoreFile
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&sf); err != nil {
		return fmt.Errorf("admin: decode session store: %w", err)
	}
	if err := ensureJSONEOF(dec); err != nil {
		return fmt.Errorf("admin: decode session store: %w", err)
	}
	if sf.Version != sessionStoreVersion {
		return fmt.Errorf("admin: unsupported session store version %d", sf.Version)
	}
	if len(sf.Sessions) > maxSessionCount {
		return fmt.Errorf("admin: session store has %d sessions, max %d", len(sf.Sessions), maxSessionCount)
	}
	now := s.now()
	pruned := false
	for _, sess := range sf.Sessions {
		if sess == nil || len(sess.ID) != 64 || sess.Subject == "" || sess.CSRF == "" || len(sess.Roles) == 0 {
			return errors.New("admin: session store has an invalid session")
		}
		if _, err := hex.DecodeString(sess.ID); err != nil {
			return errors.New("admin: session store has an invalid session id hash")
		}
		for _, role := range sess.Roles {
			if !rbac.ValidRole(role) {
				return fmt.Errorf("admin: session store has unknown role %q", role)
			}
		}
		if !sess.Expires.After(now) {
			pruned = true
			continue
		}
		if _, dup := s.sessions[sess.ID]; dup {
			return errors.New("admin: session store has a duplicate session")
		}
		s.sessions[sess.ID] = sess
	}
	if pruned {
		s.mu.Lock()
		err := s.saveSessionsLocked()
		s.mu.Unlock()
		if err != nil {
			return err
		}
	}
	return nil
}

// saveSessionsLocked atomically replaces the durable session store. Callers
// must hold s.mu. The file is 0600 and its directory 0700 because it holds
// active session hashes, CSRF tokens and roles.
func (s *Server) saveSessionsLocked() error {
	store := strings.TrimSpace(s.cfg.SessionStore)
	if store == "" {
		return nil
	}
	dir := filepath.Dir(store)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("admin: create session store directory: %w", err)
	}
	sf := sessionStoreFile{Version: sessionStoreVersion, Sessions: make([]*session, 0, len(s.sessions))}
	for _, sess := range s.sessions {
		cp := *sess
		cp.Roles = append([]string(nil), sess.Roles...)
		sf.Sessions = append(sf.Sessions, &cp)
	}
	data, err := json.Marshal(sf)
	if err != nil {
		return fmt.Errorf("admin: encode session store: %w", err)
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(dir, ".admin-sessions-*.tmp")
	if err != nil {
		return fmt.Errorf("admin: create session store temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return fmt.Errorf("admin: chmod session store: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("admin: write session store: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("admin: sync session store: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("admin: close session store: %w", err)
	}
	if err := os.Rename(tmpName, store); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("admin: replace session store: %w", err)
	}
	return nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	isPage := path == "/admin/" || strings.HasPrefix(path, "/admin/assets/")
	s.setSecurityHeaders(w, isPage)
	switch path {
	case "/":
		http.Redirect(w, r, "/admin/", http.StatusFound)
	case "/admin":
		http.Redirect(w, r, "/admin/", http.StatusFound)
	case "/admin/":
		if r.Method != http.MethodGet {
			methodNotAllowed(w, http.MethodGet)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, consoleHTML)
	case "/admin/assets/app.js":
		if r.Method != http.MethodGet {
			methodNotAllowed(w, http.MethodGet)
			return
		}
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		_, _ = io.WriteString(w, consoleJS)
	case "/admin/assets/app.css":
		if r.Method != http.MethodGet {
			methodNotAllowed(w, http.MethodGet)
			return
		}
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		_, _ = io.WriteString(w, consoleCSS)
	case "/admin/login":
		s.handleLogin(w, r)
	case "/admin/callback":
		s.handleCallback(w, r)
	case "/admin/logout":
		s.handleLogout(w, r)
	case "/admin/break-glass":
		s.handleBreakGlass(w, r)
	case "/admin/api/me":
		s.handleMe(w, r)
	case "/admin/api/policies":
		s.handlePolicies(w, r)
	case "/admin/api/policies/check":
		s.handlePolicyCheck(w, r)
	case "/admin/api/audit":
		s.handleAudit(w, r)
	case "/admin/api/audit/verify":
		s.handleAuditVerify(w, r)
	default:
		s.writeError(w, http.StatusNotFound, "not found")
	}
}

func (s *Server) setSecurityHeaders(w http.ResponseWriter, page bool) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	if page {
		w.Header().Set("Content-Security-Policy",
			"default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
	} else {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	}
}

func methodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
}

func (s *Server) writeError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func (s *Server) writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func (s *Server) auditEvent(event, outcome, actor, role, remote, detail string) {
	if s.audit == nil {
		return
	}
	s.audit.Log(audit.Event{
		Event: event, Outcome: outcome, Actor: actor, Role: role, Remote: remote, Detail: detail,
	})
}

func remoteHost(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func actorOf(id *identity) string {
	if id == nil {
		return ""
	}
	if id.Email != "" {
		return id.Email
	}
	return id.Subject
}

func actorOfSession(sess *session) string {
	if sess == nil {
		return ""
	}
	if sess.Email != "" {
		return sess.Email
	}
	return sess.Subject
}

func cleanNext(next string) string {
	const fallback = "/admin/"
	if next == "" || len(next) > 512 || strings.ContainsAny(next, "\\\r\n") || strings.Contains(next, "//") {
		return fallback
	}
	u, err := url.Parse(next)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil || u.Fragment != "" {
		return fallback
	}
	cleaned := path.Clean(u.Path)
	if cleaned != "/admin" && !strings.HasPrefix(cleaned, "/admin/") {
		return fallback
	}
	if cleaned == "/admin" {
		cleaned = "/admin/"
	}
	out := cleaned
	if u.RawQuery != "" {
		out += "?" + u.RawQuery
	}
	return out
}

func (s *Server) setCookie(w http.ResponseWriter, name, value string, maxAge int, httpOnly bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/admin",
		MaxAge:   maxAge,
		HttpOnly: httpOnly,
		Secure:   s.secure,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) clearCookie(w http.ResponseWriter, name string, httpOnly bool) {
	s.setCookie(w, name, "", -1, httpOnly)
}

func (s *Server) newSession(p Principal) (*session, string, error) {
	return s.newSessionWithTTL(p, s.ttl)
}

func (s *Server) newSessionWithTTL(p Principal, ttl time.Duration) (*session, string, error) {
	rawID, err := randomToken(32)
	if err != nil {
		return nil, "", err
	}
	csrf, err := randomToken(32)
	if err != nil {
		return nil, "", err
	}
	if ttl <= 0 {
		ttl = s.ttl
	}
	now := s.now()
	id := sessionKey(rawID)
	sess := &session{ID: id, Principal: p, CSRF: csrf, Expires: now.Add(ttl)}
	s.mu.Lock()
	for k, old := range s.sessions {
		if !old.Expires.After(now) {
			delete(s.sessions, k)
		}
	}
	if len(s.sessions) >= maxSessionCount {
		s.mu.Unlock()
		return nil, "", errSessionLimit
	}
	s.sessions[id] = sess
	if err := s.saveSessionsLocked(); err != nil {
		delete(s.sessions, id)
		s.mu.Unlock()
		return nil, "", err
	}
	s.mu.Unlock()
	cp := *sess
	cp.Principal.Roles = append([]string(nil), p.Roles...)
	return &cp, rawID, nil
}

func (s *Server) sessionFrom(r *http.Request) *session {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return nil
	}
	now := s.now()
	key := sessionKey(c.Value)
	s.mu.Lock()
	sess := s.sessions[key]
	if sess != nil && !sess.Expires.After(now) {
		delete(s.sessions, key)
		if err := s.saveSessionsLocked(); err != nil {
			s.log.Error("admin: persist expired session cleanup failed", "err", err)
		}
		sess = nil
	}
	s.mu.Unlock()
	if sess == nil {
		return nil
	}
	cp := *sess
	cp.Principal.Roles = append([]string(nil), sess.Principal.Roles...)
	return &cp
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	remote := remoteHost(r)
	if wait := s.loginLimiter.retryAfter(remote); wait > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait/time.Second)+1))
		s.auditEvent("admin.login", "denied", "", "", remote, "rate limited")
		s.writeError(w, http.StatusTooManyRequests, "too many sign-in attempts")
		return
	}
	state, err := randomToken(24)
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "could not start login")
		return
	}
	nonce, err := randomToken(24)
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "could not start login")
		return
	}
	verifier, err := randomToken(32)
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "could not start login")
		return
	}
	authURL, err := s.oidc.authCodeURL(r.Context(), state, nonce, verifier)
	if err != nil {
		s.loginLimiter.fail(remote)
		s.log.Warn("admin login: identity provider discovery failed", "err", err)
		s.auditEvent("admin.login", "denied", "", "", remote, "oidc discovery failed")
		s.writeError(w, http.StatusBadGateway, "identity provider is unavailable")
		return
	}
	now := s.now()
	s.mu.Lock()
	for k, v := range s.pending {
		if !v.Expires.After(now) {
			delete(s.pending, k)
		}
	}
	s.pending[state] = &pendingLogin{
		Nonce: nonce, Verifier: verifier, Next: cleanNext(r.URL.Query().Get("next")),
		Expires: now.Add(stateTTL),
	}
	s.mu.Unlock()
	s.setCookie(w, stateCookieName, state, int(stateTTL.Seconds()), true)
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (s *Server) handleCallback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	remote := remoteHost(r)
	if wait := s.loginLimiter.retryAfter(remote); wait > 0 {
		s.auditEvent("admin.login", "denied", "", "", remote, "rate limited")
		w.Header().Set("Retry-After", strconv.Itoa(int(wait/time.Second)+1))
		s.writeError(w, http.StatusTooManyRequests, "too many sign-in attempts")
		return
	}
	q := r.URL.Query()
	state := q.Get("state")
	s.clearCookie(w, stateCookieName, true)
	if q.Get("error") != "" {
		s.loginLimiter.fail(remote)
		s.auditEvent("admin.login", "denied", "", "", remote, "provider returned an error")
		s.writeError(w, http.StatusForbidden, "login was cancelled or denied")
		return
	}
	cookie, err := r.Cookie(stateCookieName)
	if err != nil || state == "" || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(state)) != 1 {
		s.loginLimiter.fail(remote)
		s.auditEvent("admin.login", "denied", "", "", remote, "invalid login state")
		s.writeError(w, http.StatusBadRequest, "login state is invalid or expired")
		return
	}
	now := s.now()
	s.mu.Lock()
	pending := s.pending[state]
	delete(s.pending, state)
	s.mu.Unlock()
	if pending == nil || !pending.Expires.After(now) {
		s.loginLimiter.fail(remote)
		s.auditEvent("admin.login", "denied", "", "", remote, "expired or unknown login state")
		s.writeError(w, http.StatusBadRequest, "login state is invalid or expired")
		return
	}
	code := q.Get("code")
	if code == "" {
		s.loginLimiter.fail(remote)
		s.auditEvent("admin.login", "denied", "", "", remote, "missing authorization code")
		s.writeError(w, http.StatusBadRequest, "missing authorization code")
		return
	}
	id, err := s.oidc.exchangeAndVerify(r.Context(), code, pending.Verifier, pending.Nonce)
	if err != nil {
		s.loginLimiter.fail(remote)
		if errors.Is(err, errNoRole) {
			s.auditEvent("admin.login", "denied", "", "", remote, "no mapped role")
			s.writeError(w, http.StatusForbidden, "no Viaduct role is assigned to this identity")
			return
		}
		s.log.Warn("admin login: token exchange or verification failed", "err", err)
		s.auditEvent("admin.login", "denied", "", "", remote, "token exchange or verification failed")
		s.writeError(w, http.StatusUnauthorized, "sign-in failed")
		return
	}
	_, rawID, err := s.newSession(Principal{
		Subject: id.Subject, Email: id.Email, Name: id.Name, Roles: id.Roles,
	})
	if err != nil {
		s.log.Error("admin login: session creation failed", "err", err)
		if errors.Is(err, errSessionLimit) {
			s.auditEvent("admin.login", "denied", actorOf(id), "", remote, "session limit reached")
			s.writeError(w, http.StatusTooManyRequests, "too many active sessions")
			return
		}
		s.auditEvent("admin.login", "denied", actorOf(id), "", remote, "session store write failed")
		s.writeError(w, http.StatusInternalServerError, "could not create session")
		return
	}
	s.setCookie(w, sessionCookieName, rawID, int(s.ttl.Seconds()), true)
	s.loginLimiter.reset(remote)
	s.auditEvent("admin.login", "ok", actorOf(id), strings.Join(id.Roles, ","), remote, "roles="+strings.Join(id.Roles, ","))
	http.Redirect(w, r, pending.Next, http.StatusFound)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	sess := s.sessionFrom(r)
	if sess == nil {
		s.writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if !originAllowed(r) {
		s.auditEvent("admin.origin_denied", "denied", actorOfSession(sess), "", remoteHost(r), "path=/admin/logout")
		s.writeError(w, http.StatusForbidden, "cross-origin request rejected")
		return
	}
	if !s.validCSRF(r, sess) {
		s.auditEvent("admin.csrf_failed", "denied", actorOfSession(sess), "", remoteHost(r), "path=/admin/logout")
		s.writeError(w, http.StatusForbidden, "CSRF token is missing or invalid")
		return
	}
	s.mu.Lock()
	delete(s.sessions, sess.ID)
	if err := s.saveSessionsLocked(); err != nil {
		// Keep the in-memory and on-disk state consistent: if the durable
		// store cannot be updated, the session is not treated as ended.
		restore := *sess
		restore.Principal.Roles = append([]string(nil), sess.Roles...)
		s.sessions[sess.ID] = &restore
		s.mu.Unlock()
		s.log.Error("admin logout: persist session removal failed", "err", err)
		s.auditEvent("admin.logout", "denied", actorOfSession(sess), strings.Join(sess.Roles, ","), remoteHost(r), "session store write failed")
		s.writeError(w, http.StatusInternalServerError, "could not end session")
		return
	}
	s.mu.Unlock()
	s.clearCookie(w, sessionCookieName, true)
	s.auditEvent("admin.logout", "ok", actorOfSession(sess), strings.Join(sess.Roles, ","), remoteHost(r), "")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	sess := s.sessionFrom(r)
	if sess == nil {
		s.writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	s.writeJSON(w, http.StatusOK, struct {
		Subject     string   `json:"subject"`
		Email       string   `json:"email,omitempty"`
		Name        string   `json:"name,omitempty"`
		Roles       []string `json:"roles"`
		Permissions []string `json:"permissions"`
		CSRF        string   `json:"csrf_token"`
		Expires     string   `json:"expires_at"`
	}{
		Subject: sess.Subject, Email: sess.Email, Name: sess.Name,
		Roles: sess.Roles, Permissions: rbac.Permissions(sess.Roles),
		CSRF: sess.CSRF, Expires: sess.Expires.UTC().Format(time.RFC3339),
	})
}

func (s *Server) handlePolicies(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPut {
		w.Header().Set("Allow", "GET, PUT")
		s.writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	sess := s.sessionFrom(r)
	if sess == nil {
		s.writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	perm := rbac.PermPolicyRead
	if r.Method == http.MethodPut {
		perm = rbac.PermPolicyWrite
	}
	if !rbac.HasPermission(sess.Roles, perm) {
		s.auditEvent("admin.access_denied", "denied", actorOfSession(sess), strings.Join(sess.Roles, ","), remoteHost(r), "perm="+perm+" path=/admin/api/policies")
		s.writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	if r.Method == http.MethodGet {
		s.writeJSON(w, http.StatusOK, s.engine.Snapshot())
		return
	}
	s.putPolicies(w, r, sess)
}

func (s *Server) putPolicies(w http.ResponseWriter, r *http.Request, sess *session) {
	remote := remoteHost(r)
	actor := actorOfSession(sess)
	if !originAllowed(r) {
		s.auditEvent("admin.origin_denied", "denied", actor, "", remote, "path=/admin/api/policies")
		s.writeError(w, http.StatusForbidden, "cross-origin request rejected")
		return
	}
	if !s.validCSRF(r, sess) {
		s.auditEvent("admin.csrf_failed", "denied", actor, "", remote, "path=/admin/api/policies")
		s.writeError(w, http.StatusForbidden, "CSRF token is missing or invalid")
		return
	}
	ct := r.Header.Get("Content-Type")
	if mt, _, err := mime.ParseMediaType(ct); err != nil || mt != "application/json" {
		s.writeError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxPolicyBody+1))
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "could not read request body")
		return
	}
	if len(body) > maxPolicyBody {
		s.writeError(w, http.StatusRequestEntityTooLarge, "policy document is too large")
		return
	}
	var set policy.Set
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&set); err != nil {
		s.auditEvent("admin.policy_updated", "denied", actor, strings.Join(sess.Roles, ","), remote, "invalid policy JSON")
		s.writeError(w, http.StatusBadRequest, "invalid policy JSON")
		return
	}
	if err := ensureJSONEOF(dec); err != nil {
		s.auditEvent("admin.policy_updated", "denied", actor, strings.Join(sess.Roles, ","), remote, "trailing data in policy JSON")
		s.writeError(w, http.StatusBadRequest, "invalid policy JSON")
		return
	}
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	if _, err := policy.New(&set, nil); err != nil {
		s.auditEvent("admin.policy_updated", "denied", actor, strings.Join(sess.Roles, ","), remote, "policy validation failed")
		s.writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := policy.SaveFile(s.cfg.PolicyFile, &set); err != nil {
		s.log.Error("admin policy save failed", "err", err)
		s.auditEvent("admin.policy_updated", "denied", actor, strings.Join(sess.Roles, ","), remote, "policy save failed")
		s.writeError(w, http.StatusInternalServerError, "could not save policy")
		return
	}
	if err := s.engine.Replace(&set); err != nil {
		s.log.Error("admin policy replace failed", "err", err)
		s.auditEvent("admin.policy_updated", "denied", actor, strings.Join(sess.Roles, ","), remote, "policy apply failed")
		s.writeError(w, http.StatusInternalServerError, "could not apply policy")
		return
	}
	s.auditEvent("admin.policy_updated", "ok", actor, strings.Join(sess.Roles, ","), remote,
		fmt.Sprintf("rules=%d", len(set.Rules)))
	s.writeJSON(w, http.StatusOK, s.engine.Snapshot())
}

// policyCheckResponse marks a simulation result so it is never mistaken for a
// live decision. Simulated checks are not written to the audit log; real
// decisions arrive from agents through the relay.
type policyCheckResponse struct {
	DryRun   bool            `json:"dry_run"`
	Decision policy.Decision `json:"decision"`
}

// handlePolicyCheck evaluates a hypothetical request against the current
// policy without opening a connection or recording a decision. It is a read
// permission endpoint: viewers may test what a subject is allowed to reach.
func (s *Server) handlePolicyCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		s.writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	sess := s.sessionFrom(r)
	if sess == nil {
		s.writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if !rbac.HasPermission(sess.Roles, rbac.PermPolicyRead) {
		s.auditEvent("admin.access_denied", "denied", actorOfSession(sess), strings.Join(sess.Roles, ","), remoteHost(r), "perm="+rbac.PermPolicyRead+" path=/admin/api/policies/check")
		s.writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	remote := remoteHost(r)
	actor := actorOfSession(sess)
	roles := strings.Join(sess.Roles, ",")
	if !originAllowed(r) {
		s.auditEvent("admin.origin_denied", "denied", actor, roles, remote, "path=/admin/api/policies/check")
		s.writeError(w, http.StatusForbidden, "cross-origin request rejected")
		return
	}
	if !s.validCSRF(r, sess) {
		s.auditEvent("admin.csrf_failed", "denied", actor, roles, remote, "path=/admin/api/policies/check")
		s.writeError(w, http.StatusForbidden, "CSRF token is missing or invalid")
		return
	}
	ct := r.Header.Get("Content-Type")
	if mt, _, err := mime.ParseMediaType(ct); err != nil || mt != "application/json" {
		s.writeError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxPolicyCheckReq+1))
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "could not read request body")
		return
	}
	if len(body) > maxPolicyCheckReq {
		s.writeError(w, http.StatusRequestEntityTooLarge, "simulation request is too large")
		return
	}
	var req policy.Request
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		s.writeError(w, http.StatusBadRequest, "invalid request JSON")
		return
	}
	if err := ensureJSONEOF(dec); err != nil {
		s.writeError(w, http.StatusBadRequest, "invalid request JSON")
		return
	}
	decision := s.engine.Check(req)
	s.writeJSON(w, http.StatusOK, policyCheckResponse{DryRun: true, Decision: decision})
}

type auditReadResponse struct {
	Events     []audit.Event `json:"events"`
	Total      int           `json:"total"`
	Offset     int           `json:"offset"`
	Limit      int           `json:"limit"`
	Order      string        `json:"order"`
	NextOffset *int          `json:"next_offset,omitempty"`
}

func parseAuditQuery(r *http.Request) (audit.Filter, int, int, bool, error) {
	q := r.URL.Query()
	var f audit.Filter
	fields := []struct {
		name string
		dst  *string
	}{
		{"event", &f.Event}, {"outcome", &f.Outcome},
		{"actor", &f.Actor}, {"node", &f.Node},
	}
	for _, field := range fields {
		v := q.Get(field.name)
		if len(v) > 256 {
			return f, 0, 0, true, fmt.Errorf("%s is too long", field.name)
		}
		*field.dst = v
	}
	parseTime := func(name string) (time.Time, error) {
		raw := strings.TrimSpace(q.Get(name))
		if raw == "" {
			return time.Time{}, nil
		}
		t, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			return time.Time{}, fmt.Errorf("%s must be an RFC3339 timestamp", name)
		}
		return t.UTC(), nil
	}
	var err error
	if f.Since, err = parseTime("since"); err != nil {
		return f, 0, 0, true, err
	}
	if f.Until, err = parseTime("until"); err != nil {
		return f, 0, 0, true, err
	}
	if !f.Since.IsZero() && !f.Until.IsZero() && f.Since.After(f.Until) {
		return f, 0, 0, true, errors.New("since must be before or equal to until")
	}
	limit, offset := 100, 0
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		limit, err = strconv.Atoi(raw)
		if err != nil || limit < 1 || limit > 1000 {
			return f, 0, 0, true, errors.New("limit must be a whole number from 1 to 1000")
		}
	}
	if raw := strings.TrimSpace(q.Get("offset")); raw != "" {
		offset, err = strconv.Atoi(raw)
		if err != nil || offset < 0 {
			return f, 0, 0, true, errors.New("offset must be a whole number of 0 or more")
		}
	}
	order := strings.TrimSpace(q.Get("order"))
	newestFirst := true
	switch order {
	case "", "desc":
		order = "desc"
	case "asc":
		newestFirst = false
	default:
		return f, 0, 0, true, errors.New("order must be asc or desc")
	}
	return f, offset, limit, newestFirst, nil
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	sess := s.sessionFrom(r)
	if sess == nil {
		s.writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	remote := remoteHost(r)
	actor := actorOfSession(sess)
	roles := strings.Join(sess.Roles, ",")
	if !rbac.HasPermission(sess.Roles, rbac.PermAuditRead) {
		s.auditEvent("admin.access_denied", "denied", actor, roles, remote, "perm="+rbac.PermAuditRead+" path=/admin/api/audit")
		s.writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	filter, offset, limit, newestFirst, err := parseAuditQuery(r)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	path := s.audit.Path()
	if path == "" {
		s.writeError(w, http.StatusServiceUnavailable, "audit log is not configured")
		return
	}
	page, err := audit.Read(path, filter, offset, limit, newestFirst)
	if err != nil {
		s.log.Error("admin audit read failed", "err", err)
		s.auditEvent("admin.audit_read", "failed", actor, roles, remote, "could not read audit log")
		s.writeError(w, http.StatusInternalServerError, "could not read audit log")
		return
	}
	order := "desc"
	if !newestFirst {
		order = "asc"
	}
	resp := auditReadResponse{
		Events: page.Events, Total: page.Total, Offset: page.Offset, Limit: page.Limit, Order: order,
	}
	if next := page.Offset + len(page.Events); next < page.Total {
		resp.NextOffset = &next
	}
	s.auditEvent("admin.audit_read", "ok", actor, roles, remote,
		fmt.Sprintf("returned=%d total=%d offset=%d limit=%d", len(page.Events), page.Total, page.Offset, page.Limit))
	s.writeJSON(w, http.StatusOK, resp)
}

type auditVerifySegment struct {
	Name    string `json:"name"`
	Present bool   `json:"present"`
	OK      bool   `json:"ok"`
	Entries int    `json:"entries,omitempty"`
	Legacy  int    `json:"legacy,omitempty"`
	Head    string `json:"head,omitempty"`
	Error   string `json:"error,omitempty"`
}

type auditVerifyResponse struct {
	OK       bool                 `json:"ok"`
	Segments []auditVerifySegment `json:"segments"`
}

// verifyRetained verifies the active log and, when it exists, the rotated
// predecessor. Each rotated file begins a new self-contained hash chain.
func verifyRetained(path string) auditVerifyResponse {
	resp := auditVerifyResponse{OK: true, Segments: []auditVerifySegment{}}
	for _, seg := range []struct {
		name string
		path string
	}{
		{"current", path},
		{"previous", path + ".1"},
	} {
		out := auditVerifySegment{Name: seg.name}
		if _, err := os.Stat(seg.path); errors.Is(err, os.ErrNotExist) {
			if seg.name == "current" {
				out.Error = "audit log is not present"
				resp.OK = false
				resp.Segments = append(resp.Segments, out)
			}
			continue
		} else if err != nil {
			out.Error = "could not read audit log metadata"
			resp.OK = false
			resp.Segments = append(resp.Segments, out)
			continue
		}
		out.Present = true
		rep, err := audit.Verify(seg.path)
		if err != nil {
			out.Error = err.Error()
			resp.OK = false
		} else {
			out.OK = true
			out.Entries = rep.Entries
			out.Legacy = rep.Legacy
			out.Head = rep.Head
		}
		resp.Segments = append(resp.Segments, out)
	}
	if len(resp.Segments) == 0 {
		resp.OK = false
	}
	return resp
}

func (s *Server) handleAuditVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	sess := s.sessionFrom(r)
	if sess == nil {
		s.writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	remote := remoteHost(r)
	actor := actorOfSession(sess)
	roles := strings.Join(sess.Roles, ",")
	if !rbac.HasPermission(sess.Roles, rbac.PermAuditRead) {
		s.auditEvent("admin.access_denied", "denied", actor, roles, remote, "perm="+rbac.PermAuditRead+" path=/admin/api/audit/verify")
		s.writeError(w, http.StatusForbidden, "forbidden")
		return
	}
	path := s.audit.Path()
	if path == "" {
		s.writeError(w, http.StatusServiceUnavailable, "audit log is not configured")
		return
	}
	resp := verifyRetained(path)
	detail := "verification failed"
	if resp.OK {
		entries := 0
		for _, seg := range resp.Segments {
			entries += seg.Entries
		}
		detail = fmt.Sprintf("segments=%d entries=%d", len(resp.Segments), entries)
	}
	s.auditEvent("admin.audit_verify", map[bool]string{true: "ok", false: "failed"}[resp.OK], actor, roles, remote, detail)
	s.writeJSON(w, http.StatusOK, resp)
}

func ensureJSONEOF(dec *json.Decoder) error {
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("unexpected data after JSON document")
		}
		return err
	}
	return nil
}

func (s *Server) validCSRF(r *http.Request, sess *session) bool {
	got := r.Header.Get("X-CSRF-Token")
	return got != "" && sess.CSRF != "" && subtle.ConstantTimeCompare([]byte(got), []byte(sess.CSRF)) == 1
}

// originAllowed rejects state-changing requests whose Origin header names
// another site. Requests without an Origin header (non-browser clients) pass;
// they still need the session cookie and CSRF header.
func originAllowed(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" || !strings.EqualFold(u.Host, r.Host) {
		return false
	}
	if r.TLS != nil {
		return strings.EqualFold(u.Scheme, "https")
	}
	// Plain listener: accept http, or https for a TLS-terminating reverse
	// proxy in front of a loopback listener. The host must still match.
	return strings.EqualFold(u.Scheme, "http") || strings.EqualFold(u.Scheme, "https")
}
