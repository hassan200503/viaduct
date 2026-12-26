package admin

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hassan200503/viaduct/internal/audit"
	"github.com/hassan200503/viaduct/internal/config"
	"github.com/hassan200503/viaduct/internal/policy"
	"github.com/hassan200503/viaduct/internal/rbac"
)

// ---- fake OIDC identity provider ----

type fakeCode struct {
	Challenge string
	Nonce     string
	Sub       string
	Email     string
	Name      string
	Groups    []string
	Aud       string
	Iss       string
	Exp       int64
	Iat       int64
	Alg       string
	TamperSig bool
	OmitNonce bool
}

type fakeIDP struct {
	t            *testing.T
	srv          *httptest.Server
	key          *rsa.PrivateKey
	kid          string
	clientID     string
	clientSecret string
	redirectURL  string

	mu    sync.Mutex
	codes map[string]fakeCode
}

func newFakeIDP(t *testing.T, clientID, clientSecret, redirectURL string) *fakeIDP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	idp := &fakeIDP{
		t: t, key: key, kid: "test-key-1", clientID: clientID, clientSecret: clientSecret,
		redirectURL: redirectURL, codes: make(map[string]fakeCode),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":                 idp.srv.URL,
			"authorization_endpoint": idp.srv.URL + "/authorize",
			"token_endpoint":         idp.srv.URL + "/token",
			"jwks_uri":               idp.srv.URL + "/jwks",
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		pub := &idp.key.PublicKey
		e := big.NewInt(int64(pub.E)).Bytes()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]string{{
				"kty": "RSA", "kid": idp.kid, "use": "sig", "alg": "RS256",
				"n": base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
				"e": base64.RawURLEncoding.EncodeToString(e),
			}},
		})
	})
	mux.HandleFunc("/token", idp.handleToken)
	idp.srv = httptest.NewServer(mux)
	t.Cleanup(idp.srv.Close)
	return idp
}

func (idp *fakeIDP) issueCode(spec fakeCode) string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	code := "code-" + base64.RawURLEncoding.EncodeToString(b)
	idp.mu.Lock()
	idp.codes[code] = spec
	idp.mu.Unlock()
	return code
}

func (idp *fakeIDP) handleToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form", http.StatusBadRequest)
		return
	}
	f := r.PostForm
	if f.Get("grant_type") != "authorization_code" || f.Get("client_id") != idp.clientID ||
		f.Get("client_secret") != idp.clientSecret || f.Get("redirect_uri") != idp.redirectURL {
		http.Error(w, "bad client", http.StatusUnauthorized)
		return
	}
	idp.mu.Lock()
	spec, ok := idp.codes[f.Get("code")]
	delete(idp.codes, f.Get("code"))
	idp.mu.Unlock()
	if !ok {
		http.Error(w, "bad code", http.StatusBadRequest)
		return
	}
	sum := sha256.Sum256([]byte(f.Get("code_verifier")))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != spec.Challenge {
		http.Error(w, "pkce", http.StatusBadRequest)
		return
	}
	now := time.Now().Unix()
	aud := spec.Aud
	if aud == "" {
		aud = idp.clientID
	}
	iss := spec.Iss
	if iss == "" {
		iss = idp.srv.URL
	}
	exp := spec.Exp
	if exp == 0 {
		exp = now + 300
	}
	iat := spec.Iat
	if iat == 0 {
		iat = now
	}
	claims := map[string]any{
		"iss": iss, "sub": spec.Sub, "aud": aud, "exp": exp, "iat": iat,
		"email": spec.Email, "name": spec.Name,
	}
	if !spec.OmitNonce {
		claims["nonce"] = spec.Nonce
	}
	if len(spec.Groups) > 0 {
		claims["groups"] = spec.Groups
	}
	alg := spec.Alg
	if alg == "" {
		alg = "RS256"
	}
	hdr, _ := json.Marshal(map[string]string{"alg": alg, "kid": idp.kid, "typ": "JWT"})
	pl, _ := json.Marshal(claims)
	signingInput := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(pl)
	var sig []byte
	if alg == "RS256" {
		sum := sha256.Sum256([]byte(signingInput))
		s, err := rsa.SignPKCS1v15(rand.Reader, idp.key, crypto.SHA256, sum[:])
		if err != nil {
			http.Error(w, "sign", http.StatusInternalServerError)
			return
		}
		sig = s
	} else {
		sig = []byte("not-a-valid-signature")
	}
	if spec.TamperSig && len(sig) > 0 {
		sig = append([]byte(nil), sig...)
		sig[len(sig)-1] ^= 0xff
	}
	idToken := signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"id_token": idToken, "token_type": "Bearer"})
}

// ---- test environment ----

type testEnv struct {
	t          *testing.T
	dir        string
	policyPath string
	auditPath  string
	engine     *policy.Engine
	auditLog   *audit.Logger
	srv        *Server
	ts         *httptest.Server
	idp        *fakeIDP
	client     *http.Client
	cfg        *config.AdminConfig
}

func newTestEnv(t *testing.T, mutate func(*config.AdminConfig)) *testEnv {
	t.Helper()
	const (
		clientID     = "viaduct-test"
		clientSecret = "test-secret"
		redirectURL  = "http://127.0.0.1/admin/callback"
	)
	idp := newFakeIDP(t, clientID, clientSecret, redirectURL)
	dir := t.TempDir()
	auditPath := filepath.Join(dir, "audit.jsonl")
	policyPath := filepath.Join(dir, "policy.json")
	auditLog, err := audit.Open(auditPath)
	if err != nil {
		t.Fatalf("open audit: %v", err)
	}
	t.Cleanup(func() { _ = auditLog.Close() })
	if err := policy.SaveFile(policyPath, &policy.Set{Version: policy.Version, Rules: []policy.Rule{}}); err != nil {
		t.Fatalf("save empty policy: %v", err)
	}
	engine, err := policy.LoadFile(policyPath, auditLog)
	if err != nil {
		t.Fatalf("load policy: %v", err)
	}
	cfg := &config.AdminConfig{
		Listen:            "127.0.0.1:0",
		PolicyFile:        policyPath,
		SessionTTLSeconds: 3600,
		OIDC: config.OIDCConfig{
			Issuer:       idp.srv.URL,
			ClientID:     clientID,
			ClientSecret: clientSecret,
			RedirectURL:  redirectURL,
			RoleMap: map[string]string{
				"viaduct-admins":   rbac.RoleAdmin,
				"viaduct-auditors": rbac.RoleAuditor,
				"viaduct-viewers":  rbac.RoleViewer,
			},
		},
	}
	if mutate != nil {
		mutate(cfg)
	}
	srv, err := New(cfg, engine, auditLog, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("admin.New: %v", err)
	}
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar: %v", err)
	}
	client := &http.Client{
		Jar:     jar,
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &testEnv{
		t: t, dir: dir, policyPath: policyPath, auditPath: auditPath,
		engine: engine, auditLog: auditLog, srv: srv, ts: ts, idp: idp,
		client: client, cfg: cfg,
	}
}

func (e *testEnv) req(method, path, body string, hdr map[string]string) (*http.Response, string) {
	e.t.Helper()
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(context.Background(), method, e.ts.URL+path, rdr)
	if err != nil {
		e.t.Fatalf("new request: %v", err)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		e.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		e.t.Fatalf("read body: %v", err)
	}
	return resp, string(b)
}

func (e *testEnv) beginLogin() (state, nonce, challenge string) {
	e.t.Helper()
	resp, _ := e.req(http.MethodGet, "/admin/login", "", nil)
	if resp.StatusCode != http.StatusFound {
		e.t.Fatalf("login status = %d, want 302", resp.StatusCode)
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		e.t.Fatalf("parse login redirect: %v", err)
	}
	if !strings.HasPrefix(loc.String(), e.idp.srv.URL+"/authorize?") {
		e.t.Fatalf("unexpected authorization endpoint %q", loc.String())
	}
	q := loc.Query()
	if q.Get("response_type") != "code" || q.Get("client_id") != e.idp.clientID ||
		q.Get("redirect_uri") != e.idp.redirectURL || q.Get("code_challenge_method") != "S256" {
		e.t.Fatalf("bad authorization request: %v", q)
	}
	if !strings.Contains(" "+q.Get("scope")+" ", " openid ") {
		e.t.Fatalf("scope %q lacks openid", q.Get("scope"))
	}
	state, nonce, challenge = q.Get("state"), q.Get("nonce"), q.Get("code_challenge")
	if state == "" || nonce == "" || challenge == "" {
		e.t.Fatalf("missing state, nonce or code_challenge")
	}
	return state, nonce, challenge
}

func (e *testEnv) loginSpec(spec fakeCode) (*http.Response, string) {
	e.t.Helper()
	state, nonce, challenge := e.beginLogin()
	spec.Challenge = challenge
	if spec.Nonce == "" {
		spec.Nonce = nonce
	}
	if spec.Sub == "" {
		spec.Sub = "sub-" + spec.Email
	}
	code := e.idp.issueCode(spec)
	return e.req(http.MethodGet, "/admin/callback?code="+url.QueryEscape(code)+"&state="+url.QueryEscape(state), "", nil)
}

func (e *testEnv) loginAdmin(email string, groups ...string) string {
	e.t.Helper()
	resp, body := e.loginSpec(fakeCode{Email: email, Name: "Test User", Groups: groups})
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/admin/" {
		e.t.Fatalf("callback status=%d location=%q body=%s", resp.StatusCode, resp.Header.Get("Location"), body)
	}
	resp, body = e.req(http.MethodGet, "/admin/api/me", "", nil)
	if resp.StatusCode != http.StatusOK {
		e.t.Fatalf("me status=%d body=%s", resp.StatusCode, body)
	}
	var me struct {
		CSRF string `json:"csrf_token"`
	}
	if err := json.Unmarshal([]byte(body), &me); err != nil || me.CSRF == "" {
		e.t.Fatalf("me body lacks csrf token: %s", body)
	}
	return me.CSRF
}

func (e *testEnv) readAudit() []audit.Event {
	e.t.Helper()
	data, err := os.ReadFile(e.auditPath)
	if err != nil {
		e.t.Fatalf("read audit: %v", err)
	}
	var out []audit.Event
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line == "" {
			continue
		}
		var ev audit.Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			e.t.Fatalf("audit line %q: %v", line, err)
		}
		out = append(out, ev)
	}
	return out
}

func (e *testEnv) hasAudit(event, outcome string) bool {
	for _, ev := range e.readAudit() {
		if ev.Event == event && ev.Outcome == outcome {
			return true
		}
	}
	return false
}

const validPolicy = `{"version":1,"rules":[{"id":"allow-alice","description":"Alice may reach example.com","effect":"allow","subjects":["user:alice@example.com"],"destinations":[{"hosts":["example.com"],"ports":["443"],"protocols":["tcp"]}]}]}`

// ---- tests ----

func TestConsoleAssetsAndAuthGate(t *testing.T) {
	e := newTestEnv(t, nil)
	resp, body := e.req(http.MethodGet, "/admin/", "", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "Viaduct Admin") {
		t.Fatalf("console status=%d body=%s", resp.StatusCode, body)
	}
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'self'") || !strings.Contains(csp, "script-src 'self'") {
		t.Fatalf("console CSP = %q", csp)
	}
	if resp.Header.Get("X-Frame-Options") != "DENY" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing security headers: %v", resp.Header)
	}
	for _, p := range []string{"/admin/assets/app.js", "/admin/assets/app.css"} {
		resp, _ := e.req(http.MethodGet, p, "", nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s = %d", p, resp.StatusCode)
		}
	}
	if resp, _ := e.req(http.MethodGet, "/admin/api/me", "", nil); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated me = %d, want 401", resp.StatusCode)
	}
	if resp, _ := e.req(http.MethodGet, "/admin/api/policies", "", nil); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated policies = %d, want 401", resp.StatusCode)
	}
	if resp, _ := e.req(http.MethodGet, "/admin/api/unknown", "", nil); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown API path = %d, want 404", resp.StatusCode)
	}
}

func TestLoginSessionAndPolicyFlow(t *testing.T) {
	e := newTestEnv(t, nil)

	// Successful login: cookie flags, identity and roles.
	resp, body := e.loginSpec(fakeCode{Email: "alice@example.com", Name: "Alice", Groups: []string{"viaduct-admins"}})
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/admin/" {
		t.Fatalf("callback status=%d location=%q body=%s", resp.StatusCode, resp.Header.Get("Location"), body)
	}
	var cookieText string
	for _, c := range resp.Cookies() {
		if c.Name == sessionCookieName {
			cookieText = c.String()
		}
	}
	if !strings.Contains(cookieText, "HttpOnly") || !strings.Contains(cookieText, "SameSite=Lax") || !strings.Contains(cookieText, "Path=/admin") {
		t.Fatalf("session cookie flags: %q", cookieText)
	}
	// Replaying the same state must fail (one-time state, state cookie cleared).
	state, nonce, challenge := e.beginLogin()
	code := e.idp.issueCode(fakeCode{Challenge: challenge, Nonce: nonce, Sub: "sub-bob", Email: "bob@example.com", Groups: []string{"viaduct-viewers"}})
	resp, _ = e.req(http.MethodGet, "/admin/callback?code="+code+"&state="+state, "", nil)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("second login failed: %d", resp.StatusCode)
	}
	if resp, _ := e.req(http.MethodGet, "/admin/callback?code="+code+"&state="+state, "", nil); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("replayed callback = %d, want 400", resp.StatusCode)
	}

	// Log in again as admin for the policy tests.
	csrf := e.loginAdmin("alice@example.com", "viaduct-admins")
	resp, body = e.req(http.MethodGet, "/admin/api/me", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("me = %d %s", resp.StatusCode, body)
	}
	var me struct {
		Subject     string   `json:"subject"`
		Email       string   `json:"email"`
		Roles       []string `json:"roles"`
		Permissions []string `json:"permissions"`
		CSRF        string   `json:"csrf_token"`
		Expires     string   `json:"expires_at"`
	}
	if err := json.Unmarshal([]byte(body), &me); err != nil {
		t.Fatal(err)
	}
	if me.Email != "alice@example.com" || len(me.Roles) != 1 || me.Roles[0] != rbac.RoleAdmin {
		t.Fatalf("unexpected identity: %+v", me)
	}
	if !rbac.HasPermission(me.Roles, rbac.PermPolicyWrite) || me.CSRF == "" || me.Expires == "" {
		t.Fatalf("unexpected me: %+v", me)
	}

	// Read current (empty) policy.
	resp, body = e.req(http.MethodGet, "/admin/api/policies", "", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"version":1`) {
		t.Fatalf("GET policies = %d %s", resp.StatusCode, body)
	}

	jsonHeaders := func(extra map[string]string) map[string]string {
		h := map[string]string{"Content-Type": "application/json"}
		for k, v := range extra {
			h[k] = v
		}
		return h
	}
	// PUT without CSRF, with a bad Origin, and with a bad Content-Type.
	if resp, _ := e.req(http.MethodPut, "/admin/api/policies", validPolicy, jsonHeaders(nil)); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("PUT without CSRF = %d, want 403", resp.StatusCode)
	}
	if resp, _ := e.req(http.MethodPut, "/admin/api/policies", validPolicy, jsonHeaders(map[string]string{
		"X-CSRF-Token": csrf, "Origin": "https://evil.example",
	})); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("PUT with bad Origin = %d, want 403", resp.StatusCode)
	}
	if resp, _ := e.req(http.MethodPut, "/admin/api/policies", validPolicy, map[string]string{
		"Content-Type": "text/plain", "X-CSRF-Token": csrf,
	}); resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("PUT with text/plain = %d, want 415", resp.StatusCode)
	}
	// Invalid policy is rejected and does not replace the live policy.
	if resp, body := e.req(http.MethodPut, "/admin/api/policies", `{"version":1,"rules":[{"id":"bad","effect":"maybe","subjects":["user:a"],"destinations":[{"hosts":["example.com"]}]}]}`,
		jsonHeaders(map[string]string{"X-CSRF-Token": csrf, "Origin": e.ts.URL})); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("PUT invalid policy = %d %s, want 400", resp.StatusCode, body)
	}
	if snap := e.engine.Snapshot(); len(snap.Rules) != 0 {
		t.Fatalf("invalid policy changed the engine: %+v", snap)
	}
	// Unknown field is rejected by the strict decoder.
	if resp, _ := e.req(http.MethodPut, "/admin/api/policies", `{"version":1,"rules":[],"extra":true}`,
		jsonHeaders(map[string]string{"X-CSRF-Token": csrf})); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("PUT unknown field = %d, want 400", resp.StatusCode)
	}

	// Valid save with same-origin header and CSRF token.
	resp, body = e.req(http.MethodPut, "/admin/api/policies", validPolicy, jsonHeaders(map[string]string{
		"X-CSRF-Token": csrf, "Origin": e.ts.URL,
	}))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT policy = %d %s", resp.StatusCode, body)
	}
	resp, body = e.req(http.MethodGet, "/admin/api/policies", "", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"allow-alice"`) {
		t.Fatalf("GET after PUT = %d %s", resp.StatusCode, body)
	}
	onDisk, err := os.ReadFile(e.policyPath)
	if err != nil {
		t.Fatalf("read policy file: %v", err)
	}
	if !strings.Contains(string(onDisk), `"allow-alice"`) {
		t.Fatalf("policy file was not saved: %s", onDisk)
	}
	if info, err := os.Stat(e.policyPath); err == nil && runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("policy file mode = %o, want 600", info.Mode().Perm())
	}
	dec := e.engine.Evaluate(policy.Request{Subject: "user:alice@example.com", Host: "example.com", Port: 443, Protocol: "tcp"})
	if !dec.Allow {
		t.Fatalf("saved policy did not apply: %+v", dec)
	}

	// Logout requires CSRF; then the session is gone.
	if resp, _ := e.req(http.MethodPost, "/admin/logout", "", nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("logout without CSRF = %d, want 403", resp.StatusCode)
	}
	if resp, _ := e.req(http.MethodPost, "/admin/logout", "", map[string]string{
		"X-CSRF-Token": csrf, "Origin": "https://evil.example",
	}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("logout with bad Origin = %d, want 403", resp.StatusCode)
	}
	if resp, _ := e.req(http.MethodPost, "/admin/logout", "", map[string]string{
		"X-CSRF-Token": csrf, "Origin": e.ts.URL,
	}); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("logout = %d, want 204", resp.StatusCode)
	}
	if resp, _ := e.req(http.MethodGet, "/admin/api/me", "", nil); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("me after logout = %d, want 401", resp.StatusCode)
	}

	// Audit chain verifies and records the important actions.
	if _, err := audit.Verify(e.auditPath); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
	for _, want := range [][2]string{
		{"admin.login", "ok"}, {"admin.policy_updated", "ok"},
		{"admin.csrf_failed", "denied"}, {"admin.origin_denied", "denied"},
		{"admin.policy_updated", "denied"}, {"admin.logout", "ok"},
	} {
		if !e.hasAudit(want[0], want[1]) {
			t.Fatalf("missing audit event %s/%s; have %+v", want[0], want[1], e.readAudit())
		}
	}
}

func TestRBACEnforcement(t *testing.T) {
	e := newTestEnv(t, nil)

	csrf := e.loginAdmin("viewer@example.com", "viaduct-viewers")
	resp, _ := e.req(http.MethodGet, "/admin/api/policies", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("viewer GET policies = %d, want 200", resp.StatusCode)
	}
	resp, _ = e.req(http.MethodPut, "/admin/api/policies", validPolicy, map[string]string{
		"Content-Type": "application/json", "X-CSRF-Token": csrf, "Origin": e.ts.URL,
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("viewer PUT policies = %d, want 403", resp.StatusCode)
	}
	if snap := e.engine.Snapshot(); len(snap.Rules) != 0 {
		t.Fatalf("viewer changed the policy: %+v", snap)
	}
	if !e.hasAudit("admin.access_denied", "denied") {
		t.Fatal("viewer write was not audited as access_denied")
	}

	// Auditor can read policies (and is denied write).
	csrf = e.loginAdmin("auditor@example.com", "viaduct-auditors")
	resp, _ = e.req(http.MethodGet, "/admin/api/policies", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("auditor GET policies = %d", resp.StatusCode)
	}
	resp, _ = e.req(http.MethodPut, "/admin/api/policies", validPolicy, map[string]string{
		"Content-Type": "application/json", "X-CSRF-Token": csrf,
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("auditor PUT policies = %d, want 403", resp.StatusCode)
	}

	// An identity with no mapped group and no default role is refused.
	fresh := newTestEnv(t, nil)
	resp, body := fresh.loginSpec(fakeCode{Email: "nobody@example.com", Groups: []string{"unrelated"}})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("unmapped identity callback = %d %s, want 403", resp.StatusCode, body)
	}
	if resp, _ := fresh.req(http.MethodGet, "/admin/api/me", "", nil); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unmapped identity got a session: %d", resp.StatusCode)
	}
	if !fresh.hasAudit("admin.login", "denied") {
		t.Fatal("denied login was not audited")
	}
}

func TestDefaultRoleAssigned(t *testing.T) {
	e := newTestEnv(t, func(c *config.AdminConfig) { c.OIDC.DefaultRole = rbac.RoleViewer })
	resp, body := e.loginSpec(fakeCode{Email: "new@example.com", Groups: []string{"unrelated"}})
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("callback = %d %s, want 302", resp.StatusCode, body)
	}
	_, body = e.req(http.MethodGet, "/admin/api/me", "", nil)
	if !strings.Contains(body, `"roles":["viewer"]`) {
		t.Fatalf("default role missing: %s", body)
	}
}

func TestLoginRejectsBadTokensAndStates(t *testing.T) {
	cases := []struct {
		name string
		spec fakeCode
		want int
	}{
		{"wrong nonce", fakeCode{Email: "a@example.com", Groups: []string{"viaduct-admins"}, Nonce: "other-nonce"}, http.StatusUnauthorized},
		{"missing nonce claim", fakeCode{Email: "a@example.com", Groups: []string{"viaduct-admins"}, OmitNonce: true}, http.StatusUnauthorized},
		{"wrong audience", fakeCode{Email: "a@example.com", Groups: []string{"viaduct-admins"}, Aud: "another-client"}, http.StatusUnauthorized},
		{"wrong issuer", fakeCode{Email: "a@example.com", Groups: []string{"viaduct-admins"}, Iss: "https://issuer.example"}, http.StatusUnauthorized},
		{"expired token", fakeCode{Email: "a@example.com", Groups: []string{"viaduct-admins"}, Exp: time.Now().Add(-10 * time.Minute).Unix()}, http.StatusUnauthorized},
		{"issued in future", fakeCode{Email: "a@example.com", Groups: []string{"viaduct-admins"}, Iat: time.Now().Add(30 * time.Minute).Unix()}, http.StatusUnauthorized},
		{"hs256 algorithm", fakeCode{Email: "a@example.com", Groups: []string{"viaduct-admins"}, Alg: "HS256"}, http.StatusUnauthorized},
		{"none algorithm", fakeCode{Email: "a@example.com", Groups: []string{"viaduct-admins"}, Alg: "none"}, http.StatusUnauthorized},
		{"tampered signature", fakeCode{Email: "a@example.com", Groups: []string{"viaduct-admins"}, TamperSig: true}, http.StatusUnauthorized},
		{"no mapped role", fakeCode{Email: "a@example.com", Groups: []string{"nope"}}, http.StatusForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t, nil)
			resp, body := e.loginSpec(tc.spec)
			if resp.StatusCode != tc.want {
				t.Fatalf("callback = %d %s, want %d", resp.StatusCode, body, tc.want)
			}
			if resp, _ := e.req(http.MethodGet, "/admin/api/me", "", nil); resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("bad token created a session (me=%d)", resp.StatusCode)
			}
			if !e.hasAudit("admin.login", "denied") {
				t.Fatal("rejected login was not audited")
			}
		})
	}

	t.Run("state mismatch", func(t *testing.T) {
		e := newTestEnv(t, nil)
		state, nonce, challenge := e.beginLogin()
		code := e.idp.issueCode(fakeCode{Challenge: challenge, Nonce: nonce, Sub: "sub-x", Email: "a@example.com", Groups: []string{"viaduct-admins"}})
		resp, _ := e.req(http.MethodGet, "/admin/callback?code="+code+"&state=wrong-"+state, "", nil)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("state mismatch = %d, want 400", resp.StatusCode)
		}
	})
	t.Run("provider error", func(t *testing.T) {
		e := newTestEnv(t, nil)
		resp, _ := e.req(http.MethodGet, "/admin/callback?error=access_denied&state=x", "", nil)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("provider error = %d, want 403", resp.StatusCode)
		}
	})
	t.Run("missing code", func(t *testing.T) {
		e := newTestEnv(t, nil)
		state, _, _ := e.beginLogin()
		resp, _ := e.req(http.MethodGet, "/admin/callback?state="+url.QueryEscape(state), "", nil)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("missing code = %d, want 400", resp.StatusCode)
		}
	})
	t.Run("login without provider discovery", func(t *testing.T) {
		e := newTestEnv(t, func(c *config.AdminConfig) { c.OIDC.Issuer = "http://127.0.0.1:1" })
		resp, _ := e.req(http.MethodGet, "/admin/login", "", nil)
		if resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("discovery failure = %d, want 502", resp.StatusCode)
		}
		if !e.hasAudit("admin.login", "denied") {
			t.Fatal("discovery failure was not audited")
		}
	})
}

func TestSessionExpiresAndNextIsSanitized(t *testing.T) {
	e := newTestEnv(t, func(c *config.AdminConfig) { c.SessionTTLSeconds = 60 })
	csrf := e.loginAdmin("alice@example.com", "viaduct-admins")
	if csrf == "" {
		t.Fatal("no csrf")
	}
	// Move the server clock past the session TTL.
	now := time.Now().Add(2 * time.Minute)
	e.srv.now = func() time.Time { return now }
	if resp, _ := e.req(http.MethodGet, "/admin/api/me", "", nil); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("me with expired session = %d, want 401", resp.StatusCode)
	}

	for _, next := range []string{"https://evil.example/", "//evil.example", "/admin/../other", "/admin/login?next=//evil.example"} {
		if got := cleanNext(next); got != "/admin/" {
			t.Fatalf("cleanNext(%q) = %q, want /admin/", next, got)
		}
	}
	if got := cleanNext("/admin/?tab=policies"); got != "/admin/?tab=policies" {
		t.Fatalf("cleanNext rejected safe next: %q", got)
	}
}

func TestOriginAllowed(t *testing.T) {
	req := httptest.NewRequest(http.MethodPut, "http://admin.example.com/admin/api/policies", nil)
	req.Host = "admin.example.com"
	req.Header.Set("Origin", "https://admin.example.com")
	if !originAllowed(req) {
		t.Fatal("https origin behind a TLS-terminating proxy on a plain listener must pass")
	}
	req.Header.Set("Origin", "https://evil.example")
	if originAllowed(req) {
		t.Fatal("cross-host origin must fail")
	}
	req.Header.Set("Origin", "null")
	if originAllowed(req) {
		t.Fatal("null origin must fail")
	}
	tlsReq := httptest.NewRequest(http.MethodPut, "https://admin.example.com/admin/api/policies", nil)
	tlsReq.Host = "admin.example.com"
	tlsReq.TLS = &tls.ConnectionState{}
	tlsReq.Header.Set("Origin", "http://admin.example.com")
	if originAllowed(tlsReq) {
		t.Fatal("plain http origin must fail on a TLS listener")
	}
	tlsReq.Header.Set("Origin", "https://admin.example.com")
	if !originAllowed(tlsReq) {
		t.Fatal("same-host https origin must pass on a TLS listener")
	}
}

func TestRBACModel(t *testing.T) {
	roles := rbac.KnownRoles()
	for _, r := range roles {
		if !rbac.ValidRole(r) {
			t.Fatalf("KnownRoles includes invalid role %q", r)
		}
	}
	if rbac.ValidRole("root") || rbac.ValidRole("") {
		t.Fatal("unknown role accepted")
	}
	if rbac.HasPermission([]string{rbac.RoleViewer}, rbac.PermPolicyWrite) {
		t.Fatal("viewer must not write policy")
	}
	if !rbac.HasPermission([]string{rbac.RoleViewer, rbac.RoleAdmin}, rbac.PermPolicyWrite) {
		t.Fatal("admin role must write policy")
	}
	if rbac.HasPermission(nil, "") {
		t.Fatal("empty permission must not be granted")
	}
	if perms := rbac.Permissions([]string{"unknown"}); len(perms) != 0 {
		t.Fatalf("unknown role got permissions %v", perms)
	}
}

func TestPolicyCheckSimulation(t *testing.T) {
	e := newTestEnv(t, nil)
	jsonHeaders := func(csrf string, extra map[string]string) map[string]string {
		h := map[string]string{"Content-Type": "application/json", "X-CSRF-Token": csrf, "Origin": e.ts.URL}
		for k, v := range extra {
			h[k] = v
		}
		return h
	}
	csrf := e.loginAdmin("admin@example.com", "viaduct-admins")
	resp, body := e.req(http.MethodPut, "/admin/api/policies", validPolicy, jsonHeaders(csrf, nil))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT policy = %d %s", resp.StatusCode, body)
	}
	check := func(csrf, payload string) (int, policyCheckResponse) {
		resp, body := e.req(http.MethodPost, "/admin/api/policies/check", payload, jsonHeaders(csrf, nil))
		var out policyCheckResponse
		_ = json.Unmarshal([]byte(body), &out)
		return resp.StatusCode, out
	}
	code, out := check(csrf, `{"subjects":["user:alice@example.com","group:eng"],"host":"example.com","ip":"203.0.113.10","port":443,"protocol":"tcp"}`)
	if code != http.StatusOK || !out.DryRun || !out.Decision.Allow || out.Decision.RuleID != "allow-alice" {
		t.Fatalf("allowed simulation = %d %+v", code, out)
	}
	code, out = check(csrf, `{"subject":"user:bob@example.com","host":"example.com","port":443,"protocol":"tcp"}`)
	if code != http.StatusOK || !out.DryRun || out.Decision.Allow || out.Decision.RuleID != "" {
		t.Fatalf("denied simulation = %d %+v", code, out)
	}
	for _, ev := range e.readAudit() {
		if ev.Event == "policy.decision" {
			t.Fatalf("simulation must not record a policy decision: %+v", ev)
		}
	}

	// Viewers may simulate (read permission) but the request guards still apply.
	csrf = e.loginAdmin("viewer@example.com", "viaduct-viewers")
	if code, out := check(csrf, `{"subjects":["user:alice@example.com"],"host":"example.com","port":443,"protocol":"tcp"}`); code != http.StatusOK || !out.Decision.Allow {
		t.Fatalf("viewer simulation = %d %+v", code, out)
	}
	if resp, _ := e.req(http.MethodGet, "/admin/api/policies/check", "", nil); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET check = %d, want 405", resp.StatusCode)
	}
	if resp, _ := e.req(http.MethodPost, "/admin/api/policies/check", `{}`, map[string]string{"Content-Type": "application/json"}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("check without CSRF = %d, want 403", resp.StatusCode)
	}
	if resp, _ := e.req(http.MethodPost, "/admin/api/policies/check", `{}`, map[string]string{"Content-Type": "application/json", "X-CSRF-Token": csrf, "Origin": "https://evil.example"}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin check = %d, want 403", resp.StatusCode)
	}
	if resp, _ := e.req(http.MethodPost, "/admin/api/policies/check", `{}`, map[string]string{"Content-Type": "text/plain", "X-CSRF-Token": csrf}); resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("check text/plain = %d, want 415", resp.StatusCode)
	}
	if resp, _ := e.req(http.MethodPost, "/admin/api/policies/check", `{"host":"example.com","port":443,"extra":true}`, jsonHeaders(csrf, nil)); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("check unknown field = %d, want 400", resp.StatusCode)
	}
	big := `{"subjects":["user:alice@example.com"],"host":"` + strings.Repeat("a", maxPolicyCheckReq) + `","port":443,"protocol":"tcp"}`
	if resp, _ := e.req(http.MethodPost, "/admin/api/policies/check", big, jsonHeaders(csrf, nil)); resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized check = %d, want 413", resp.StatusCode)
	}
	fresh := newTestEnv(t, nil)
	if resp, _ := fresh.req(http.MethodPost, "/admin/api/policies/check", `{}`, map[string]string{"Content-Type": "application/json"}); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated check = %d, want 401", resp.StatusCode)
	}
}

func TestDurableSessionsSurviveRestartAndLogout(t *testing.T) {
	e := newTestEnv(t, func(c *config.AdminConfig) {
		c.SessionStore = filepath.Join(filepath.Dir(c.PolicyFile), "admin-sessions.json")
	})
	csrf := e.loginAdmin("alice@example.com", "viaduct-admins")

	tsURL, err := url.Parse(e.ts.URL + "/admin/")
	if err != nil {
		t.Fatal(err)
	}
	var rawCookie string
	for _, c := range e.client.Jar.Cookies(tsURL) {
		if c.Name == sessionCookieName {
			rawCookie = c.Value
		}
	}
	if rawCookie == "" {
		t.Fatal("login did not set a session cookie")
	}
	data, err := os.ReadFile(e.cfg.SessionStore)
	if err != nil {
		t.Fatalf("read session store: %v", err)
	}
	if strings.Contains(string(data), rawCookie) {
		t.Fatal("session store contains the raw bearer cookie token")
	}
	if !strings.Contains(string(data), sessionKey(rawCookie)) {
		t.Fatal("session store does not contain the hashed session id")
	}
	if info, err := os.Stat(e.cfg.SessionStore); err == nil && runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("session store mode = %o, want 600", info.Mode().Perm())
	}

	// A fresh server with empty memory must accept the persisted session.
	swapAdmin := func() {
		t.Helper()
		srv, err := New(e.cfg, e.engine, e.auditLog, slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err != nil {
			t.Fatalf("restart admin.New: %v", err)
		}
		e.ts.Config.Handler = srv
	}
	swapAdmin()
	resp, body := e.req(http.MethodGet, "/admin/api/me", "", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"email":"alice@example.com"`) {
		t.Fatalf("me after restart = %d %s", resp.StatusCode, body)
	}

	// Logout must remove the durable record, so another restart stays logged out.
	resp, body = e.req(http.MethodPost, "/admin/logout", "", map[string]string{
		"X-CSRF-Token": csrf, "Origin": e.ts.URL,
	})
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("logout = %d %s", resp.StatusCode, body)
	}
	swapAdmin()
	if resp, _ := e.req(http.MethodGet, "/admin/api/me", "", nil); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("me after logout and restart = %d, want 401", resp.StatusCode)
	}
}

func TestDurableSessionStoreValidationAndExpiry(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.json")
	if err := policy.SaveFile(policyPath, &policy.Set{Version: policy.Version, Rules: []policy.Rule{}}); err != nil {
		t.Fatal(err)
	}
	al, err := audit.Open(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer al.Close()
	engine, err := policy.LoadFile(policyPath, al)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.AdminConfig{
		Listen: "127.0.0.1:0", PolicyFile: policyPath, SessionTTLSeconds: 60,
		SessionStore: filepath.Join(dir, "sessions.json"),
		OIDC: config.OIDCConfig{
			Issuer: "https://idp.example.com", ClientID: "viaduct",
			RedirectURL: "https://admin.example.com/admin/callback",
		},
	}
	writeStore := func(sf sessionStoreFile) {
		t.Helper()
		b, err := json.Marshal(sf)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfg.SessionStore, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	// Corrupt JSON, wrong version and unknown roles fail closed.
	if err := os.WriteFile(cfg.SessionStore, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(cfg, engine, al, logger); err == nil {
		t.Fatal("corrupt session store was accepted")
	}
	writeStore(sessionStoreFile{Version: 99})
	if _, err := New(cfg, engine, al, logger); err == nil {
		t.Fatal("unsupported session store version was accepted")
	}
	writeStore(sessionStoreFile{Version: sessionStoreVersion, Sessions: []*session{{
		ID: sessionKey("raw"), Principal: Principal{Subject: "sub", Roles: []string{"superuser"}},
		CSRF: "csrf", Expires: time.Now().Add(time.Hour),
	}}})
	if _, err := New(cfg, engine, al, logger); err == nil {
		t.Fatal("session with an unknown role was accepted")
	}

	// Expired sessions are dropped on load and the pruned file is rewritten.
	writeStore(sessionStoreFile{Version: sessionStoreVersion, Sessions: []*session{
		{ID: sessionKey("expired"), Principal: Principal{Subject: "old", Roles: []string{rbac.RoleViewer}}, CSRF: "c1", Expires: time.Now().Add(-time.Minute)},
		{ID: sessionKey("live"), Principal: Principal{Subject: "new", Roles: []string{rbac.RoleViewer}}, CSRF: "c2", Expires: time.Now().Add(time.Hour)},
	}})
	srv, err := New(cfg, engine, al, logger)
	if err != nil {
		t.Fatalf("load mixed store: %v", err)
	}
	if len(srv.sessions) != 1 {
		t.Fatalf("loaded sessions = %d, want 1", len(srv.sessions))
	}
	pruned, err := os.ReadFile(cfg.SessionStore)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(pruned), sessionKey("expired")) || !strings.Contains(string(pruned), sessionKey("live")) {
		t.Fatalf("pruned store = %s", pruned)
	}
}

func TestAuditReadFilteringPaginationAndVerify(t *testing.T) {
	e := newTestEnv(t, nil)
	e.loginAdmin("alice@example.com", "viaduct-admins")

	resp, body := e.req(http.MethodGet, "/admin/api/audit?limit=2", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET audit = %d %s", resp.StatusCode, body)
	}
	var page auditReadResponse
	if err := json.Unmarshal([]byte(body), &page); err != nil {
		t.Fatalf("decode audit page: %v (%s)", err, body)
	}
	if page.Total < 1 || len(page.Events) > 2 || page.Limit != 2 || page.Order != "desc" {
		t.Fatalf("audit page = %+v", page)
	}
	if page.Events[0].Hash == "" || page.Events[0].Seq == 0 || page.Events[0].Event == "" {
		t.Fatalf("audit events lack chain fields: %+v", page.Events[0])
	}
	if strings.Contains(body, e.auditPath) {
		t.Fatalf("audit response leaked the log path: %s", body)
	}

	resp, body = e.req(http.MethodGet, "/admin/api/audit?event=admin.login&outcome=ok&limit=10", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("filtered audit = %d %s", resp.StatusCode, body)
	}
	var filtered auditReadResponse
	if err := json.Unmarshal([]byte(body), &filtered); err != nil {
		t.Fatal(err)
	}
	if filtered.Total < 1 {
		t.Fatalf("filtered audit total = %d", filtered.Total)
	}
	for _, ev := range filtered.Events {
		if ev.Event != "admin.login" || ev.Outcome != "ok" {
			t.Fatalf("filter returned unexpected event: %+v", ev)
		}
	}

	resp, body = e.req(http.MethodGet, "/admin/api/audit?order=asc&limit=1000", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("ascending audit = %d %s", resp.StatusCode, body)
	}
	var all auditReadResponse
	if err := json.Unmarshal([]byte(body), &all); err != nil {
		t.Fatal(err)
	}
	for i := 1; i < len(all.Events); i++ {
		if all.Events[i].Time.Before(all.Events[i-1].Time) {
			t.Fatalf("ascending order broken at %d: %s before %s", i, all.Events[i].Time, all.Events[i-1].Time)
		}
	}
	if !e.hasAudit("admin.audit_read", "ok") {
		t.Fatal("audit read was not self-audited")
	}

	resp, body = e.req(http.MethodGet, "/admin/api/audit/verify", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("verify audit = %d %s", resp.StatusCode, body)
	}
	var verify auditVerifyResponse
	if err := json.Unmarshal([]byte(body), &verify); err != nil {
		t.Fatal(err)
	}
	if !verify.OK || len(verify.Segments) == 0 {
		t.Fatalf("verify response = %+v", verify)
	}
	cur := verify.Segments[0]
	if cur.Name != "current" || !cur.Present || !cur.OK || cur.Entries < 1 || cur.Head == "" {
		t.Fatalf("current segment = %+v", cur)
	}
	if strings.Contains(body, e.auditPath) {
		t.Fatalf("verify response leaked the log path: %s", body)
	}
	if !e.hasAudit("admin.audit_verify", "ok") {
		t.Fatal("audit verification was not self-audited")
	}

	badQueries := []string{
		"?limit=0", "?limit=1001", "?limit=abc", "?offset=-1", "?order=random",
		"?since=nope", "?since=2026-12-24T10:00:00Z&until=2026-12-24T09:00:00Z",
		"?event=" + strings.Repeat("a", 257),
	}
	for _, q := range badQueries {
		if resp, body := e.req(http.MethodGet, "/admin/api/audit"+q, "", nil); resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("GET audit %s = %d %s, want 400", q, resp.StatusCode, body)
		}
	}
	if resp, _ := e.req(http.MethodPost, "/admin/api/audit", "{}", map[string]string{"Content-Type": "application/json"}); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST audit = %d, want 405", resp.StatusCode)
	}
	if resp, _ := e.req(http.MethodPost, "/admin/api/audit/verify", "{}", map[string]string{"Content-Type": "application/json"}); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST audit verify = %d, want 405", resp.StatusCode)
	}

	// Viewer is denied both endpoints; auditor can read and verify.
	viewer := newTestEnv(t, nil)
	viewer.loginAdmin("viewer@example.com", "viaduct-viewers")
	for _, p := range []string{"/admin/api/audit", "/admin/api/audit/verify"} {
		if resp, _ := viewer.req(http.MethodGet, p, "", nil); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("viewer GET %s = %d, want 403", p, resp.StatusCode)
		}
	}
	if !viewer.hasAudit("admin.access_denied", "denied") {
		t.Fatal("viewer audit denial was not audited")
	}
	auditor := newTestEnv(t, nil)
	auditor.loginAdmin("auditor@example.com", "viaduct-auditors")
	if resp, body := auditor.req(http.MethodGet, "/admin/api/audit", "", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("auditor GET audit = %d %s", resp.StatusCode, body)
	}
	if resp, body := auditor.req(http.MethodGet, "/admin/api/audit/verify", "", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("auditor GET audit verify = %d %s", resp.StatusCode, body)
	}
	anon := newTestEnv(t, nil)
	if resp, _ := anon.req(http.MethodGet, "/admin/api/audit", "", nil); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous audit = %d, want 401", resp.StatusCode)
	}
}

func TestVerifyRetainedDetectsTampering(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	al, err := audit.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	al.Log(audit.Event{Event: "auth.success", Outcome: "ok", Node: "node-1"})
	al.Log(audit.Event{Event: "auth.failed", Outcome: "denied", Node: "node-1"})
	_ = al.Close()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(raw), `"auth.success"`, `"auth.failed"`, 1)
	if err := os.WriteFile(path, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	rep := verifyRetained(path)
	if rep.OK || len(rep.Segments) != 1 || !rep.Segments[0].Present || rep.Segments[0].OK || rep.Segments[0].Error == "" {
		t.Fatalf("tampered verification = %+v", rep)
	}
	if missing := verifyRetained(filepath.Join(t.TempDir(), "absent.jsonl")); missing.OK || len(missing.Segments) != 1 || missing.Segments[0].OK {
		t.Fatalf("missing verification = %+v", missing)
	}
}

func TestBreakGlassIssueAndOneTimeLogin(t *testing.T) {
	var bgPath string
	e := newTestEnv(t, func(c *config.AdminConfig) {
		bgPath = filepath.Join(t.TempDir(), "state", "break-glass.json")
		c.BreakGlassFile = bgPath
	})
	if _, _, err := IssueBreakGlass(bgPath, 30*time.Second); err == nil {
		t.Fatal("break-glass with a TTL under one minute was accepted")
	}
	if _, _, err := IssueBreakGlass(bgPath, 2*time.Hour); err == nil {
		t.Fatal("break-glass with a TTL over one hour was accepted")
	}
	if _, _, err := IssueBreakGlass("", time.Minute); err == nil {
		t.Fatal("break-glass with an empty path was accepted")
	}

	token, expires, err := IssueBreakGlass(bgPath, 15*time.Minute)
	if err != nil {
		t.Fatalf("IssueBreakGlass: %v", err)
	}
	if token == "" || !expires.After(time.Now()) || expires.After(time.Now().Add(16*time.Minute)) {
		t.Fatalf("token/expiry invalid: expires=%v", expires)
	}
	data, err := os.ReadFile(bgPath)
	if err != nil {
		t.Fatalf("read break-glass file: %v", err)
	}
	if strings.Contains(string(data), token) || !strings.Contains(string(data), sessionKey(token)) {
		t.Fatalf("break-glass file must store only the token hash: %s", data)
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(bgPath); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("break-glass file mode = %v err=%v, want 600", info, err)
		}
	}

	// A wrong token must not consume the issued one.
	resp, body := e.req(http.MethodPost, "/admin/break-glass", `{"token":"wrong-token"}`, map[string]string{"Content-Type": "application/json"})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong token = %d %s, want 401", resp.StatusCode, body)
	}
	if _, err := os.Stat(bgPath); err != nil {
		t.Fatalf("wrong token consumed the issued file: %v", err)
	}

	resp, body = e.req(http.MethodPost, "/admin/break-glass", `{"token":"`+token+`"}`, map[string]string{"Content-Type": "application/json"})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"role":"owner"`) {
		t.Fatalf("valid break-glass = %d %s", resp.StatusCode, body)
	}
	if _, err := os.Stat(bgPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("consumed break-glass file still exists: %v", err)
	}
	resp, body = e.req(http.MethodGet, "/admin/api/me", "", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"subject":"local:break-glass"`) || !strings.Contains(body, `"owner"`) {
		t.Fatalf("me after break-glass = %d %s", resp.StatusCode, body)
	}
	resp, body = e.req(http.MethodGet, "/admin/api/audit?limit=1", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("audit read as break-glass owner = %d %s", resp.StatusCode, body)
	}

	// Replaying the same token fails because the file was consumed.
	resp, body = e.req(http.MethodPost, "/admin/break-glass", `{"token":"`+token+`"}`, map[string]string{"Content-Type": "application/json"})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replayed token = %d %s, want 401", resp.StatusCode, body)
	}
	if !e.hasAudit("admin.break_glass", "ok") || !e.hasAudit("admin.break_glass", "denied") {
		t.Fatal("break-glass success and denial were not audited")
	}
	if strings.Contains(string(data), token) {
		t.Fatal("break-glass file contains the raw token")
	}
}

func TestBreakGlassExpiryMethodsOriginAndDisabled(t *testing.T) {
	// Disabled when no file is configured.
	off := newTestEnv(t, nil)
	resp, body := off.req(http.MethodPost, "/admin/break-glass", `{"token":"x"}`, map[string]string{"Content-Type": "application/json"})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("disabled break-glass = %d %s, want 401", resp.StatusCode, body)
	}
	if resp, _ := off.req(http.MethodGet, "/admin/break-glass", "", nil); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET break-glass = %d, want 405", resp.StatusCode)
	}
	if resp, _ := off.req(http.MethodPost, "/admin/break-glass", `{"token":"x"}`, map[string]string{"Content-Type": "text/plain"}); resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("text/plain break-glass = %d, want 415", resp.StatusCode)
	}
	if resp, _ := off.req(http.MethodPost, "/admin/break-glass", `{"token":"x"}`, map[string]string{
		"Content-Type": "application/json", "Origin": "https://evil.example",
	}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin break-glass = %d, want 403", resp.StatusCode)
	}
	if resp, _ := off.req(http.MethodPost, "/admin/break-glass", `{"token":"x"}`, map[string]string{"Content-Type": "application/json"}); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("GET break-glass = %d, want 401", resp.StatusCode)
	}

	var bgPath string
	e := newTestEnv(t, func(c *config.AdminConfig) {
		bgPath = filepath.Join(t.TempDir(), "break-glass.json")
		c.BreakGlassFile = bgPath
	})
	token, _, err := IssueBreakGlass(bgPath, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	e.srv.now = func() time.Time { return time.Now().Add(2 * time.Minute) }
	resp, body = e.req(http.MethodPost, "/admin/break-glass", `{"token":"`+token+`"}`, map[string]string{"Content-Type": "application/json"})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expired break-glass = %d %s, want 401", resp.StatusCode, body)
	}
	if _, err := os.Stat(bgPath); err != nil {
		t.Fatalf("expired token attempt removed the file: %v", err)
	}

	// Malformed or unapproved files fail closed.
	good := breakGlassFile{
		Version: breakGlassVersion, TokenHash: sessionKey(token), Role: rbac.RoleOwner,
		CreatedAt: time.Now(), Expires: time.Now().Add(time.Minute),
	}
	bad := []breakGlassFile{
		{Version: 2, TokenHash: good.TokenHash, Role: good.Role, CreatedAt: good.CreatedAt, Expires: good.Expires},
		{Version: breakGlassVersion, TokenHash: "short", Role: good.Role, CreatedAt: good.CreatedAt, Expires: good.Expires},
		{Version: breakGlassVersion, TokenHash: good.TokenHash, Role: rbac.RoleAdmin, CreatedAt: good.CreatedAt, Expires: good.Expires},
		{Version: breakGlassVersion, TokenHash: good.TokenHash, Role: good.Role, CreatedAt: good.CreatedAt, Expires: good.CreatedAt.Add(2 * time.Hour)},
		{Version: breakGlassVersion, TokenHash: good.TokenHash, Role: good.Role, CreatedAt: good.CreatedAt},
	}
	for i, bf := range bad {
		if err := writeBreakGlass(bgPath, bf); err != nil {
			t.Fatal(err)
		}
		if _, err := readBreakGlass(bgPath); err == nil {
			t.Fatalf("bad break-glass file %d was accepted", i)
		}
	}
	if err := os.WriteFile(bgPath, []byte(`{"version":1,"token_hash":"`+good.TokenHash+`","role":"owner","created_at":"2026-01-01T00:00:00Z","expires":"2026-01-01T01:00:00Z","extra":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readBreakGlass(bgPath); err == nil {
		t.Fatal("break-glass file with unknown fields was accepted")
	}
}

func TestBreakGlassRateLimitPerIP(t *testing.T) {
	var bgPath string
	e := newTestEnv(t, func(c *config.AdminConfig) {
		bgPath = filepath.Join(t.TempDir(), "break-glass.json")
		c.BreakGlassFile = bgPath
	})
	base := time.Now()
	e.srv.breakGlassLimit = newFailureLimiter(2, time.Minute)
	e.srv.breakGlassLimit.now = func() time.Time { return base }
	e.srv.now = func() time.Time { return base }
	token, _, err := IssueBreakGlass(bgPath, 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	// IssueBreakGlass wrote the real expiry; pin a token valid at base.
	bf, err := readBreakGlass(bgPath)
	if err != nil {
		t.Fatal(err)
	}
	bf.Expires = base.Add(time.Hour)
	if err := writeBreakGlass(bgPath, *bf); err != nil {
		t.Fatal(err)
	}
	headers := map[string]string{"Content-Type": "application/json"}
	for i := 0; i < 2; i++ {
		if resp, _ := e.req(http.MethodPost, "/admin/break-glass", `{"token":"wrong"}`, headers); resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("wrong token %d = %d, want 401", i, resp.StatusCode)
		}
	}
	resp, body := e.req(http.MethodPost, "/admin/break-glass", `{"token":"`+token+`"}`, headers)
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("rate-limited valid token = %d %s, want 429 with Retry-After", resp.StatusCode, body)
	}
	if _, err := os.Stat(bgPath); err != nil {
		t.Fatalf("rate-limited attempt consumed the token file: %v", err)
	}
	base = base.Add(2 * time.Minute)
	resp, body = e.req(http.MethodPost, "/admin/break-glass", `{"token":"`+token+`"}`, headers)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid token after limit expiry = %d %s", resp.StatusCode, body)
	}
}

func TestAdminLoginFailuresRateLimitedPerIP(t *testing.T) {
	e := newTestEnv(t, nil)
	base := time.Now()
	e.srv.loginLimiter = newFailureLimiter(2, time.Minute)
	e.srv.loginLimiter.now = func() time.Time { return base }
	for i := 0; i < 2; i++ {
		if resp, _ := e.req(http.MethodGet, "/admin/callback?state=bad", "", nil); resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("bad callback %d = %d, want 400", i, resp.StatusCode)
		}
	}
	resp, body := e.req(http.MethodGet, "/admin/login", "", nil)
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("rate-limited login = %d %s, want 429 with Retry-After", resp.StatusCode, body)
	}
	if !e.hasAudit("admin.login", "denied") {
		t.Fatal("rate-limited login was not audited")
	}
	base = base.Add(2 * time.Minute)
	resp, _ = e.req(http.MethodGet, "/admin/login", "", nil)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("login after limit expiry = %d, want 302", resp.StatusCode)
	}
}

func TestConsoleSimulationUI(t *testing.T) {
	e := newTestEnv(t, nil)
	_, html := e.req(http.MethodGet, "/admin/", "", nil)
	for _, want := range []string{"Test a connection", `id="sim-subjects"`, `id="sim-run"`, `id="sim-result"`, "Audit log", `id="audit-load"`, `id="audit-verify"`, `id="audit-list"`, "Local break-glass", `id="break-glass-token"`, `id="break-glass-submit"`} {
		if !strings.Contains(html, want) {
			t.Fatalf("console HTML missing %q", want)
		}
	}
	_, js := e.req(http.MethodGet, "/admin/assets/app.js", "", nil)
	for _, want := range []string{"/admin/api/policies/check", "simRunEl.addEventListener", "simResultEl.textContent", "X-CSRF-Token", "/admin/api/audit", "/admin/api/audit/verify", "auditListEl.appendChild", "/admin/break-glass", "breakGlassTokenEl.value = \"\""} {
		if !strings.Contains(js, want) {
			t.Fatalf("console JS missing %q", want)
		}
	}
	if strings.Contains(js, "innerHTML") {
		t.Fatal("console JS must not use innerHTML")
	}
}
