package relay

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hassan200503/viaduct/internal/audit"
	"github.com/hassan200503/viaduct/internal/certgen"
	"github.com/hassan200503/viaduct/internal/config"
	"github.com/hassan200503/viaduct/internal/enroll"
	"github.com/hassan200503/viaduct/internal/link"
	"github.com/hassan200503/viaduct/internal/proto"
)

func readAuditEvents(t *testing.T, path string) []audit.Event {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open audit log: %v", err)
	}
	defer f.Close()
	var out []audit.Event
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var ev audit.Event
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			t.Fatalf("bad audit line %q: %v", sc.Text(), err)
		}
		out = append(out, ev)
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("scan audit log: %v", err)
	}
	return out
}

func TestAuthFailuresAreRateLimitedAndAudited(t *testing.T) {
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	f := startRelayWith(t, false, func(cfg *config.RelayConfig) {
		cfg.AuthMaxFailures = 2
		cfg.AuthFailureWindowSeconds = 60
		cfg.AuditLog = auditPath
	})
	tlsCfg, err := certgen.ClientTLSConfig(f.agentCert.cert, f.agentCert.key, f.agentCert.ca, "localhost")
	if err != nil {
		t.Fatalf("client tls: %v", err)
	}
	wrongToken := bytes.Repeat([]byte{'z'}, 32)
	for i := 0; i < 2; i++ {
		lnk, _, err := link.DialNode(context.Background(), tlsCfg, f.relayAddr, "agent", wrongToken, "")
		if err == nil {
			lnk.Close()
			t.Fatalf("attempt %d: wrong token accepted", i+1)
		}
	}
	// The next attempt is refused before a challenge is sent.
	lnk, _, err := link.DialNode(context.Background(), tlsCfg, f.relayAddr, "agent", wrongToken, "")
	if err == nil {
		lnk.Close()
		t.Fatal("attempt 3: rate-limited connection accepted")
	}
	// A correct token from the same blocked IP is refused until the window ends.
	f.srv.authLimiter.Reset(remoteIP("127.0.0.1:1"))
	validToken := bytes.Repeat([]byte{'a'}, 32)
	lnk, _, err = link.DialNode(context.Background(), tlsCfg, f.relayAddr, "agent", validToken, "")
	if err != nil {
		t.Fatalf("valid token after limiter reset: %v", err)
	}
	lnk.Close()

	f.stop()
	events := readAuditEvents(t, auditPath)
	failed, limited, succeeded := 0, 0, 0
	for _, ev := range events {
		switch ev.Event {
		case "auth.failed":
			failed++
		case "auth.rate_limited":
			limited++
		case "auth.success":
			succeeded++
		}
	}
	if failed != 2 {
		t.Fatalf("auth.failed events = %d, want 2 (events: %+v)", failed, events)
	}
	if limited < 1 {
		t.Fatalf("auth.rate_limited events = %d, want >= 1", limited)
	}
	if succeeded < 1 {
		t.Fatalf("auth.success events = %d, want >= 1", succeeded)
	}
}

func TestDashboardFailuresAreRateLimitedAndAudited(t *testing.T) {
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	al, err := audit.Open(auditPath)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	defer al.Close()
	s := &Server{
		cfg:         &config.RelayConfig{DashboardToken: "test-dashboard-token-1234567890"},
		log:         slog.New(slog.NewTextHandler(io.Discard, nil)),
		start:       time.Now(),
		audit:       al,
		dashLimiter: newFailureLimiter(2, time.Minute),
	}
	h := s.dashboardHandler()
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
		req.Header.Set("Authorization", "Bearer wrong")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: status = %d, want 401", i+1, rec.Code)
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	req.Header.Set("Authorization", "Bearer test-dashboard-token-1234567890")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("blocked request status = %d, want 429", rec.Code)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("blocked response missing Retry-After header")
	}

	// A different client IP is not blocked.
	req = httptest.NewRequest(http.MethodGet, "/api/status", nil)
	req.RemoteAddr = "10.9.9.9:5000"
	req.Header.Set("Authorization", "Bearer test-dashboard-token-1234567890")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("other IP status = %d, want 200", rec.Code)
	}

	_ = al.Close()
	events := readAuditEvents(t, auditPath)
	var failed, limited int
	for _, ev := range events {
		switch ev.Event {
		case "dashboard.auth_failed":
			failed++
		case "dashboard.rate_limited":
			limited++
		}
	}
	if failed != 2 || limited < 1 {
		t.Fatalf("events = %+v, want 2 auth_failed and >=1 rate_limited", events)
	}
}

func TestGeoLookupIsOffByDefault(t *testing.T) {
	s := &Server{
		cfg:      &config.RelayConfig{},
		log:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		geoCache: make(map[string]string),
	}
	s.register(&peer{role: "agent", nodeID: "n1", info: &proto.NodeInfo{PublicIP: "203.0.113.9"}})
	s.mu.Lock()
	_, cached := s.geoCache["203.0.113.9"]
	s.mu.Unlock()
	if cached {
		t.Fatal("geo lookup ran while geo_lookup is disabled")
	}
}

func TestHealthListenerHardening(t *testing.T) {
	s := &Server{
		cfg: &config.RelayConfig{},
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	h := s.healthHandler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /healthz = %d, want 200", rec.Code)
	}
	for _, name := range []string{"X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy"} {
		if rec.Header().Get(name) == "" {
			t.Fatalf("missing header %s", name)
		}
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/healthz", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /healthz = %d, want 405", rec.Code)
	}
}

func TestDashboardAuditDoesNotLeakToken(t *testing.T) {
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	al, err := audit.Open(auditPath)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	s := &Server{
		cfg:         &config.RelayConfig{DashboardToken: "super-secret-dashboard-token-12345"},
		log:         slog.New(slog.NewTextHandler(io.Discard, nil)),
		start:       time.Now(),
		audit:       al,
		dashLimiter: newFailureLimiter(10, time.Minute),
	}
	h := s.dashboardHandler()
	req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	req.Header.Set("Authorization", "Bearer super-secret-dashboard-token-12345")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	_ = al.Close()
	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	if strings.Contains(string(raw), "super-secret") {
		t.Fatal("audit log leaked the dashboard token")
	}
}

func TestNodeRenewHandler(t *testing.T) {
	dir := t.TempDir()
	ca, err := certgen.NewCA("viaduct-renew-test")
	if err != nil {
		t.Fatal(err)
	}
	caCert := filepath.Join(dir, "ca.pem")
	caKey := filepath.Join(dir, "ca-key.pem")
	if err := os.WriteFile(caCert, ca.CertPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caKey, ca.KeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(dir, "audit.jsonl")
	al, err := audit.Open(auditPath)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	defer al.Close()
	svc, err := enroll.New(enroll.EnrollOptions{
		BaseURL:      "https://wiz.example.test",
		RelayAddr:    "127.0.0.1:7443",
		ServerName:   "localhost",
		CACertPath:   caCert,
		CAKeyPath:    caKey,
		E2EKey:       "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		StateFile:    filepath.Join(dir, "tokens.json"),
		MaxNodes:     2,
		Audit:        al,
		CertValidity: 24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("enroll.New: %v", err)
	}
	tokens, err := svc.Mint(1)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := svc.Enroll(tokens[0])
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{
		cfg:    &config.RelayConfig{Enroll: &config.EnrollConfig{BinDir: t.TempDir()}},
		log:    slog.New(slog.NewTextHandler(io.Discard, nil)),
		enroll: svc,
		audit:  al,
	}
	h := s.healthHandler()
	do := func(method, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/node-renew", strings.NewReader(body))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	rec := do(http.MethodGet, "")
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /node-renew = %d, want 405", rec.Code)
	}
	good := `{"node_id":"` + cfg.NodeID + `","token":"` + cfg.Token + `"}`
	rec = do(http.MethodPost, good)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /node-renew = %d (%s), want 200", rec.Code, rec.Body.String())
	}
	var bundle enroll.CertBundle
	if err := json.Unmarshal(rec.Body.Bytes(), &bundle); err != nil {
		t.Fatalf("decode bundle: %v", err)
	}
	if bundle.Cert == "" || bundle.Key == "" || bundle.CA == "" || bundle.NotAfter.IsZero() {
		t.Fatalf("incomplete bundle: %+v", bundle)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("renewal response missing Cache-Control: no-store")
	}
	if rec := do(http.MethodPost, `{"node_id":"`+cfg.NodeID+`","token":"wrong"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("bad token status = %d, want 403", rec.Code)
	}
	if rec := do(http.MethodPost, `{"node_id":"`+cfg.NodeID+`"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("missing token status = %d, want 400", rec.Code)
	}
	_ = al.Close()
	events := readAuditEvents(t, auditPath)
	renewed, denied := 0, 0
	for _, ev := range events {
		switch ev.Event {
		case "enroll.cert_renewed":
			renewed++
		case "enroll.renew_denied":
			denied++
		}
	}
	if renewed != 1 || denied < 1 {
		t.Fatalf("renewal audit events: renewed=%d denied=%d", renewed, denied)
	}
	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), cfg.Token) || strings.Contains(string(raw), tokens[0]) {
		t.Fatal("audit log leaked a node or wizard token")
	}
}
