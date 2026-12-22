package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hassan200503/viaduct/internal/certgen"
	"github.com/hassan200503/viaduct/internal/config"
)

func TestAgentRenewsShortLivedCertificate(t *testing.T) {
	ca, err := certgen.NewCA("viaduct-agent-renew-test")
	if err != nil {
		t.Fatal(err)
	}
	// NotBefore is one hour in the past, so a 30 minute validity gives a 1.5h
	// lifetime with about 30 minutes left: below the one-third renewal mark.
	short, err := ca.NewLeaf(certgen.LeafOptions{CommonName: "agent", Validity: 30 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	long, err := ca.NewLeaf(certgen.LeafOptions{CommonName: "agent", Validity: 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath := filepath.Join(dir, "agent.pem")
	keyPath := filepath.Join(dir, "agent-key.pem")
	if err := os.WriteFile(certPath, short.CertPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, short.KeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	var calls int
	wantToken := base64.RawURLEncoding.EncodeToString([]byte("node-token"))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Path != "/node-renew" || r.Method != http.MethodPost {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		var p struct {
			NodeID string `json:"node_id"`
			Token  string `json:"token"`
		}
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil || p.NodeID != "node-1" || p.Token != wantToken {
			http.Error(w, "not accepted", http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{
			"cert":      string(long.CertPEM),
			"key":       string(long.KeyPEM),
			"ca":        string(ca.CertPEM),
			"not_after": long.Cert.NotAfter.Format(time.RFC3339),
		})
	}))
	defer srv.Close()

	a := &Agent{
		cfg: &config.AgentConfig{
			NodeID:  "node-1",
			PingURL: srv.URL,
			TLS:     config.TLSFiles{Cert: certPath, Key: keyPath},
		},
		token: []byte("node-token"),
		log:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	if !a.renewIfNeeded(context.Background()) {
		t.Fatal("renewIfNeeded reported failure")
	}
	if calls != 1 {
		t.Fatalf("renewal endpoint calls = %d, want 1", calls)
	}
	if !a.renewIfNeeded(context.Background()) {
		t.Fatal("fresh certificate should not need renewal")
	}
	if calls != 1 {
		t.Fatalf("fresh certificate triggered a renewal: calls = %d", calls)
	}
	kp, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatalf("renewed files are not a valid key pair: %v", err)
	}
	cert, err := x509.ParseCertificate(kp.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if left := time.Until(cert.NotAfter); left < 23*time.Hour {
		t.Fatalf("renewed certificate remaining validity = %v, want about 24h", left)
	}

	// A failed renewal leaves the previous certificate in place.
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "not accepted", http.StatusForbidden)
	}))
	defer bad.Close()
	if err := os.WriteFile(certPath, short.CertPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, short.KeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	a.cfg.PingURL = bad.URL
	if a.renewIfNeeded(context.Background()) {
		t.Fatal("failed renewal reported success")
	}
	after, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(short.CertPEM) {
		t.Fatal("failed renewal changed the certificate file")
	}
}

func TestCertReloaderUsesRenewedFile(t *testing.T) {
	ca, err := certgen.NewCA("viaduct-reloader-test")
	if err != nil {
		t.Fatal(err)
	}
	one, err := ca.NewLeaf(certgen.LeafOptions{CommonName: "agent"})
	if err != nil {
		t.Fatal(err)
	}
	two, err := ca.NewLeaf(certgen.LeafOptions{CommonName: "agent"})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath := filepath.Join(dir, "agent.pem")
	keyPath := filepath.Join(dir, "agent-key.pem")
	if err := os.WriteFile(certPath, one.CertPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, one.KeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	r := newCertReloader(certPath, keyPath)
	got, err := r.get(nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Certificate) == 0 || string(got.Certificate[0]) != string(one.Cert.Raw) {
		t.Fatal("reloader returned the wrong initial certificate")
	}
	// Move the mtime forward so the change is detected even on coarse clocks.
	later := time.Now().Add(2 * time.Second)
	if err := os.WriteFile(certPath, two.CertPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, two.KeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(certPath, later, later); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(keyPath, later, later); err != nil {
		t.Fatal(err)
	}
	got, err = r.get(nil)
	if err != nil {
		t.Fatal(err)
	}
	if string(got.Certificate[0]) != string(two.Cert.Raw) {
		t.Fatal("reloader did not pick up the renewed certificate")
	}
}
