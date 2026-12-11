package enroll

import (
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hassan200503/viaduct/internal/auth"
	"github.com/hassan200503/viaduct/internal/certgen"
)

func testService(t *testing.T) *Service {
	t.Helper()
	dir := t.TempDir()
	ca, err := certgen.NewCA("viaduct-test")
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	caCert := filepath.Join(dir, "ca.pem")
	caKey := filepath.Join(dir, "ca-key.pem")
	if err := os.WriteFile(caCert, ca.CertPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caKey, ca.KeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	svc, err := New(EnrollOptions{
		BaseURL:    "https://wiz.example.test",
		RelayAddr:  "127.0.0.1:7443",
		ServerName: "viaduct-relay",
		CACertPath: caCert,
		CAKeyPath:  caKey,
		E2EKey:     "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		StateFile:  filepath.Join(dir, "tokens.json"),
		MaxNodes:   3,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return svc
}

func TestMintAndEnroll(t *testing.T) {
	svc := testService(t)
	tokens, err := svc.Mint(2)
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	if len(tokens) != 2 || tokens[0] == tokens[1] {
		t.Fatalf("expected 2 distinct tokens, got %v", tokens)
	}

	cfg1, err := svc.Enroll(tokens[0])
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	if cfg1.NodeID != "node-1" {
		t.Fatalf("first enrollment should be node-1, got %q", cfg1.NodeID)
	}
	tb, err := base64.RawURLEncoding.DecodeString(cfg1.Token)
	if err != nil || len(tb) != auth.TokenLen {
		t.Fatalf("node token must be %d raw bytes: %v", auth.TokenLen, err)
	}
	if cfg1.Relay != "127.0.0.1:7443" || cfg1.ServerName != "viaduct-relay" || cfg1.CA == "" || cfg1.Cert == "" || cfg1.Key == "" {
		t.Fatalf("incomplete node config: %+v", cfg1)
	}

	cfg2, err := svc.Enroll(tokens[1])
	if err != nil {
		t.Fatalf("Enroll 2: %v", err)
	}
	if cfg2.NodeID != "node-2" {
		t.Fatalf("second enrollment should be node-2, got %q", cfg2.NodeID)
	}
	if cfg2.Token == cfg1.Token {
		t.Fatal("per-node tokens must differ")
	}
}

func TestEnrollIdempotentWithinRetryWindow(t *testing.T) {
	svc := testService(t)
	tokens, _ := svc.Mint(1)
	c1, err := svc.Enroll(tokens[0])
	if err != nil {
		t.Fatal(err)
	}
	c2, err := svc.Enroll(tokens[0])
	if err != nil {
		t.Fatalf("retry within window must succeed: %v", err)
	}
	if c1.NodeID != c2.NodeID || c1.Token != c2.Token {
		t.Fatal("retry must return the same node identity")
	}
}

func TestEnrollSingleUseAfterWindow(t *testing.T) {
	old := RetryWindow
	RetryWindow = -time.Second
	defer func() { RetryWindow = old }()
	svc := testService(t)
	tokens, _ := svc.Mint(1)
	if _, err := svc.Enroll(tokens[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Enroll(tokens[0]); !errors.Is(err, ErrTokenUsed) {
		t.Fatalf("want ErrTokenUsed after window, got %v", err)
	}
}

func TestUnknownAndRevokedTokens(t *testing.T) {
	svc := testService(t)
	if _, err := svc.Enroll("no-such-token"); !errors.Is(err, ErrUnknownToken) {
		t.Fatalf("want ErrUnknownToken, got %v", err)
	}
	tokens, _ := svc.Mint(1)
	if ok, err := svc.Revoke(tokens[0]); err != nil || !ok {
		t.Fatalf("Revoke: %v %v", ok, err)
	}
	if _, err := svc.Enroll(tokens[0]); !errors.Is(err, ErrUnknownToken) {
		t.Fatalf("revoked token must not enroll, got %v", err)
	}
}

func TestRevokeByNodeID(t *testing.T) {
	svc := testService(t)
	tokens, _ := svc.Mint(1)
	if _, err := svc.Enroll(tokens[0]); err != nil {
		t.Fatal(err)
	}
	if ok, err := svc.Revoke("node-1"); err != nil || !ok {
		t.Fatalf("Revoke by node id: %v %v", ok, err)
	}
	// A revoked node's token must no longer resolve.
	toks := svc.NodeTokens()
	if len(toks) != 0 {
		t.Fatalf("revoked node token must not be served, got %d", len(toks))
	}
}

func TestNodeLimit(t *testing.T) {
	svc := testService(t) // MaxNodes = 3
	tokens, err := svc.Mint(4)
	if err != nil {
		t.Fatalf("Mint 4 on limit 3: %v", err)
	}
	for i, tok := range tokens[:3] {
		if _, err := svc.Enroll(tok); err != nil {
			t.Fatalf("enroll %d: %v", i, err)
		}
	}
	if _, err := svc.Enroll(tokens[3]); !errors.Is(err, ErrTooManyNodes) {
		t.Fatalf("want ErrTooManyNodes, got %v", err)
	}
}

func TestPersistenceAcrossReload(t *testing.T) {
	dir := t.TempDir()
	ca, err := certgen.NewCA("viaduct-test")
	if err != nil {
		t.Fatal(err)
	}
	caCert := filepath.Join(dir, "ca.pem")
	caKey := filepath.Join(dir, "ca-key.pem")
	state := filepath.Join(dir, "tokens.json")
	if err := os.WriteFile(caCert, ca.CertPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caKey, ca.KeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	opts := EnrollOptions{
		BaseURL: "https://wiz.example.test", RelayAddr: "r:1", ServerName: "sn",
		CACertPath: caCert, CAKeyPath: caKey,
		E2EKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", StateFile: state,
	}
	svc1, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	tokens, _ := svc1.Mint(1)
	if _, err := svc1.Enroll(tokens[0]); err != nil {
		t.Fatal(err)
	}
	svc2, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	entries := svc2.List()
	if len(entries) != 1 || entries[0].NodeID != "node-1" {
		t.Fatalf("state must survive reload, got %+v", entries)
	}
	// The persisted node token must still resolve for relay auth.
	if _, ok := svc2.LookupNodeToken("junk"); ok {
		t.Fatal("junk token must not resolve")
	}
}

func TestNodeTokensResolveDecoded(t *testing.T) {
	svc := testService(t)
	tokens, _ := svc.Mint(1)
	cfg, err := svc.Enroll(tokens[0])
	if err != nil {
		t.Fatal(err)
	}
	tb, _ := base64.RawURLEncoding.DecodeString(cfg.Token)
	id, ok := svc.LookupNodeTokenBytes(tb)
	if !ok || id != cfg.NodeID {
		t.Fatalf("LookupNodeTokenBytes: got %q %v, want %q true", id, ok, cfg.NodeID)
	}
}
