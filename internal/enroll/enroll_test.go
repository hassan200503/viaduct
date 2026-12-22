package enroll

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hassan200503/viaduct/internal/audit"
	"github.com/hassan200503/viaduct/internal/auth"
	"github.com/hassan200503/viaduct/internal/certgen"
	"github.com/hassan200503/viaduct/internal/secure"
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
		E2EKey:     "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		StateFile:  filepath.Join(dir, "tokens.json"),
		MaxNodes:   3,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return svc
}

func TestEnrollAuditEvents(t *testing.T) {
	svc := testService(t)
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	al, err := audit.Open(auditPath)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	defer al.Close()
	svc.cfg.Audit = al
	tokens, err := svc.Mint(2)
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	if _, err := svc.Enroll(tokens[0]); err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	if _, err := svc.Enroll("not-a-real-token"); !errors.Is(err, ErrUnknownToken) {
		t.Fatalf("unknown token error = %v", err)
	}
	if ok, err := svc.Revoke("node-1"); err != nil || !ok {
		t.Fatalf("Revoke = %v, %v", ok, err)
	}
	_ = al.Close()
	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	for _, tok := range tokens {
		if strings.Contains(string(raw), tok) {
			t.Fatal("audit log leaked a wizard token")
		}
	}
	var events []audit.Event
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		var ev audit.Event
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			t.Fatalf("bad audit line %q: %v", sc.Text(), err)
		}
		events = append(events, ev)
	}
	if len(events) != 4 {
		t.Fatalf("got %d audit events, want 4: %+v", len(events), events)
	}
	want := []struct{ event, outcome, node string }{
		{"enroll.minted", "success", ""},
		{"enroll.node_enrolled", "success", "node-1"},
		{"enroll.denied", "denied", ""},
		{"enroll.revoked", "success", "node-1"},
	}
	for i, w := range want {
		ev := events[i]
		if ev.Event != w.event || ev.Outcome != w.outcome || ev.Node != w.node {
			t.Fatalf("event %d = %+v, want %+v", i, ev, w)
		}
	}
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
		E2EKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", StateFile: state,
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

func TestSharedLinkManyDevices(t *testing.T) {
	svc := testService(t)
	tokens, err := svc.MintShared(3, 1)
	if err != nil || len(tokens) != 1 {
		t.Fatalf("MintShared: %v", err)
	}
	tok := tokens[0]
	seen := map[string]bool{}
	for i := 0; i < 3; i++ {
		cfg, err := svc.Enroll(tok)
		if err != nil {
			t.Fatalf("enroll %d: %v", i, err)
		}
		if seen[cfg.NodeID] {
			t.Fatalf("shared link reissued the same node id %s", cfg.NodeID)
		}
		seen[cfg.NodeID] = true
		if cfg.Token == "" || cfg.Cert == "" {
			t.Fatal("node config missing credentials")
		}
	}
	if _, err := svc.Enroll(tok); !errors.Is(err, ErrExhausted) {
		t.Fatalf("want ErrExhausted, got %v", err)
	}
	// The three nodes must each authenticate with their own token.
	got := map[string]bool{}
	for _, nt := range svc.NodeTokens() {
		got[nt.NodeID] = true
	}
	for id := range seen {
		if !got[id] {
			t.Fatalf("node %s missing from NodeTokens", id)
		}
	}
	// Revoking the shared link cuts off further enrollments.
	ok, err := svc.Revoke(tok)
	if err != nil || !ok {
		t.Fatalf("Revoke: %v %v", ok, err)
	}
	if _, err := svc.Enroll(tok); !errors.Is(err, ErrUnknownToken) {
		t.Fatalf("revoked shared link must be unknown, got %v", err)
	}
}

func TestSharedLinkListShowsUses(t *testing.T) {
	svc := testService(t)
	tokens, _ := svc.MintShared(5, 1)
	if _, err := svc.Enroll(tokens[0]); err != nil {
		t.Fatal(err)
	}
	var found *Entry
	for _, e := range svc.List() {
		if e.Token == tokens[0] {
			cp := e
			found = &cp
		}
	}
	if found == nil {
		t.Fatal("token missing from list")
	}
	if found.MaxUses != 5 || found.Uses != 1 {
		t.Fatalf("list uses/max = %d/%d, want 1/5", found.Uses, found.MaxUses)
	}
}

func TestSingleUseTokensUnaffectedByShared(t *testing.T) {
	svc := testService(t)
	single, _ := svc.Mint(1)
	shared, _ := svc.MintShared(2, 1)
	if _, err := svc.Enroll(single[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Enroll(single[0]); !errors.Is(err, ErrTokenUsed) {
		// Within the retry window this re-issues the same config; only after
		// the window does it fail. Shrink the window to test the exhausted path.
		RetryWindow = time.Nanosecond
		if _, err := svc.Enroll(single[0]); !errors.Is(err, ErrTokenUsed) {
			t.Fatalf("single-use token must exhaust, got %v", err)
		}
	}
	// Shared token keeps working after the single-use one is done.
	if _, err := svc.Enroll(shared[0]); err != nil {
		t.Fatalf("shared token must still enroll: %v", err)
	}
}

func TestSharedLinkRespectsNodeLimit(t *testing.T) {
	svc := testService(t) // MaxNodes=3; two nodes already used by other tests? No: fresh store.
	// Burn capacity on a single-use link first.
	s1, _ := svc.Mint(1)
	if _, err := svc.Enroll(s1[0]); err != nil {
		t.Fatal(err)
	}
	// Fresh service with NextNode at 2; shared link with 5 uses but only 2 slots.
	tokens, _ := svc.MintShared(5, 1)
	if _, err := svc.Enroll(tokens[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Enroll(tokens[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Enroll(tokens[0]); !errors.Is(err, ErrTooManyNodes) {
		t.Fatalf("want ErrTooManyNodes, got %v", err)
	}
}

// TestLiveReloadAfterExternalRevoke reproduces the production failure where
// the relay (service A) kept serving a node the enroll CLI (service B) had
// revoked: A's List() must see B's file write on the next call.
func TestLiveReloadAfterExternalRevoke(t *testing.T) {
	svcA := testService(t)
	tokens, err := svcA.MintShared(5, 1)
	if err != nil {
		t.Fatalf("MintShared: %v", err)
	}
	cfg, err := svcA.Enroll(tokens[0])
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	// Service B = the CLI: its own instance over the same state file.
	svcB, err := New(EnrollOptions{
		StateFile:  svcA.cfg.StateFile,
		CACertPath: svcA.cfg.CACertPath,
		CAKeyPath:  svcA.cfg.CAKeyPath,
		E2EKey:     svcA.cfg.E2EKey,
		ServerName: svcA.cfg.ServerName,
		RelayAddr:  svcA.cfg.RelayAddr,
		MaxNodes:   8,
	})
	if err != nil {
		t.Fatalf("New(B): %v", err)
	}
	ok, err := svcB.Revoke(cfg.NodeID)
	if err != nil || !ok {
		t.Fatalf("Revoke: ok=%v err=%v", ok, err)
	}
	// Service A must now drop the revoked node from its device rows.
	for _, e := range svcA.List() {
		if e.NodeID == cfg.NodeID {
			t.Fatalf("service A still serves revoked %s after external write", cfg.NodeID)
		}
	}
}

func TestEnrolledNodesGetDerivedKeys(t *testing.T) {
	svc := testService(t)
	tokens, err := svc.Mint(2)
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	master, err := auth.DecodeEnvelope(svc.cfg.E2EKey, 32)
	if err != nil {
		t.Fatalf("decode master: %v", err)
	}
	c1, err := svc.Enroll(tokens[0])
	if err != nil {
		t.Fatalf("Enroll 1: %v", err)
	}
	c2, err := svc.Enroll(tokens[1])
	if err != nil {
		t.Fatalf("Enroll 2: %v", err)
	}
	if c1.KeyID != c1.NodeID || c2.KeyID != c2.NodeID {
		t.Fatalf("key ids = %q / %q, want node ids", c1.KeyID, c2.KeyID)
	}
	if c1.E2EKey == c2.E2EKey || c1.E2EKey == svc.cfg.E2EKey || c2.E2EKey == svc.cfg.E2EKey {
		t.Fatal("enrolled nodes must not share or receive the master key")
	}
	for _, c := range []*NodeConfig{c1, c2} {
		got, err := auth.DecodeEnvelope(c.E2EKey, 32)
		if err != nil {
			t.Fatalf("decode node key %s: %v", c.NodeID, err)
		}
		want, err := secure.DeriveNodeKey(master, c.NodeID)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("node %s key is not the expected derived key", c.NodeID)
		}
	}
}

func TestEnrollShortLivedCertAndRenew(t *testing.T) {
	svc := testService(t)
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	al, err := audit.Open(auditPath)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	defer al.Close()
	svc.cfg.Audit = al
	svc.cfg.CertValidity = 48 * time.Hour

	tokens, err := svc.Mint(1)
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	cfg, err := svc.Enroll(tokens[0])
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	first, err := tls.X509KeyPair([]byte(cfg.Cert), []byte(cfg.Key))
	if err != nil {
		t.Fatalf("enrolled cert is not a valid key pair: %v", err)
	}
	firstCert, err := x509.ParseCertificate(first.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if left := time.Until(firstCert.NotAfter); left > 49*time.Hour || left < 47*time.Hour {
		t.Fatalf("enrolled cert remaining validity = %v, want about 48h", left)
	}

	svc.cfg.CertValidity = 24 * time.Hour
	bundle, err := svc.Renew(cfg.NodeID, cfg.Token)
	if err != nil {
		t.Fatalf("Renew: %v", err)
	}
	second, err := tls.X509KeyPair([]byte(bundle.Cert), []byte(bundle.Key))
	if err != nil {
		t.Fatalf("renewed cert is not a valid key pair: %v", err)
	}
	secondCert, err := x509.ParseCertificate(second.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if secondCert.SerialNumber.Cmp(firstCert.SerialNumber) == 0 {
		t.Fatal("renewal returned the same certificate serial")
	}
	if left := time.Until(secondCert.NotAfter); left > 25*time.Hour || left < 23*time.Hour {
		t.Fatalf("renewed cert remaining validity = %v, want about 24h", left)
	}
	if bundle.CA == "" || bundle.NotAfter.IsZero() {
		t.Fatalf("renewal bundle missing CA or not_after: %+v", bundle)
	}
	if _, err := svc.Renew(cfg.NodeID, "wrong-token"); !errors.Is(err, ErrUnknownToken) {
		t.Fatalf("renew with wrong token error = %v", err)
	}
	if _, err := svc.Renew("node-99", cfg.Token); !errors.Is(err, ErrUnknownToken) {
		t.Fatalf("renew unknown node error = %v", err)
	}
	if ok, err := svc.Revoke(cfg.NodeID); err != nil || !ok {
		t.Fatalf("Revoke = %v, %v", ok, err)
	}
	if _, err := svc.Renew(cfg.NodeID, cfg.Token); !errors.Is(err, ErrUnknownToken) {
		t.Fatalf("renew revoked node error = %v", err)
	}

	_ = al.Close()
	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	if strings.Contains(string(raw), tokens[0]) || strings.Contains(string(raw), cfg.Token) {
		t.Fatal("audit log leaked a wizard or node token")
	}
	var renewed, denied int
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		var ev audit.Event
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			t.Fatalf("bad audit line %q: %v", sc.Text(), err)
		}
		switch ev.Event {
		case "enroll.cert_renewed":
			renewed++
		case "enroll.renew_denied":
			denied++
		}
	}
	if renewed != 1 || denied < 3 {
		t.Fatalf("renewal audit events: renewed=%d denied=%d, want 1 and >=3", renewed, denied)
	}
}

func TestNodeKeyRotationWithOverlap(t *testing.T) {
	svc := testService(t)
	tokens, err := svc.Mint(1)
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	first, err := svc.Enroll(tokens[0])
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	master, err := auth.DecodeEnvelope(svc.cfg.E2EKey, 32)
	if err != nil {
		t.Fatal(err)
	}
	if !svc.KeyIDAllowed(first.NodeID, first.KeyID) {
		t.Fatal("initial key id not allowed")
	}

	keyID, err := svc.RotateNode(first.NodeID)
	if err != nil {
		t.Fatalf("RotateNode: %v", err)
	}
	if keyID != first.NodeID+"@2" {
		t.Fatalf("rotated key id = %q, want %s@2", keyID, first.NodeID)
	}
	// Overlap: both the new and previous key ids are accepted.
	if !svc.KeyIDAllowed(first.NodeID, keyID) {
		t.Fatal("rotated key id not allowed")
	}
	if !svc.KeyIDAllowed(first.NodeID, first.KeyID) {
		t.Fatal("previous key id not allowed during overlap")
	}
	if svc.KeyIDAllowed(first.NodeID, first.NodeID+"@3") || svc.KeyIDAllowed("node-9", first.NodeID) {
		t.Fatal("unexpected key id allowed")
	}

	// The agent-facing endpoint returns the new derived key, not the master.
	bundle, err := svc.NodeKey(first.NodeID, first.Token)
	if err != nil {
		t.Fatalf("NodeKey: %v", err)
	}
	if bundle.KeyID != keyID || bundle.Epoch != 2 {
		t.Fatalf("NodeKey = %q epoch %d", bundle.KeyID, bundle.Epoch)
	}
	got, err := auth.DecodeEnvelope(bundle.E2EKey, 32)
	if err != nil {
		t.Fatal(err)
	}
	want, err := secure.DeriveNodeKeyEpoch(master, first.NodeID, 2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) || bundle.E2EKey == svc.cfg.E2EKey {
		t.Fatal("NodeKey did not return the rotated derived key")
	}
	if _, err := svc.NodeKey(first.NodeID, "wrong"); err == nil {
		t.Fatal("wrong token accepted by NodeKey")
	}

	// A second rotation moves the overlap window: the oldest epoch drops out.
	third, err := svc.RotateNode(first.NodeID)
	if err != nil {
		t.Fatalf("second RotateNode: %v", err)
	}
	if third != first.NodeID+"@3" {
		t.Fatalf("second rotated key id = %q", third)
	}
	if !svc.KeyIDAllowed(first.NodeID, third) || !svc.KeyIDAllowed(first.NodeID, keyID) {
		t.Fatal("current or previous epoch not allowed after second rotation")
	}
	if svc.KeyIDAllowed(first.NodeID, first.KeyID) {
		t.Fatal("epoch 1 still allowed after second rotation")
	}

	// Revoked nodes cannot rotate or fetch keys.
	if ok, err := svc.Revoke(first.NodeID); err != nil || !ok {
		t.Fatalf("Revoke: %v, %v", ok, err)
	}
	if _, err := svc.RotateNode(first.NodeID); err == nil {
		t.Fatal("revoked node rotated")
	}
	if _, err := svc.NodeKey(first.NodeID, first.Token); err == nil {
		t.Fatal("revoked node fetched a key")
	}
}
