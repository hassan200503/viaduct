package wizard

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hassan200503/viaduct/internal/config"
	"github.com/hassan200503/viaduct/internal/secure"
)

func TestRunGeneratesUsableSetup(t *testing.T) {
	out := t.TempDir()
	opts := Options{
		Out:       out,
		RelayHost: "relay.test",
		RelayIPs:  []string{"127.0.0.1"},
	}
	if err := Run(opts); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"ca.pem", "ca-key.pem", "relay.pem", "relay-key.pem", "agent.pem",
		"agent-key.pem", "client.pem", "client-key.pem", "relay.json",
		"agent.json", "client.json", "README.txt",
	} {
		if _, err := os.Stat(filepath.Join(out, name)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}

	relayCfg, err := config.LoadRelay(filepath.Join(out, "relay.json"))
	if err != nil {
		t.Fatal(err)
	}
	agentCfg, err := config.LoadAgent(filepath.Join(out, "agent.json"))
	if err != nil {
		t.Fatal(err)
	}
	clientCfg, err := config.LoadClient(filepath.Join(out, "client.json"))
	if err != nil {
		t.Fatal(err)
	}
	if relayCfg.AgentToken != agentCfg.Token {
		t.Fatal("relay and agent tokens do not match")
	}
	if relayCfg.ClientToken != clientCfg.Token {
		t.Fatal("relay and client tokens do not match")
	}
	agentKey, err := agentCfg.E2EKeyBytes()
	if err != nil {
		t.Fatal(err)
	}
	clientKey, err := clientCfg.E2EKeyBytes()
	if err != nil {
		t.Fatal(err)
	}
	if len(agentKey) != secure.KeyLen || string(agentKey) != string(clientKey) {
		t.Fatal("agent and client E2E keys do not match")
	}

	rawRelay, err := os.ReadFile(filepath.Join(out, "relay.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawRelay), "e2e_key") {
		t.Fatal("relay config contains the E2E key")
	}

	caPEM, err := os.ReadFile(filepath.Join(out, "ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("could not parse CA")
	}
	relayPEM, err := os.ReadFile(filepath.Join(out, "relay.pem"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(relayPEM)
	if block == nil {
		t.Fatal("could not decode relay certificate")
	}
	relayCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := relayCert.Verify(x509.VerifyOptions{
		Roots: pool, DNSName: "relay.test",
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		t.Fatalf("relay certificate does not cover relay.test: %v", err)
	}
	if _, err := relayCert.Verify(x509.VerifyOptions{
		Roots: pool, DNSName: "127.0.0.1",
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		t.Fatalf("relay certificate does not cover 127.0.0.1: %v", err)
	}

	if err := Run(opts); err == nil {
		t.Fatal("second run without Force should fail")
	}
	opts.Force = true
	if err := Run(opts); err != nil {
		t.Fatalf("forced run: %v", err)
	}
}

func TestRunValidation(t *testing.T) {
	if err := Run(Options{Out: t.TempDir()}); err == nil {
		t.Fatal("missing relay host should fail")
	}
	if err := Run(Options{Out: t.TempDir(), RelayHost: "relay.test", RelayIPs: []string{"not-an-ip"}}); err == nil {
		t.Fatal("invalid relay IP should fail")
	}
	if err := Run(Options{Out: t.TempDir(), RelayHost: "relay.test", SocksListen: "nope"}); err == nil {
		t.Fatal("invalid listen address should fail")
	}
	if err := Run(Options{Out: t.TempDir(), RelayHost: "relay.test", HTTPProxyListen: "nope"}); err == nil {
		t.Fatal("invalid HTTP proxy listen address should fail")
	}
	if err := Run(Options{Out: t.TempDir(), RelayHost: "relay.test", SystemProxy: true}); err == nil {
		t.Fatal("system proxy without HTTP proxy listen should fail")
	}
	if err := Run(Options{Out: t.TempDir(), RelayHost: "relay.test", HTTPProxyListen: "0.0.0.0:1081", SystemProxy: true}); err == nil {
		t.Fatal("system proxy with non-loopback HTTP proxy should fail")
	}
}

func TestRunHTTPProxyOptions(t *testing.T) {
	out := t.TempDir()
	opts := Options{
		Out:             out,
		RelayHost:       "relay.test",
		HTTPProxyListen: "127.0.0.1:11091",
		SystemProxy:     true,
	}
	if err := Run(opts); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadClient(filepath.Join(out, "client.json"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.HTTPProxyListen != "127.0.0.1:11091" || !cfg.SystemProxy {
		t.Fatalf("client HTTP proxy settings = %q / %v", cfg.HTTPProxyListen, cfg.SystemProxy)
	}
}
