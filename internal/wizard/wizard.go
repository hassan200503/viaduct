// Package wizard generates a complete, ready-to-distribute Viaduct setup.
package wizard

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/hassan200503/viaduct/internal/auth"
	"github.com/hassan200503/viaduct/internal/certgen"
	"github.com/hassan200503/viaduct/internal/config"
	"github.com/hassan200503/viaduct/internal/secure"
)

// Options controls setup generation.
type Options struct {
	Out               string
	RelayHost         string
	RelayIPs          []string
	RelayAddr         string
	RelayListen       string
	RelayHealthListen string
	SocksListen       string
	HTTPProxyListen   string
	DashboardListen   string
	SystemProxy       bool
	AgentStatsListen  string
	Force             bool
}

// Run generates the CA, certificates, tokens, end-to-end key and role configs.
func Run(opts Options) error {
	if strings.TrimSpace(opts.Out) == "" {
		return errors.New("wizard: output directory is required")
	}
	host := strings.TrimSpace(opts.RelayHost)
	if host == "" {
		return errors.New("wizard: --relay-host is required")
	}
	if opts.RelayAddr == "" {
		opts.RelayAddr = net.JoinHostPort(host, "7443")
	}
	if opts.RelayListen == "" {
		opts.RelayListen = "0.0.0.0:7443"
	}
	if opts.RelayHealthListen == "" {
		opts.RelayHealthListen = "127.0.0.1:8081"
	}
	if opts.SocksListen == "" {
		opts.SocksListen = "127.0.0.1:1080"
	}
	if opts.DashboardListen == "" {
		opts.DashboardListen = "127.0.0.1:8787"
	}
	if opts.AgentStatsListen == "" {
		opts.AgentStatsListen = "127.0.0.1:8082"
	}
	for _, a := range []struct{ name, addr string }{
		{"relay", opts.RelayAddr}, {"relay-listen", opts.RelayListen},
		{"relay-health-listen", opts.RelayHealthListen}, {"socks-listen", opts.SocksListen},
		{"dashboard-listen", opts.DashboardListen}, {"agent-stats-listen", opts.AgentStatsListen},
	} {
		if err := checkHostPort(a.addr); err != nil {
			return fmt.Errorf("wizard: --%s: %w", a.name, err)
		}
	}
	if opts.HTTPProxyListen != "" {
		if err := checkHostPort(opts.HTTPProxyListen); err != nil {
			return fmt.Errorf("wizard: --http-proxy-listen: %w", err)
		}
	}
	if opts.SystemProxy {
		if opts.HTTPProxyListen == "" {
			return errors.New("wizard: --http-proxy-listen is required when --system-proxy is enabled")
		}
		host, _, err := net.SplitHostPort(opts.HTTPProxyListen)
		if err != nil {
			return fmt.Errorf("wizard: --http-proxy-listen: %w", err)
		}
		ip := net.ParseIP(host)
		if !strings.EqualFold(host, "localhost") && (ip == nil || !ip.IsLoopback()) {
			return errors.New("wizard: --http-proxy-listen must use a loopback address when --system-proxy is enabled")
		}
	}

	ipList, dnsNames, err := parseRelayNames(host, opts.RelayIPs)
	if err != nil {
		return err
	}

	out := filepath.Clean(opts.Out)
	if info, err := os.Stat(out); err == nil {
		if !info.IsDir() {
			return fmt.Errorf("wizard: %s exists and is not a directory", out)
		}
		entries, err := os.ReadDir(out)
		if err != nil {
			return err
		}
		if len(entries) > 0 && !opts.Force {
			return fmt.Errorf("wizard: %s is not empty (use --force to overwrite generated files)", out)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.MkdirAll(out, 0o700); err != nil {
		return fmt.Errorf("wizard: create output directory: %w", err)
	}

	ca, err := certgen.NewCA("Viaduct Private CA")
	if err != nil {
		return err
	}
	relayLeaf, err := ca.NewLeaf(certgen.LeafOptions{
		CommonName: host,
		DNSNames:   dnsNames,
		IPs:        ipList,
		Server:     true,
	})
	if err != nil {
		return err
	}
	agentLeaf, err := ca.NewLeaf(certgen.LeafOptions{CommonName: "agent"})
	if err != nil {
		return err
	}
	clientLeaf, err := ca.NewLeaf(certgen.LeafOptions{CommonName: "client"})
	if err != nil {
		return err
	}

	agentToken, err := randomSecret(auth.TokenLen)
	if err != nil {
		return err
	}
	clientToken, err := randomSecret(auth.TokenLen)
	if err != nil {
		return err
	}
	e2eKey, err := randomSecret(secure.KeyLen)
	if err != nil {
		return err
	}

	files := map[string]struct {
		data []byte
		mode os.FileMode
	}{
		"ca.pem":         {ca.CertPEM, 0o644},
		"ca-key.pem":     {ca.KeyPEM, 0o600},
		"relay.pem":      {relayLeaf.CertPEM, 0o644},
		"relay-key.pem":  {relayLeaf.KeyPEM, 0o600},
		"agent.pem":      {agentLeaf.CertPEM, 0o644},
		"agent-key.pem":  {agentLeaf.KeyPEM, 0o600},
		"client.pem":     {clientLeaf.CertPEM, 0o644},
		"client-key.pem": {clientLeaf.KeyPEM, 0o600},
	}
	for name, f := range files {
		if err := certgen.WriteFile(filepath.Join(out, name), f.data, f.mode); err != nil {
			return err
		}
	}

	relayCfg := config.RelayConfig{
		Role:         "relay",
		Listen:       opts.RelayListen,
		HealthListen: opts.RelayHealthListen,
		TLS:          config.TLSFiles{CA: "ca.pem", Cert: "relay.pem", Key: "relay-key.pem"},
		AgentToken:   auth.Encode(agentToken),
		ClientToken:  auth.Encode(clientToken),
		LogLevel:     "info",
	}
	agentCfg := config.AgentConfig{
		Role:        "agent",
		Relay:       opts.RelayAddr,
		ServerName:  host,
		TLS:         config.TLSFiles{CA: "ca.pem", Cert: "agent.pem", Key: "agent-key.pem"},
		Token:       auth.Encode(agentToken),
		E2EKey:      auth.Encode(e2eKey),
		StatsListen: opts.AgentStatsListen,
		LogLevel:    "info",
	}
	clientCfg := config.ClientConfig{
		Role:            "client",
		Relay:           opts.RelayAddr,
		ServerName:      host,
		TLS:             config.TLSFiles{CA: "ca.pem", Cert: "client.pem", Key: "client-key.pem"},
		Token:           auth.Encode(clientToken),
		E2EKey:          auth.Encode(e2eKey),
		SOCKSListen:     opts.SocksListen,
		HTTPProxyListen: opts.HTTPProxyListen,
		DashboardListen: opts.DashboardListen,
		SystemProxy:     opts.SystemProxy,
		LogLevel:        "info",
	}
	for name, v := range map[string]any{"relay.json": relayCfg, "agent.json": agentCfg, "client.json": clientCfg} {
		b, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return fmt.Errorf("wizard: encode %s: %w", name, err)
		}
		b = append(b, '\n')
		if err := certgen.WriteFile(filepath.Join(out, name), b, 0o600); err != nil {
			return err
		}
	}
	if err := certgen.WriteFile(filepath.Join(out, "README.txt"), []byte(distributionText(opts)), 0o644); err != nil {
		return err
	}

	fmt.Printf("Viaduct setup written to %s\n\n", out)
	fmt.Println("Relay (VPS): copy relay.json, ca.pem, relay.pem, relay-key.pem")
	fmt.Println("Agent (Pi):  copy agent.json, ca.pem, agent.pem, agent-key.pem")
	fmt.Println("Client:      copy client.json, ca.pem, client.pem, client-key.pem")
	fmt.Println()
	fmt.Printf("Agent/Client connect to %s (TLS name %s)\n", opts.RelayAddr, strings.Join(append(dnsNames, ipStrings(ipList)...), ", "))
	fmt.Printf("Dashboard:   http://%s after starting the client\n", opts.DashboardListen)
	fmt.Println("Keep ca-key.pem offline; it can mint new node certificates.")
	return nil
}

func parseRelayNames(host string, extra []string) ([]net.IP, []string, error) {
	var ips []net.IP
	var dns []string
	if ip := net.ParseIP(host); ip != nil {
		ips = append(ips, ip)
	} else {
		dns = append(dns, host)
	}
	for _, raw := range extra {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		ip := net.ParseIP(raw)
		if ip == nil {
			return nil, nil, fmt.Errorf("wizard: --relay-ip %q is not an IP address", raw)
		}
		ips = append(ips, ip)
	}
	return ips, dns, nil
}

func ipStrings(ips []net.IP) []string {
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	return out
}

func randomSecret(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("wizard: generate random secret: %w", err)
	}
	return b, nil
}

func checkHostPort(addr string) error {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("invalid port %q", port)
	}
	return nil
}

func distributionText(opts Options) string {
	return fmt.Sprintf(`VIADUCT SETUP — KEEP THIS DIRECTORY PRIVATE
=========================================

Generated: %s

The directory contains a private CA, private keys, role tokens and the
end-to-end key. Never commit it to git and never place it in a public bucket.
Private key files are written with mode 0600 on Unix.

DISTRIBUTION (copy only the listed files to each machine):
  Relay (VPS):  relay.json  ca.pem  relay.pem  relay-key.pem
  Agent (Pi):   agent.json  ca.pem  agent.pem  agent-key.pem
  Client:       client.json ca.pem  client.pem client-key.pem

The relay MUST NOT receive the agent/client configuration files or the E2E key.
The relay config intentionally contains no e2e_key.

START:
  relay   : viaduct relay  -config relay.json
  agent   : viaduct agent  -config agent.json
  client  : viaduct client -config client.json
  dashboard: http://127.0.0.1:8787 (client machine, loopback only)

ROTATION:
  Re-run "viaduct init --out <new-dir> --relay-host %s" and redistribute.
  Rotating tokens/certs requires restarting all three roles.

CA KEY:
  ca-key.pem can mint new node certificates. After distribution, move it to
  offline storage. If it is lost, generate a completely new setup.

REMINDER:
  Confirm that always-on relaying is permitted on the university network
  before deploying the agent. See the repository legal note and RUNBOOK.md.
`, filepath.Base(filepath.Clean(opts.Out)), opts.RelayHost)
}
