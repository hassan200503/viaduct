package config

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hassan200503/viaduct/internal/auth"
)

func testToken(fill byte) string {
	return auth.Encode(bytes.Repeat([]byte{fill}, auth.TokenLen))
}

func testE2EKey(fill byte) string {
	return auth.Encode(bytes.Repeat([]byte{fill}, 32))
}

func writeConfig(t *testing.T, dir, name, body string) string {
	t.Helper()
	for _, f := range []string{"ca.pem", "cert.pem", "key.pem"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadRelay(t *testing.T) {
	dir := t.TempDir()
	path := writeConfig(t, dir, "relay.json", `{
		"role": "relay",
		"listen": "0.0.0.0:7443",
		"health_listen": "",
		"tls": {"ca": "ca.pem", "cert": "cert.pem", "key": "key.pem"},
		"agent_token": "`+testToken(1)+`",
		"client_token": "`+testToken(2)+`",
		"log_level": "DEBUG"
	}`)
	c, err := LoadRelay(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.HealthListen != "127.0.0.1:8081" {
		t.Fatalf("health listen = %q", c.HealthListen)
	}
	if c.LogLevel != "debug" {
		t.Fatalf("log level = %q", c.LogLevel)
	}
	if !filepath.IsAbs(c.TLS.CA) {
		t.Fatalf("CA path not absolute: %q", c.TLS.CA)
	}
	if _, err := c.AgentTokenBytes(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ClientTokenBytes(); err != nil {
		t.Fatal(err)
	}
}

func TestLoadAgentDerivesServerName(t *testing.T) {
	dir := t.TempDir()
	path := writeConfig(t, dir, "agent.json", `{
		"role": "agent",
		"relay": "relay.example.com:7443",
		"server_name": "",
		"tls": {"ca": "ca.pem", "cert": "cert.pem", "key": "key.pem"},
		"token": "`+testToken(3)+`",
		"e2e_key": "`+testE2EKey(4)+`",
		"stats_listen": "",
		"log_level": ""
	}`)
	c, err := LoadAgent(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.ServerName != "relay.example.com" {
		t.Fatalf("server name = %q", c.ServerName)
	}
	if c.StatsListen != "127.0.0.1:8082" {
		t.Fatalf("stats listen = %q", c.StatsListen)
	}
	if c.LogLevel != "info" {
		t.Fatalf("log level = %q", c.LogLevel)
	}
	if _, err := c.TokenBytes(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.E2EKeyBytes(); err != nil {
		t.Fatal(err)
	}
}

func TestLoadAgentDNSServer(t *testing.T) {
	dir := t.TempDir()
	path := writeConfig(t, dir, "agent.json", `{
		"role": "agent",
		"relay": "127.0.0.1:7443",
		"tls": {"ca": "ca.pem", "cert": "cert.pem", "key": "key.pem"},
		"token": "`+testToken(3)+`",
		"e2e_key": "`+testE2EKey(4)+`",
		"dns_server": "1.1.1.1:53"
	}`)
	c, err := LoadAgent(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.DNSServer != "1.1.1.1:53" {
		t.Fatalf("dns server = %q", c.DNSServer)
	}

	bad := writeConfig(t, dir, "bad.json", `{
		"role": "agent",
		"relay": "127.0.0.1:7443",
		"tls": {"ca": "ca.pem", "cert": "cert.pem", "key": "key.pem"},
		"token": "`+testToken(3)+`",
		"e2e_key": "`+testE2EKey(4)+`",
		"dns_server": "1.1.1.1"
	}`)
	if _, err := LoadAgent(bad); err == nil {
		t.Fatal("expected dns_server without port to be rejected")
	}
}

func TestLoadClientDefaults(t *testing.T) {
	dir := t.TempDir()
	path := writeConfig(t, dir, "client.json", `{
		"role": "client",
		"relay": "127.0.0.1:7443",
		"tls": {"ca": "ca.pem", "cert": "cert.pem", "key": "key.pem"},
		"token": "`+testToken(5)+`",
		"e2e_key": "`+testE2EKey(6)+`"
	}`)
	c, err := LoadClient(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.ServerName != "127.0.0.1" {
		t.Fatalf("server name = %q", c.ServerName)
	}
	if c.SOCKSListen != "127.0.0.1:1080" || c.DashboardListen != "127.0.0.1:8787" {
		t.Fatalf("listen defaults = %q / %q", c.SOCKSListen, c.DashboardListen)
	}
}

func TestLoadRejectsBadConfigs(t *testing.T) {
	cases := []struct {
		name string
		role string
		body string
	}{
		{"wrong role", "relay", `{"role":"agent","listen":"0.0.0.0:7443"}`},
		{"unknown field", "relay", `{"role":"relay","listen":"0.0.0.0:7443","typo":true}`},
		{"trailing data", "relay", `{"role":"relay","listen":"0.0.0.0:7443"} {}`},
		{"bad token", "relay", `{"role":"relay","listen":"0.0.0.0:7443","agent_token":"short","client_token":"` + testToken(2) + `"}`},
		{"bad port", "client", `{"role":"client","relay":"relay.test:0","token":"` + testToken(1) + `","e2e_key":"` + testE2EKey(2) + `"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := writeConfig(t, dir, "conf.json", tc.body)
			var err error
			switch tc.role {
			case "relay":
				_, err = LoadRelay(path)
			case "agent":
				_, err = LoadAgent(path)
			default:
				_, err = LoadClient(path)
			}
			if err == nil {
				t.Fatal("expected an error")
			}
		})
	}

	dir := t.TempDir()
	path := writeConfig(t, dir, "relay.json", `{"role":"relay","listen":"0.0.0.0:7443","tls":{"ca":"missing.pem","cert":"cert.pem","key":"key.pem"},"agent_token":"`+testToken(1)+`","client_token":"`+testToken(2)+`"}`)
	if _, err := LoadRelay(path); err == nil || !strings.Contains(err.Error(), "missing.pem") {
		t.Fatalf("missing TLS file error = %v", err)
	}
}

func TestLoadAgentMissingRelay(t *testing.T) {
	dir := t.TempDir()
	path := writeConfig(t, dir, "agent.json", `{"role":"agent","tls":{"ca":"ca.pem","cert":"cert.pem","key":"key.pem"},"token":"`+testToken(1)+`","e2e_key":"`+testE2EKey(2)+`"}`)
	if _, err := LoadAgent(path); err == nil {
		t.Fatal("expected an error for a missing relay address")
	}
}

// TestLoadRelayZrokValidation pins the all-or-nothing zrok enrollment
// contract: a relay advertising a private zrok share must also carry the
// local dial address and the account token, otherwise every installer it
// serves would silently fail its one-time `zrok2 enable` and the device could
// never reach the relay.
func TestLoadRelayZrokValidation(t *testing.T) {
	dir := t.TempDir()
	enrollBase := `"base_url":"https://wiz.example.test","relay_addr":"127.0.0.1:7443","server_name":"localhost",` +
		`"ca_cert":"ca.pem","ca_key":"ca.pem","e2e_key":"` + testE2EKey(3) + `","state_file":"tokens.json"`
	cases := []struct {
		name    string
		zrok    string
		wantErr string
	}{
		{"share_without_token", `"zrok_share":"relay","zrok_dial":"127.0.0.1:17445"`, "zrok_token"},
		{"token_without_share", `"zrok_token":"tok"`, "zrok_share"},
		{"dial_without_share", `"zrok_dial":"127.0.0.1:17445"`, "zrok_share"},
		{"dial_without_port", `"zrok_share":"relay","zrok_dial":"127.0.0.1","zrok_token":"tok"`, "host:port"},
		{"complete", `"zrok_share":"relay","zrok_dial":"127.0.0.1:17445","zrok_token":"tok"`, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := `{"role":"relay","listen":"0.0.0.0:7443",` +
				`"tls":{"ca":"ca.pem","cert":"cert.pem","key":"key.pem"},` +
				`"agent_token":"` + testToken(1) + `","client_token":"` + testToken(2) + `",` +
				`"enroll":{` + enrollBase + `,` + tc.zrok + `}}`
			path := writeConfig(t, dir, tc.name+".json", body)
			_, err := LoadRelay(path)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("LoadRelay: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want substring %q", err, tc.wantErr)
			}
		})
	}
}
