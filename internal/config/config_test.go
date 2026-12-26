package config

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hassan200503/viaduct/internal/auth"
)

func TestRelayAuthLimitDefaultsAndDisable(t *testing.T) {
	c := &RelayConfig{}
	max, window := c.AuthLimit()
	if max != DefaultRelayAuthMaxFailures || window != DefaultAuthFailureWindow {
		t.Fatalf("defaults = (%d, %v), want (%d, %v)", max, window, DefaultRelayAuthMaxFailures, DefaultAuthFailureWindow)
	}
	c = &RelayConfig{AuthMaxFailures: -1, AuthFailureWindowSeconds: 60}
	max, window = c.AuthLimit()
	if max != 0 || window != time.Minute {
		t.Fatalf("disabled = (%d, %v), want (0, 1m)", max, window)
	}
	c = &RelayConfig{AuthMaxFailures: 3, AuthFailureWindowSeconds: 30}
	max, window = c.AuthLimit()
	if max != 3 || window != 30*time.Second {
		t.Fatalf("custom = (%d, %v), want (3, 30s)", max, window)
	}
}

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

func TestRelayDashboardTLSValidation(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{"dash.pem", "dash-key.pem"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	base := func(extra string) string {
		return `{"role":"relay","listen":"0.0.0.0:7443",` +
			`"tls":{"ca":"ca.pem","cert":"cert.pem","key":"key.pem"},` +
			`"agent_token":"` + testToken(1) + `","client_token":"` + testToken(2) + `"` + extra + `}`
	}
	dash := `,"dashboard_listen":"0.0.0.0:48451","dashboard_token":"abcdefghijklmnopqrstuvwxyz123456"`
	path := writeConfig(t, dir, "tls.json", base(dash+`,"dashboard_tls_cert":"dash.pem","dashboard_tls_key":"dash-key.pem"`))
	c, err := LoadRelay(path)
	if err != nil {
		t.Fatalf("valid dashboard TLS rejected: %v", err)
	}
	if !filepath.IsAbs(c.DashboardTLSCert) || !filepath.IsAbs(c.DashboardTLSKey) {
		t.Fatalf("dashboard TLS paths not resolved: %q %q", c.DashboardTLSCert, c.DashboardTLSKey)
	}
	// Both fields are required together.
	bad := writeConfig(t, dir, "one.json", base(dash+`,"dashboard_tls_cert":"dash.pem"`))
	if _, err := LoadRelay(bad); err == nil || !strings.Contains(err.Error(), "together") {
		t.Fatalf("missing key error = %v", err)
	}
	// A missing cert file fails at load time.
	missing := writeConfig(t, dir, "missing.json", base(dash+`,"dashboard_tls_cert":"nope.pem","dashboard_tls_key":"dash-key.pem"`))
	if _, err := LoadRelay(missing); err == nil || !strings.Contains(err.Error(), "dashboard_tls_cert") {
		t.Fatalf("missing cert error = %v", err)
	}
	// TLS without a listener is a configuration error.
	noListen := writeConfig(t, dir, "nolisten.json", base(`,"dashboard_tls_cert":"dash.pem","dashboard_tls_key":"dash-key.pem"`))
	if _, err := LoadRelay(noListen); err == nil || !strings.Contains(err.Error(), "dashboard_listen") {
		t.Fatalf("TLS without listener error = %v", err)
	}
}

func TestLoadRelayDashboardValidation(t *testing.T) {
	dir := t.TempDir()
	base := func(extra string) string {
		return `{"role":"relay","listen":"0.0.0.0:7443",` +
			`"tls":{"ca":"ca.pem","cert":"cert.pem","key":"key.pem"},` +
			`"agent_token":"` + testToken(1) + `","client_token":"` + testToken(2) + `"` + extra + `}`
	}
	path := writeConfig(t, dir, "dash.json", base(`,"dashboard_listen":"0.0.0.0:48451","dashboard_token":"abcdefghijklmnopqrstuvwxyz123456","dashboard_allow_plain_http":true`))
	c, err := LoadRelay(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.DashboardListen != "0.0.0.0:48451" || c.DashboardToken == "" || !c.DashboardAllowPlainHTTP {
		t.Fatalf("dashboard settings = %q / present=%v / plain=%v", c.DashboardListen, c.DashboardToken != "", c.DashboardAllowPlainHTTP)
	}
	// Plain HTTP on a loopback address needs no opt-in; a non-loopback
	// address without TLS requires the explicit risk acceptance.
	loop := writeConfig(t, dir, "loop.json", base(`,"dashboard_listen":"127.0.0.1:48451","dashboard_token":"abcdefghijklmnopqrstuvwxyz123456"`))
	if _, err := LoadRelay(loop); err != nil {
		t.Fatalf("loopback plain dashboard rejected: %v", err)
	}
	wide := writeConfig(t, dir, "wide.json", base(`,"dashboard_listen":"0.0.0.0:48451","dashboard_token":"abcdefghijklmnopqrstuvwxyz123456"`))
	if _, err := LoadRelay(wide); err == nil || !strings.Contains(err.Error(), "dashboard_allow_plain_http") {
		t.Fatalf("non-loopback plain dashboard error = %v", err)
	}
	cases := []struct {
		name, extra, wantErr string
	}{
		{"missing token", `,"dashboard_listen":"0.0.0.0:48451"`, "dashboard_token"},
		{"short token", `,"dashboard_listen":"0.0.0.0:48451","dashboard_token":"short"`, "dashboard_token"},
		{"token without listen", `,"dashboard_token":"abcdefghijklmnopqrstuvwxyz123456"`, "requires dashboard_listen"},
		{"bad listen", `,"dashboard_listen":"bad","dashboard_token":"abcdefghijklmnopqrstuvwxyz123456"`, "dashboard_listen"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := writeConfig(t, dir, strings.ReplaceAll(tc.name, " ", "_")+".json", base(tc.extra))
			if _, err := LoadRelay(p); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestLoadRelayAdminValidation(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{"admin.pem", "admin-key.pem"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	base := func(adminJSON string, withAudit bool) string {
		audit := `"audit_log":"audit.jsonl",`
		if !withAudit {
			audit = ""
		}
		return `{"role":"relay","listen":"0.0.0.0:7443",` +
			`"tls":{"ca":"ca.pem","cert":"cert.pem","key":"key.pem"},` +
			`"agent_token":"` + testToken(1) + `","client_token":"` + testToken(2) + `",` + audit +
			`"admin":` + adminJSON + `}`
	}
	valid := `{"listen":"127.0.0.1:48500","policy_file":"policy.json","oidc":{` +
		`"issuer":"https://idp.example.com/realms/viaduct/","client_id":"viaduct","client_secret":"s3cret",` +
		`"redirect_url":"https://relay.example.com/admin/callback",` +
		`"role_map":{"ops":"admin"},"default_role":"viewer"}}`
	write := func(name, adminJSON string, withAudit bool) string {
		return writeConfig(t, dir, name+".json", base(adminJSON, withAudit))
	}

	c, err := LoadRelay(write("loopback", valid, true))
	if err != nil {
		t.Fatalf("valid admin config rejected: %v", err)
	}
	if c.Admin.SessionStore != "" {
		t.Fatalf("empty session_store resolved to %q", c.Admin.SessionStore)
	}
	a := c.Admin
	if a == nil {
		t.Fatal("admin config is nil")
	}
	if a.SessionTTLSeconds != DefaultAdminSessionTTLSeconds || a.OIDC.GroupsClaim != "groups" {
		t.Fatalf("admin defaults = ttl %d claim %q", a.SessionTTLSeconds, a.OIDC.GroupsClaim)
	}
	if len(a.OIDC.Scopes) != 3 || a.OIDC.Scopes[0] != "openid" {
		t.Fatalf("default scopes = %v", a.OIDC.Scopes)
	}
	if !filepath.IsAbs(a.PolicyFile) || strings.HasSuffix(a.OIDC.Issuer, "/") {
		t.Fatalf("policy path %q / issuer %q", a.PolicyFile, a.OIDC.Issuer)
	}

	// A relative session store resolves against the relay config directory.
	storeAdmin := strings.Replace(valid, `"policy_file"`, `"session_store":"state/admin-sessions.json","policy_file"`, 1)
	c, err = LoadRelay(write("sessionstore", storeAdmin, true))
	if err != nil {
		t.Fatalf("valid session_store rejected: %v", err)
	}
	if want := filepath.Join(dir, "state", "admin-sessions.json"); c.Admin.SessionStore != want {
		t.Fatalf("session_store = %q, want %q", c.Admin.SessionStore, want)
	}

	// A relative break-glass file resolves against the relay config directory
	// and an empty value stays empty (break-glass disabled).
	bgAdmin := strings.Replace(valid, `"policy_file"`, `"break_glass_file":"state/break-glass.json","policy_file"`, 1)
	c, err = LoadRelay(write("breakglass", bgAdmin, true))
	if err != nil {
		t.Fatalf("valid break_glass_file rejected: %v", err)
	}
	if want := filepath.Join(dir, "state", "break-glass.json"); c.Admin.BreakGlassFile != want {
		t.Fatalf("break_glass_file = %q, want %q", c.Admin.BreakGlassFile, want)
	}
	if c.Admin.SessionStore != "" {
		t.Fatalf("empty session_store resolved to %q", c.Admin.SessionStore)
	}

	// A non-loopback listener works with TLS, and TLS paths are resolved.
	tlsAdmin := strings.Replace(valid, `"listen":"127.0.0.1:48500"`, `"listen":"0.0.0.0:48500","tls_cert":"admin.pem","tls_key":"admin-key.pem"`, 1)
	c, err = LoadRelay(write("tls", tlsAdmin, true))
	if err != nil {
		t.Fatalf("valid admin TLS rejected: %v", err)
	}
	if !filepath.IsAbs(c.Admin.TLSCert) || !filepath.IsAbs(c.Admin.TLSKey) {
		t.Fatalf("admin TLS paths not resolved: %q %q", c.Admin.TLSCert, c.Admin.TLSKey)
	}

	// Plain HTTP is accepted for an issuer on loopback only.
	loopIssuer := strings.Replace(valid, "https://idp.example.com/realms/viaduct/", "http://127.0.0.1:9000", 1)
	if _, err := LoadRelay(write("loopissuer", loopIssuer, true)); err != nil {
		t.Fatalf("loopback issuer rejected: %v", err)
	}

	cases := []struct {
		name    string
		admin   string
		noAudit bool
		wantErr string
	}{
		{"no audit log", valid, true, "audit_log"},
		{"non-loopback without TLS", strings.Replace(valid, `"127.0.0.1:48500"`, `"0.0.0.0:48500"`, 1), false, "admin.tls_cert"},
		{"cert without key", strings.Replace(valid, `"policy_file"`, `"tls_cert":"admin.pem","policy_file"`, 1), false, "together"},
		{"missing cert file", strings.Replace(valid, `"policy_file"`, `"tls_cert":"nope.pem","tls_key":"nope-key.pem","policy_file"`, 1), false, "admin.tls_cert"},
		{"missing policy file", strings.Replace(valid, `"policy_file":"policy.json",`, "", 1), false, "policy_file"},
		{"bad listen", strings.Replace(valid, `"127.0.0.1:48500"`, `"bad"`, 1), false, "admin.listen"},
		{"session TTL too low", strings.Replace(valid, `"policy_file"`, `"session_ttl_seconds":30,"policy_file"`, 1), false, "session_ttl_seconds"},
		{"session TTL too high", strings.Replace(valid, `"policy_file"`, `"session_ttl_seconds":700000,"policy_file"`, 1), false, "session_ttl_seconds"},
		{"http issuer", strings.Replace(valid, "https://idp.example.com/realms/viaduct/", "http://idp.example.com", 1), false, "https"},
		{"missing issuer", strings.Replace(valid, "https://idp.example.com/realms/viaduct/", "", 1), false, "issuer"},
		{"missing client id", strings.Replace(valid, `"client_id":"viaduct"`, `"client_id":""`, 1), false, "client_id"},
		{"http redirect", strings.Replace(valid, "https://relay.example.com/admin/callback", "http://relay.example.com/admin/callback", 1), false, "redirect_url"},
		{"scopes without openid", strings.Replace(valid, `"oidc":{`, `"oidc":{"scopes":["profile"],`, 1), false, "openid"},
		{"unknown role in map", strings.Replace(valid, `"ops":"admin"`, `"ops":"superuser"`, 1), false, "unknown role"},
		{"no role map or default", strings.Replace(valid, `"role_map":{"ops":"admin"},"default_role":"viewer"`, `"role_map":{}`, 1), false, "role_map"},
		{"unknown default role", strings.Replace(valid, `"default_role":"viewer"`, `"default_role":"root"`, 1), false, "default_role"},
		{"bad groups claim", strings.Replace(valid, `"oidc":{`, `"oidc":{"groups_claim":"bad claim",`, 1), false, "groups_claim"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := write(strings.ReplaceAll(tc.name, " ", "_"), tc.admin, !tc.noAudit)
			if _, err := LoadRelay(p); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want containing %q", err, tc.wantErr)
			}
		})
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

func TestLoadClientHTTPProxyValidation(t *testing.T) {
	dir := t.TempDir()
	base := func(extra string) string {
		return `{"role":"client","relay":"127.0.0.1:7443",` +
			`"tls":{"ca":"ca.pem","cert":"cert.pem","key":"key.pem"},` +
			`"token":"` + testToken(5) + `","e2e_key":"` + testE2EKey(6) + `"` + extra + `}`
	}
	path := writeConfig(t, dir, "valid.json", base(`,"http_proxy_listen":"127.0.0.1:11091","system_proxy":true`))
	c, err := LoadClient(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.HTTPProxyListen != "127.0.0.1:11091" || !c.SystemProxy {
		t.Fatalf("http proxy settings = %q / %v", c.HTTPProxyListen, c.SystemProxy)
	}

	path = writeConfig(t, dir, "disabled.json", base(``))
	c, err = LoadClient(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.HTTPProxyListen != "" || c.SystemProxy {
		t.Fatalf("default http proxy settings = %q / %v", c.HTTPProxyListen, c.SystemProxy)
	}

	cases := []struct {
		name    string
		extra   string
		wantErr string
	}{
		{"system without listen", `,"system_proxy":true`, "http_proxy_listen is required"},
		{"system non-loopback", `,"http_proxy_listen":"0.0.0.0:11091","system_proxy":true`, "loopback"},
		{"system unspecified ipv6", `,"http_proxy_listen":"[::]:11091","system_proxy":true`, "loopback"},
		{"bad listen port", `,"http_proxy_listen":"127.0.0.1:0"`, "invalid port"},
		{"bad listen address", `,"http_proxy_listen":"not-address"`, "http_proxy_listen"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := writeConfig(t, dir, tc.name+".json", base(tc.extra))
			_, err := LoadClient(p)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want substring %q", err, tc.wantErr)
			}
		})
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

func relayBody(extra string) string {
	return `{"role":"relay","listen":"0.0.0.0:7443",` +
		`"tls":{"ca":"ca.pem","cert":"cert.pem","key":"key.pem"},` +
		`"agent_token":"` + testToken(1) + `","client_token":"` + testToken(2) + `"` + extra + `}`
}

func TestLoadRelayNodeHealth(t *testing.T) {
	dir := t.TempDir()
	path := writeConfig(t, dir, "health.json", relayBody(`,"node_health":{"egress_timeout_seconds":7,"stats_timeout_seconds":9,"switch_cooldown_seconds":11}`))
	c, err := LoadRelay(path)
	if err != nil {
		t.Fatal(err)
	}
	if !c.AutoFailoverEnabled() {
		t.Fatal("auto failover should default to enabled")
	}
	if c.EgressTimeout() != 7 || c.StatsTimeout() != 9 || c.SwitchCooldown() != 11 {
		t.Fatalf("node health = %d/%d/%d", c.EgressTimeout(), c.StatsTimeout(), c.SwitchCooldown())
	}

	path = writeConfig(t, dir, "off.json", relayBody(`,"node_health":{"auto_failover":false}`))
	c, err = LoadRelay(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.AutoFailoverEnabled() {
		t.Fatal("auto failover = true after auto_failover:false")
	}
	if c.EgressTimeout() != 0 || c.StatsTimeout() != 0 || c.SwitchCooldown() != 0 {
		t.Fatal("unset node health fields should report 0 (relay defaults)")
	}

	path = writeConfig(t, dir, "negative.json", relayBody(`,"node_health":{"egress_timeout_seconds":-1}`))
	if _, err := LoadRelay(path); err == nil || !strings.Contains(err.Error(), "egress_timeout_seconds") {
		t.Fatalf("negative timeout error = %v", err)
	}
}

func TestLoadEnrollCertValidityDays(t *testing.T) {
	dir := t.TempDir()
	enrollBase := `"base_url":"https://wiz.example.test","relay_addr":"127.0.0.1:7443","server_name":"localhost",` +
		`"ca_cert":"ca.pem","ca_key":"ca.pem","e2e_key":"` + testE2EKey(3) + `","state_file":"tokens.json"`
	path := writeConfig(t, dir, "default.json", relayBody(`,"enroll":{`+enrollBase+`}`))
	c, err := LoadRelay(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Enroll.CertValidityDays != 30 {
		t.Fatalf("default cert_validity_days = %d, want 30", c.Enroll.CertValidityDays)
	}
	path = writeConfig(t, dir, "short.json", relayBody(`,"enroll":{`+enrollBase+`,"cert_validity_days":7}`))
	c, err = LoadRelay(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Enroll.CertValidityDays != 7 {
		t.Fatalf("cert_validity_days = %d, want 7", c.Enroll.CertValidityDays)
	}
	for _, bad := range []int{-1, 3651} {
		path = writeConfig(t, dir, fmt.Sprintf("bad%d.json", bad), relayBody(fmt.Sprintf(`,"enroll":{%s,"cert_validity_days":%d}`, enrollBase, bad)))
		if _, err := LoadRelay(path); err == nil || !strings.Contains(err.Error(), "cert_validity_days") {
			t.Fatalf("cert_validity_days=%d error = %v", bad, err)
		}
	}
}

func TestLoadEnrollRelayCandidates(t *testing.T) {
	dir := t.TempDir()
	enrollBase := `"base_url":"https://wiz.example.test","relay_addr":"127.0.0.1:7443","server_name":"localhost",` +
		`"ca_cert":"ca.pem","ca_key":"ca.pem","e2e_key":"` + testE2EKey(3) + `","state_file":"tokens.json"`
	path := writeConfig(t, dir, "ok.json", relayBody(`,"enroll":{`+enrollBase+`,"relay_candidates":["192.168.1.5:7443"]}`))
	c, err := LoadRelay(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Enroll == nil || len(c.Enroll.RelayCandidates) != 1 || c.Enroll.RelayCandidates[0] != "192.168.1.5:7443" {
		t.Fatalf("relay candidates = %+v", c.Enroll)
	}

	path = writeConfig(t, dir, "bad.json", relayBody(`,"enroll":{`+enrollBase+`,"relay_candidates":["no-port"]}`))
	if _, err := LoadRelay(path); err == nil || !strings.Contains(err.Error(), "relay_candidates") {
		t.Fatalf("bad candidate error = %v", err)
	}
}

func TestLoadAgentRelayCandidatesAndEgressProbe(t *testing.T) {
	dir := t.TempDir()
	base := func(extra string) string {
		return `{"role":"agent","relay":"relay.example.com:7443",` +
			`"tls":{"ca":"ca.pem","cert":"cert.pem","key":"key.pem"},` +
			`"token":"` + testToken(3) + `","e2e_key":"` + testE2EKey(4) + `"` + extra + `}`
	}

	path := writeConfig(t, dir, "defaults.json", base(``))
	c, err := LoadAgent(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.EgressProbe) != len(DefaultEgressProbe) {
		t.Fatalf("default egress probe = %v", c.EgressProbe)
	}

	path = writeConfig(t, dir, "set.json", base(`,"relay_candidates":["192.168.1.5:7443"],"egress_probe":["203.0.113.9:443"]`))
	c, err = LoadAgent(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.RelayCandidates) != 1 || len(c.EgressProbe) != 1 || c.EgressProbe[0] != "203.0.113.9:443" {
		t.Fatalf("candidates/probe = %v / %v", c.RelayCandidates, c.EgressProbe)
	}

	path = writeConfig(t, dir, "bad.json", base(`,"relay_candidates":["nope"]`))
	if _, err := LoadAgent(path); err == nil || !strings.Contains(err.Error(), "relay_candidates") {
		t.Fatalf("bad candidate error = %v", err)
	}
}

func TestLoadClientConnectPolicy(t *testing.T) {
	dir := t.TempDir()
	base := func(extra string) string {
		return `{"role":"client","relay":"127.0.0.1:7443",` +
			`"tls":{"ca":"ca.pem","cert":"cert.pem","key":"key.pem"},` +
			`"token":"` + testToken(5) + `","e2e_key":"` + testE2EKey(6) + `"` + extra + `}`
	}

	path := writeConfig(t, dir, "default.json", base(``))
	c, err := LoadClient(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.ConnectPolicy != ConnectPolicyTunnelFallback || !c.TunnelEnabled() || !c.DirectEnabled() {
		t.Fatalf("default policy = %q (%v/%v)", c.ConnectPolicy, c.TunnelEnabled(), c.DirectEnabled())
	}

	for policy, want := range map[string][2]bool{
		ConnectPolicyTunnel: {true, false},
		ConnectPolicyDirect: {false, true},
	} {
		path := writeConfig(t, dir, policy+".json", base(`,"connect_policy":"`+policy+`"`))
		c, err := LoadClient(path)
		if err != nil {
			t.Fatalf("%s: %v", policy, err)
		}
		if c.TunnelEnabled() != want[0] || c.DirectEnabled() != want[1] {
			t.Fatalf("%s: tunnel=%v direct=%v", policy, c.TunnelEnabled(), c.DirectEnabled())
		}
	}

	path = writeConfig(t, dir, "bad.json", base(`,"connect_policy":"weird"`))
	if _, err := LoadClient(path); err == nil || !strings.Contains(err.Error(), "connect_policy") {
		t.Fatalf("bad policy error = %v", err)
	}
}

func TestLoadClientEnvProxyValidation(t *testing.T) {
	dir := t.TempDir()
	base := func(extra string) string {
		return `{"role":"client","relay":"127.0.0.1:7443",` +
			`"tls":{"ca":"ca.pem","cert":"cert.pem","key":"key.pem"},` +
			`"token":"` + testToken(5) + `","e2e_key":"` + testE2EKey(6) + `"` + extra + `}`
	}

	path := writeConfig(t, dir, "ok.json", base(`,"http_proxy_listen":"127.0.0.1:11091","system_env_proxy":true`))
	c, err := LoadClient(path)
	if err != nil {
		t.Fatal(err)
	}
	if !c.SystemEnvProxy {
		t.Fatal("system_env_proxy not set")
	}

	path = writeConfig(t, dir, "nolisten.json", base(`,"system_env_proxy":true`))
	if _, err := LoadClient(path); err == nil || !strings.Contains(err.Error(), "http_proxy_listen is required") {
		t.Fatalf("missing listen error = %v", err)
	}

	path = writeConfig(t, dir, "public.json", base(`,"http_proxy_listen":"0.0.0.0:11091","system_env_proxy":true`))
	if _, err := LoadClient(path); err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("non-loopback error = %v", err)
	}
}

func TestLoadTunDefaults(t *testing.T) {
	dir := t.TempDir()
	path := writeConfig(t, dir, "tun.json", `{"role":"tun"}`)
	c, err := LoadTun(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Proxy != DefaultTunProxy || c.Name != DefaultTunName || c.Address != DefaultTunAddress {
		t.Fatalf("defaults = %q %q %q", c.Proxy, c.Name, c.Address)
	}
	if c.MTU != DefaultTunMTU || c.UDPTimeout() != DefaultTunUDPTimeout {
		t.Fatalf("mtu/timeout = %d %s", c.MTU, c.UDPTimeout())
	}
	if !c.SplitTCPEnabled() {
		t.Fatal("split TCP should default on")
	}
	if len(c.DNS) != len(DefaultTunDNS) {
		t.Fatalf("dns = %v", c.DNS)
	}
}

func TestLoadTunValidation(t *testing.T) {
	dir := t.TempDir()
	body := func(extra string) string { return `{"role":"tun"` + extra + `}` }
	for _, tc := range []struct {
		name string
		body string
		want string
	}{
		{"badrole", `{"role":"client"}`, "role"},
		{"badproxy", body(`,"proxy":"http://127.0.0.1:1080"`), "scheme"},
		{"noport", body(`,"proxy":"socks5://127.0.0.1"`), "host:port"},
		{"badaddr", body(`,"address":"198.18.0.1/33"`), "address"},
		{"v6addr", body(`,"address":"fd00::1/64"`), "IPv4"},
		{"badmtu", body(`,"mtu":100`), "mtu"},
		{"baddns", body(`,"dns":["1.1.1.1","not-an-ip"]`), "dns"},
		{"badtimeout", body(`,"udp_timeout_seconds":-5`), "udp_timeout"},
		{"badname", body(`,"name":"123"`), "numeric"},
	} {
		path := writeConfig(t, dir, tc.name+".json", tc.body)
		if _, err := LoadTun(path); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: error = %v, want %q", tc.name, err, tc.want)
		}
	}

	path := writeConfig(t, dir, "off.json", body(`,"split_tcp":false,"udp_timeout_seconds":30`))
	c, err := LoadTun(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.SplitTCPEnabled() || c.UDPTimeout().Seconds() != 30 {
		t.Fatalf("split/timeout = %v %s", c.SplitTCPEnabled(), c.UDPTimeout())
	}
}

func TestLoadRelayClientIdentitiesAndPolicy(t *testing.T) {
	dir := t.TempDir()
	base := func(extra string) string {
		return `{"role":"relay","listen":"0.0.0.0:7443",` +
			`"tls":{"ca":"ca.pem","cert":"cert.pem","key":"key.pem"},` +
			`"agent_token":"` + testToken(1) + `","client_token":"` + testToken(2) + `",` + extra + `}`
	}
	ident := `"client_identities":[{"subjects":["user:alice@example.com","group:eng","user:alice@example.com"],"token":"` + testToken(3) + `"}]`
	c, err := LoadRelay(writeConfig(t, dir, "ok.json", base(`"audit_log":"audit.jsonl","policy":{"file":"policy.json"},`+ident)))
	if err != nil {
		t.Fatalf("valid policy config rejected: %v", err)
	}
	if c.ClientSubject != DefaultClientSubject {
		t.Fatalf("client_subject = %q, want default", c.ClientSubject)
	}
	if len(c.ClientIdentities) != 1 || len(c.ClientIdentities[0].Subjects) != 2 || c.ClientIdentities[0].Subjects[1] != "group:eng" {
		t.Fatalf("client identities = %+v", c.ClientIdentities)
	}
	if c.Policy == nil || !c.PolicyEnforced() || !filepath.IsAbs(c.Policy.File) || filepath.Base(c.Policy.File) != "policy.json" {
		t.Fatalf("policy = %+v enforced=%v", c.Policy, c.PolicyEnforced())
	}

	// A policy section without enforcement still needs an audit log.
	if _, err := LoadRelay(writeConfig(t, dir, "noaudit.json", base(`"policy":{"file":"policy.json","enforced":false}`))); err == nil || !strings.Contains(err.Error(), "audit_log") {
		t.Fatalf("policy without audit_log error = %v", err)
	}
	// The admin policy store is enforced by default; no policy section needed.
	admin := `"admin":{"listen":"127.0.0.1:48600","policy_file":"policy.json","oidc":{"issuer":"https://idp.example.com","client_id":"viaduct","redirect_url":"https://relay.example.com/admin/callback","default_role":"viewer"}}`
	c, err = LoadRelay(writeConfig(t, dir, "admin.json", base(`"audit_log":"audit.jsonl",`+admin)))
	if err != nil {
		t.Fatalf("admin-only policy config rejected: %v", err)
	}
	if c.Policy == nil || !c.PolicyEnforced() || c.Policy.File != c.Admin.PolicyFile {
		t.Fatalf("admin policy = %+v admin=%q", c.Policy, c.Admin.PolicyFile)
	}
	// A different policy.file and admin.policy_file are rejected.
	if _, err := LoadRelay(writeConfig(t, dir, "mismatch.json", base(`"audit_log":"audit.jsonl","policy":{"file":"other.json"},`+admin))); err == nil || !strings.Contains(err.Error(), "same file") {
		t.Fatalf("mismatched policy paths error = %v", err)
	}
	// policy needs a file when no admin store exists.
	if _, err := LoadRelay(writeConfig(t, dir, "nofile.json", base(`"audit_log":"audit.jsonl","policy":{}`))); err == nil || !strings.Contains(err.Error(), "policy.file") {
		t.Fatalf("missing policy.file error = %v", err)
	}
	// Duplicate identity tokens and shared tokens are rejected.
	dup := `"client_identities":[{"subjects":["user:a"],"token":"` + testToken(3) + `"},{"subjects":["user:b"],"token":"` + testToken(3) + `"}]`
	if _, err := LoadRelay(writeConfig(t, dir, "dup.json", base(`"audit_log":"audit.jsonl","policy":{"file":"policy.json"},`+dup))); err == nil || !strings.Contains(err.Error(), "duplicates") {
		t.Fatalf("duplicate identity token error = %v", err)
	}
	shared := `"client_identities":[{"subjects":["user:a"],"token":"` + testToken(2) + `"}]`
	if _, err := LoadRelay(writeConfig(t, dir, "shared.json", base(`"audit_log":"audit.jsonl","policy":{"file":"policy.json"},`+shared))); err == nil || !strings.Contains(err.Error(), "duplicates") {
		t.Fatalf("shared identity token error = %v", err)
	}
	// An identity needs at least one valid subject.
	empty := `"client_identities":[{"subjects":[],"token":"` + testToken(4) + `"}]`
	if _, err := LoadRelay(writeConfig(t, dir, "nosub.json", base(`"audit_log":"audit.jsonl","policy":{"file":"policy.json"},`+empty))); err == nil || !strings.Contains(err.Error(), "at least one subject") {
		t.Fatalf("empty subjects error = %v", err)
	}
	if _, err := LoadRelay(writeConfig(t, dir, "badsub.json", base(`"client_subject":"bad\nsubject","audit_log":"audit.jsonl","policy":{"file":"policy.json"}`))); err == nil || !strings.Contains(err.Error(), "client_subject") {
		t.Fatalf("bad client_subject error = %v", err)
	}
}

func TestLoadPublicIPLookupValidation(t *testing.T) {
	dir := t.TempDir()
	agentJSON := func(extra string) string {
		return `{"role":"agent","relay":"relay.example.com:7443",` +
			`"tls":{"ca":"ca.pem","cert":"cert.pem","key":"key.pem"},` +
			`"token":"` + testToken(3) + `","e2e_key":"` + testE2EKey(4) + `"` + extra + `}`
	}
	clientJSON := func(extra string) string {
		return `{"role":"client","relay":"127.0.0.1:7443",` +
			`"tls":{"ca":"ca.pem","cert":"cert.pem","key":"key.pem"},` +
			`"token":"` + testToken(5) + `","e2e_key":"` + testE2EKey(6) + `"` + extra + `}`
	}

	ag, err := LoadAgent(writeConfig(t, dir, "agent-default.json", agentJSON("")))
	if err != nil {
		t.Fatalf("LoadAgent default: %v", err)
	}
	if ag.PublicIPLookup || ag.PublicIPLookupURL != "" {
		t.Fatalf("agent public IP lookup must default off, got enabled=%v url=%q", ag.PublicIPLookup, ag.PublicIPLookupURL)
	}
	cl, err := LoadClient(writeConfig(t, dir, "client-default.json", clientJSON("")))
	if err != nil {
		t.Fatalf("LoadClient default: %v", err)
	}
	if cl.PublicIPLookup || cl.PublicIPLookupURL != "" {
		t.Fatalf("client public IP lookup must default off, got enabled=%v url=%q", cl.PublicIPLookup, cl.PublicIPLookupURL)
	}

	for _, url := range []string{"https://echo.example/ip", "http://127.0.0.1:9000/ip"} {
		if _, err := LoadAgent(writeConfig(t, dir, "agent-ok.json", agentJSON(`,"public_ip_lookup":true,"public_ip_lookup_url":"`+url+`"`))); err != nil {
			t.Fatalf("LoadAgent(%s): %v", url, err)
		}
		if _, err := LoadClient(writeConfig(t, dir, "client-ok.json", clientJSON(`,"public_ip_lookup":true,"public_ip_lookup_url":"`+url+`"`))); err != nil {
			t.Fatalf("LoadClient(%s): %v", url, err)
		}
	}

	for _, bad := range []string{"http://echo.example/ip", "ftp://echo.example/ip", "https://user:pass@echo.example/ip", "https://echo.example/ip#frag"} {
		if _, err := LoadAgent(writeConfig(t, dir, "agent-bad.json", agentJSON(`,"public_ip_lookup_url":"`+bad+`"`))); err == nil || !strings.Contains(err.Error(), "public_ip_lookup_url") {
			t.Fatalf("LoadAgent(%s) error = %v, want public_ip_lookup_url error", bad, err)
		}
		if _, err := LoadClient(writeConfig(t, dir, "client-bad.json", clientJSON(`,"public_ip_lookup_url":"`+bad+`"`))); err == nil || !strings.Contains(err.Error(), "public_ip_lookup_url") {
			t.Fatalf("LoadClient(%s) error = %v, want public_ip_lookup_url error", bad, err)
		}
	}
}
