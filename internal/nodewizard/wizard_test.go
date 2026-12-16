package nodewizard

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hassan200503/viaduct/internal/certgen"
	"github.com/hassan200503/viaduct/internal/enroll"
)

// TestBinRangeServing locks in the contract the installers depend on:
// /bin/<name> must serve byte ranges (206) so curl -C - can resume a
// partial download after an intermediate proxy cuts the transfer, and the
// full body must match the file byte for byte.
func TestBinRangeServing(t *testing.T) {
	binDir := t.TempDir()
	body := make([]byte, 300_000)
	if _, err := rand.Read(body); err != nil {
		t.Fatal(err)
	}
	name := "viaduct-test-amd64"
	if err := os.WriteFile(filepath.Join(binDir, name), body, 0o755); err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	Handler(mux, nil, binDir, nil, nil)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	get := func(header string) *http.Response {
		req, err := http.NewRequest(http.MethodGet, srv.URL+"/bin/"+name, nil)
		if err != nil {
			t.Fatal(err)
		}
		if header != "" {
			req.Header.Set("Range", header)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { resp.Body.Close() })
		return resp
	}

	// Full download: 200, exact length, exact bytes.
	full := get("")
	if full.StatusCode != http.StatusOK {
		t.Fatalf("full GET status = %d, want 200", full.StatusCode)
	}
	if got := full.ContentLength; got != int64(len(body)) {
		t.Fatalf("Content-Length = %d, want %d", got, len(body))
	}
	buf := make([]byte, len(body))
	if _, err := io.ReadFull(full.Body, buf); err != nil {
		t.Fatalf("read full body: %v", err)
	}
	if sha256.Sum256(buf) != sha256.Sum256(body) {
		t.Fatal("full body mismatch")
	}

	// Mid-file range: 206 with the exact requested slice.
	mid := get("bytes=1000-1099")
	if mid.StatusCode != http.StatusPartialContent {
		t.Fatalf("ranged GET status = %d, want 206", mid.StatusCode)
	}
	cr := mid.Header.Get("Content-Range")
	if !strings.HasPrefix(cr, "bytes 1000-1099/") {
		t.Fatalf("Content-Range = %q, want bytes 1000-1099/...", cr)
	}
	slice := make([]byte, 100)
	if n, err := io.ReadFull(mid.Body, slice); err != nil || n != 100 {
		t.Fatalf("ranged body read = %d bytes, err %v; want 100", n, err)
	}
	if string(slice) != string(body[1000:1100]) {
		t.Fatal("ranged slice mismatch")
	}

	// Resume-from-offset range (what curl -C - sends): tail of the file.
	tail := get("bytes=299000-")
	if tail.StatusCode != http.StatusPartialContent {
		t.Fatalf("tail GET status = %d, want 206", tail.StatusCode)
	}
	rest, err := io.ReadAll(tail.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(rest) != string(body[299000:]) {
		t.Fatalf("tail mismatch: got %d bytes, want %d", len(rest), len(body)-299000)
	}

	// Unsatisfiable range: 416, not a crash or a full body.
	bad := get("bytes=999999999-")
	if bad.StatusCode != http.StatusRequestedRangeNotSatisfiable {
		t.Fatalf("unsatisfiable GET status = %d, want 416", bad.StatusCode)
	}

	// Missing binary: 404.
	resp, err := http.Get(srv.URL + "/bin/does-not-exist")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("missing binary status = %d, want 404", resp.StatusCode)
	}
}

// TestInstallerScriptsSelfHeal pins the node-installer reliability contract:
// the zrok access leg must be supervised independently of the node process,
// because the node binary retries internally forever and never exits when it
// cannot reach the relay. Without the watchdog, a killed access forwarder
// leaves an "online" device that silently never reaches the relay again.
func TestInstallerScriptsSelfHeal(t *testing.T) {
	w := render(windowsScript, "https://wiz.example.test", "tok", "viaduct-relay", "127.0.0.1:17445", "zrok-acct-token", ".")
	for _, want := range []string{
		"run-viaduct.bat",               // node loop split out of the supervisor
		"tasklist.exe /V",               // supervisor checks loop windows by title
		`find.exe /I "viaduct-zrok"`,    // revive the zrok supervisor window
		`find.exe /I "viaduct-node"`,    // revive the node supervisor window
		"ViaductNode",                   // logon autostart target unchanged
		"Get-CimInstance Win32_Process", // reinstall kills stale loop windows
		"environment.json",              // one-time zrok environment enable guard
	} {
		if !strings.Contains(w, want) {
			t.Errorf("windows installer missing %q", want)
		}
	}
	s := render(androidScript, "https://wiz.example.test", "tok", "viaduct-relay", "127.0.0.1:17445", "zrok-acct-token", ".")
	for _, want := range []string{
		"pgrep -f",    // zrok watchdog (pgrep path)
		"zrok.pid",    // pidfile fallback
		"run-zrok.sh", // zrok supervisor still started
		"termux-wake-lock",
		"zrok2 enable", // private access needs a one-time environment enable
	} {
		if !strings.Contains(s, want) {
			t.Errorf("shell installer missing %q", want)
		}
	}
}

// TestInstallerIdentityReuseAndZrokSelfHeal pins the follow-up fixes:
//   - zrok2 enable must run headless (the TUI never completes unattended);
//   - the access supervisor must re-enable a missing/revoked environment at
//     runtime instead of looping on a dead local port;
//   - re-running the installer on an installed device must reuse its existing
//     identity (node id, token, certs) and never mint a second node;
//   - every request through the public zrok share (including self-update and
//     diagnostics) must carry the interstitial-skip header.
func TestInstallerIdentityReuseAndZrokSelfHeal(t *testing.T) {
	w := render(windowsScript, "https://wiz.example.test", "tok", "viaduct-relay", "127.0.0.1:17445", "zrok-acct-token", ".")
	for _, want := range []string{
		"enable --headless %ZTOKEN%",
		"HAVE_ID",
		":reuse_id",
		"enrollment.json",
		":zreenable",
	} {
		if !strings.Contains(w, want) {
			t.Errorf("windows installer missing %q", want)
		}
	}
	for _, want := range []string{
		`-H "skip_zrok_interstitial: 1" --connect-timeout 15 --max-time 900 -o viaduct.exe.new`,
		`access private %ZROK% --headless --bind %DIAL%`,
		`set /a ZFAILS=0`,
		`if %%ZFAILS%% GEQ 3 call :zreenable`,
	} {
		if !strings.Contains(w, want) {
			t.Errorf("windows installer missing %q", want)
		}
	}
	for _, line := range strings.Split(w, "\n") {
		if strings.Contains(line, `zrok2.exe" enable `) && !strings.Contains(line, "enable --headless") {
			t.Errorf("windows installer runs zrok2 enable without --headless: %s", strings.TrimSpace(line))
		}
	}

	sh := render(androidScript, "https://wiz.example.test", "tok", "viaduct-relay", "127.0.0.1:17445", "zrok-acct-token", ".")
	for _, want := range []string{
		`./zrok2 enable --headless "$ZTOKEN"`,
		"HAVE_ID=1",
		"reusing it",
		"enrollment.json",
		"zrok2 disable",
		`rm -f "\$HOME/.zrok2/environment.json"`,
		`FAILS=\$((FAILS + 1))`,
		`pgrep -f "run-zrok.sh"`,
		`-H "skip_zrok_interstitial: 1" --connect-timeout 15 --max-time 900 -o viaduct.new`,
	} {
		if !strings.Contains(sh, want) {
			t.Errorf("shell installer missing %q", want)
		}
	}
	if strings.Contains(sh, `curl -fsSL "`) {
		t.Error("shell installer command still omits the zrok interstitial skip header")
	}
	for _, line := range strings.Split(sh, "\n") {
		if strings.Contains(line, "./zrok2 enable ") && !strings.Contains(line, "enable --headless") {
			t.Errorf("shell installer runs zrok2 enable without --headless: %s", strings.TrimSpace(line))
		}
	}
}

// TestAndroidInstallerSurvivesTermuxKill pins the recovery path added after
// an Android node stayed dark through a Wi-Fi interruption: Android may kill
// Termux's background processes, Termux:Boot only runs at device boot, and a
// zrok access leg that stays alive with a dead ziti session is invisible to
// the supervisor loop. Reopening Termux must revive the node through the
// shell hook, and the supervisor must recycle a wedged leg or agent itself.
func TestAndroidInstallerSurvivesTermuxKill(t *testing.T) {
	sh := render(androidScript, "https://wiz.example.test", "tok", "viaduct-relay", "127.0.0.1:17445", "zrok-acct-token", ".")
	for _, want := range []string{
		"viaduct-node autostart",           // idempotent hook marker
		`"$PREFIX/etc/profile.d"`,          // login shells
		"$HOME/.bashrc",                    // interactive shells
		"$HOME/.profile",                   // sh login shells
		`case "$-" in *i*)`,                // never start nodes from scripts
		"> node.pid",                       // start-node pgrep-less fallback
		"127.0.0.1:18082/stats",            // link watchdog probe
		`*'"connected":true'*)`,            // health predicate
		"no relay link for 90s",            // recycle the access leg
		`pkill -f "zrok2 access private"`,  // ... via its supervisor
		"no relay link for 5min",           // recycle a wedged agent
		`pkill -f "viaduct agent -config"`, // ... via run-node's loop
		"-ge 128",                          // signal exits keep the env
	} {
		if !strings.Contains(sh, want) {
			t.Errorf("shell installer missing %q", want)
		}
	}
}

func TestRequestBaseHonorsForwardedProtoWithHost(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18083/wizard", nil)
	r.Header.Set("X-Forwarded-Host", "relay.example.test")
	r.Header.Set("X-Forwarded-Proto", "https")
	if got := requestBase(r); got != "https://relay.example.test" {
		t.Fatalf("requestBase = %q, want https://relay.example.test", got)
	}
}

func TestInstallCommandsSkipInterstitial(t *testing.T) {
	for name, page := range map[string]string{
		"android": androidSection("https://wiz.example.test", "tok"),
		"linux":   linuxSection("https://wiz.example.test", "tok"),
	} {
		if !strings.Contains(page, "curl -fsSL -H") || !strings.Contains(page, "skip_zrok_interstitial: 1") {
			t.Errorf("%s installer command does not send skip_zrok_interstitial: %s", name, page)
		}
		if !strings.Contains(page, "/a.sh?t=tok") {
			t.Errorf("%s installer command lost the token URL: %s", name, page)
		}
	}
}

// TestAndroidScriptShellSyntax parses the rendered installer with a real
// POSIX shell. Heredoc escaping is easy to get wrong, and a syntax error
// discovered after pasting the one-liner is a dead install for a remote
// device. Skipped on machines without a POSIX shell.
func TestAndroidScriptShellSyntax(t *testing.T) {
	sh, err := exec.LookPath("bash")
	if err != nil {
		sh, err = exec.LookPath("sh")
	}
	if err != nil {
		t.Skip("no POSIX shell available")
	}
	script := render(androidScript, "https://wiz.example.test", "tok", "viaduct-relay", "127.0.0.1:17445", "zrok-acct-token", ".")
	cmd := exec.Command(sh, "-n")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s -n: %v\n%s", sh, err, out)
	}
}

// TestAndroidInstallerDNSPreflight pins the resolver gate added after
// phone installs failed with "lookup api-v2.zrok.io on [::1]:53:
// connection refused": the installer must prove the new binary's dns
// command works before the zrok enable, and must tolerate an older
// binary that predates the command.
func TestAndroidInstallerDNSPreflight(t *testing.T) {
	sh := render(androidScript, "https://wiz.example.test", "tok", "viaduct-relay", "127.0.0.1:17445", "zrok-acct-token", ".")
	for _, want := range []string{
		"./viaduct dns api-v2.zrok.io",
		`*"unknown command"*`,
		"dns preflight failed",
		"dns preflight ok",
	} {
		if !strings.Contains(sh, want) {
			t.Errorf("shell installer missing DNS preflight marker %q", want)
		}
	}
}

// TestInstallDiagBurstCoversCachedInstall pins the headroom the DNS probe
// needs: a cached install posts the binary preflight, DNS probe, access-leg
// verification, enable and completion in one window, and the failure report
// after them must still be accepted.
func TestInstallDiagBurstCoversCachedInstall(t *testing.T) {
	svc := newEnrollService(t)
	toks, err := svc.MintShared(1, 1)
	if err != nil {
		t.Fatalf("MintShared: %v", err)
	}
	tok := toks[0]
	binDir := filepath.Join(t.TempDir(), "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	Handler(mux, svc, binDir, nil, nil)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	post := func() int {
		req, err := http.NewRequest(http.MethodPost, srv.URL+"/install-diag?t="+tok, strings.NewReader("diag"))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}
	for i := 0; i < diagBurst; i++ {
		if code := post(); code != http.StatusNoContent {
			t.Fatalf("diag %d = %d; want 204", i+1, code)
		}
	}
	if code := post(); code != http.StatusTooManyRequests {
		t.Fatalf("over-burst diag = %d; want 429", code)
	}
}

// TestNodePingEndpoint locks in the reachability-report contract: an
// enrolled node's agent POSTs here when its relay dial fails, the report is
// forwarded to the relay's PingFunc, a rejected report (duplicate or bad
// token) is answered 429 so the agent backs off, and malformed requests fail
// closed.
func TestNodePingEndpoint(t *testing.T) {
	svc := newEnrollService(t)
	toks, err := svc.MintShared(5, 1)
	if err != nil {
		t.Fatalf("MintShared: %v", err)
	}
	tok := toks[0]

	var pingCalls []string
	accept := true
	ping := func(nodeID, token, errMsg string) bool {
		pingCalls = append(pingCalls, nodeID+"|"+token)
		accepted := accept
		accept = false // second report in a row is always rate-limited
		return accepted
	}

	mux := http.NewServeMux()
	Handler(mux, svc, "", nil, ping)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// Enrollment must hand the node its own public base URL as ping_url.
	cfg := getJSON(t, srv.URL+"/enroll?t="+tok)
	if !strings.Contains(cfg, `"ping_url":"http://`) {
		t.Fatalf("enroll response missing ping_url: %s", cfg)
	}
	nodeID := decodeField(t, cfg, "node_id")
	nodeTok := decodeField(t, cfg, "token")

	post := func(body string) int {
		resp, err := http.Post(srv.URL+"/node-ping", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		io.Copy(io.Discard, resp.Body)
		return resp.StatusCode
	}

	// First report: accepted.
	body := `{"node_id":"` + nodeID + `","token":"` + nodeTok + `","error":"dial tcp: timeout"}`
	if code := post(body); code != http.StatusNoContent {
		t.Fatalf("first ping = %d, want 204", code)
	}
	if len(pingCalls) != 1 || !strings.HasPrefix(pingCalls[0], nodeID+"|"+nodeTok) {
		t.Fatalf("ping not recorded as sent: %v", pingCalls)
	}
	// Second immediate report: rate-limited by the stub -> 429.
	if code := post(body); code != http.StatusTooManyRequests {
		t.Fatalf("duplicate ping = %d, want 429", code)
	}
	// Bad token: rejected (stub sees it, returns false).
	if code := post(`{"node_id":"` + nodeID + `","token":"wrong","error":""}`); code != http.StatusTooManyRequests {
		t.Fatalf("bad-token ping = %d, want 429", code)
	}
	// Malformed JSON: 400 before the stub is consulted.
	before := len(pingCalls)
	if code := post(`{not json`); code != http.StatusBadRequest {
		t.Fatalf("malformed ping = %d, want 400", code)
	}
	if len(pingCalls) != before {
		t.Fatal("malformed body reached PingFunc")
	}
	// GET is not allowed.
	resp, err := http.Get(srv.URL + "/node-ping")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET /node-ping = %d, want 405", resp.StatusCode)
	}
	_ = io.Discard
}

// newEnrollService builds a real enroll.Service backed by a temp state file
// so /enroll and /node-ping exercise the actual token registry.
func newEnrollService(t *testing.T) *enroll.Service {
	t.Helper()
	dir := t.TempDir()
	ca, err := certgen.NewCA("viaduct-wizard-test")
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
	svc, err := enroll.New(enroll.EnrollOptions{
		BaseURL:    "https://wiz.example.test",
		RelayAddr:  "127.0.0.1:7443",
		ServerName: "viaduct-relay",
		CACertPath: caCert,
		CAKeyPath:  caKey,
		E2EKey:     "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		StateFile:  filepath.Join(dir, "tokens.json"),
		MaxNodes:   4,
	})
	if err != nil {
		t.Fatalf("enroll.New: %v", err)
	}
	return svc
}

func getJSON(t *testing.T, url string) string {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s = %d: %s", url, resp.StatusCode, b)
	}
	return string(b)
}

func decodeField(t *testing.T, body, field string) string {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		t.Fatalf("decode %s: %v", field, err)
	}
	var v string
	if raw, ok := m[field]; ok {
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatalf("field %s is not a string in %s: %v", field, body, err)
		}
	}
	if v == "" {
		t.Fatalf("field %s empty in %s", field, body)
	}
	return v
}
