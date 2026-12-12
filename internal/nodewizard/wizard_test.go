package nodewizard

import (
	"crypto/rand"
	"crypto/sha256"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
	Handler(mux, nil, binDir, nil)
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
	w := render(windowsScript, "https://wiz.example.test", "tok", "viaduct-relay", "127.0.0.1:17445", ".")
	for _, want := range []string{
		"run-viaduct.bat",               // node loop split out of the supervisor
		"tasklist.exe",                  // supervisor checks both processes
		`find.exe /I "zrok2.exe"`,       // revive the zrok access leg
		`find.exe /I "viaduct.exe"`,     // revive the node leg
		"ViaductNode",                   // logon autostart target unchanged
		"Get-CimInstance Win32_Process", // reinstall kills stale loop windows
	} {
		if !strings.Contains(w, want) {
			t.Errorf("windows installer missing %q", want)
		}
	}
	s := render(androidScript, "https://wiz.example.test", "tok", "viaduct-relay", "127.0.0.1:17445", ".")
	for _, want := range []string{
		"pgrep -f",    // zrok watchdog (pgrep path)
		"zrok.pid",    // pidfile fallback
		"run-zrok.sh", // zrok supervisor still started
		"termux-wake-lock",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("shell installer missing %q", want)
		}
	}
}
