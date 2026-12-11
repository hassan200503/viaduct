// Package nodewizard serves the Node Wizard over the relay's public HTTPS
// endpoint (behind zrok): a one-click enrollment page, per-token rendered
// install scripts, node binary downloads, and the live node queue.
//
// Security model: wizard tokens are single-use (with a short idempotent
// retry window); the install scripts embed the token and are rendered
// per-request; node binaries are served only from an allowlisted directory.
package nodewizard

import (
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/hassan200503/viaduct/internal/enroll"
	"github.com/hassan200503/viaduct/internal/version"
)

// StateFunc reports the live registry state for a node id: "active",
// "standby", or "" when the node is not currently connected.
type StateFunc func(nodeID string) (state string, pos int)

var binAllow = regexp.MustCompile(`^viaduct-[a-z0-9-]+(\.exe)?$`)

// Handler serves all wizard routes on the given mux.
func Handler(mux *http.ServeMux, svc *enroll.Service, binDir string, state StateFunc) {
	mux.HandleFunc("/wizard", func(w http.ResponseWriter, r *http.Request) {
		t := r.URL.Query().Get("t")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(wizardPage(svc, t, state)))
	})
	mux.HandleFunc("/enroll", func(w http.ResponseWriter, r *http.Request) {
		t := r.URL.Query().Get("t")
		cfg, err := svc.Enroll(t)
		if err != nil {
			http.Error(w, enrollErrText(err), http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, cfg)
	})
	mux.HandleFunc("/a.sh", func(w http.ResponseWriter, r *http.Request) {
		t := r.URL.Query().Get("t")
		w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(render(androidScript, requestBase(r), t)))
	})
	mux.HandleFunc("/w.bat", func(w http.ResponseWriter, r *http.Request) {
		t := r.URL.Query().Get("t")
		w.Header().Set("Content-Type", "application/x-bat")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(render(windowsScript, requestBase(r), t)))
	})
	mux.HandleFunc("/bin/", func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/bin/")
		if !binAllow.MatchString(name) {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		p := filepath.Join(binDir, filepath.Base(name))
		st, err := os.Stat(p)
		if err != nil || st.IsDir() || st.Size() > 256<<20 {
			http.Error(w, "binary not built; place it in enroll.bin_dir", http.StatusNotFound)
			return
		}
		f, err := os.Open(p)
		if err != nil {
			http.Error(w, "unavailable", http.StatusNotFound)
			return
		}
		defer f.Close()
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "no-store")
		http.ServeContent(w, r, name, st.ModTime(), f)
	})
	mux.HandleFunc("/q", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, svc.List())
	})
}

// requestBase reconstructs the public base URL. Behind zrok the public host
// arrives in X-Forwarded-Host / Host.
func requestBase(r *http.Request) string {
	scheme := "https"
	if r.TLS == nil {
		scheme = "http"
	}
	if fh := r.Header.Get("X-Forwarded-Host"); fh != "" {
		return scheme + "://" + fh
	}
	if fp := r.Header.Get("X-Forwarded-Proto"); fp != "" {
		scheme = fp
	}
	return scheme + "://" + r.Host
}

// render substitutes the base URL and token into a script template.
func render(tmpl, base, token string) string {
	return strings.ReplaceAll(
		strings.ReplaceAll(tmpl, "__VIADUCT_BASE__", base),
		"__VIADUCT_TOKEN__", token,
	)
}

func enrollErrText(err error) string {
	switch {
	case err == enroll.ErrUnknownToken:
		return "unknown or revoked enrollment link"
	case err == enroll.ErrTokenUsed:
		return "this enrollment link was already used (retry window expired)"
	case err == enroll.ErrTooManyNodes:
		return "node limit reached; ask the owner for a new link"
	default:
		return "enrollment failed"
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	b, _ := json.Marshal(v)
	_, _ = w.Write(b)
}

// wizardPage renders the one-click setup page. It is fully self-contained
// (no external assets) so it works on any phone browser.
func wizardPage(svc *enroll.Service, token string, state StateFunc) string {
	var b strings.Builder
	b.WriteString("<!doctype html><html><head><meta charset=utf-8>")
	b.WriteString(`<meta name=viewport content="width=device-width,initial-scale=1">`)
	b.WriteString("<title>Viaduct node setup</title><style>")
	b.WriteString(`body{font-family:system-ui,sans-serif;max-width:34rem;margin:2rem auto;padding:0 1rem;line-height:1.5;color:#111}
code,pre{background:#f2f2f2;border-radius:6px;padding:2px 6px;overflow-x:auto;display:block;white-space:pre-wrap;word-break:break-all}
.btn{display:inline-block;background:#0a7d4f;color:#fff;padding:.7rem 1.1rem;border-radius:8px;text-decoration:none;font-weight:600}
ol li{margin:.4rem 0}h2{margin-top:1.6rem}.muted{color:#666;font-size:.9rem}`)
	b.WriteString("</style></head><body>")
	b.WriteString(`<h1>Viaduct node setup</h1>`)
	b.WriteString(`<p class=muted>Viaduct v` + html.EscapeString(version.Version) +
		` — this page turns your device into a relay node. The link is single-use; nothing is installed until you run a step below.</p>`)

	if token == "" {
		b.WriteString(`<p>Missing enrollment token. Use the exact link you were sent.</p></body></html>`)
		return b.String()
	}

	entry := findEntry(svc, token)
	switch {
	case entry == nil:
		b.WriteString(`<p><b>Unknown or revoked link.</b> Ask for a fresh one.</p>`)
	case entry.NodeID == "":
		b.WriteString(`<p>This link is <b>unused</b>. Pick your platform:</p>`)
		b.WriteString(androidSection(token))
		b.WriteString(windowsSection(token))
		b.WriteString(linuxSection(token))
		b.WriteString(`<h2>What this does</h2><ol>`)
		b.WriteString(`<li>Downloads the Viaduct node binary.</li>`)
		b.WriteString(`<li>Exchanges this single-use link for device credentials.</li>`)
		b.WriteString(`<li>Starts the node, which connects out to the relay and waits in queue.</li>`)
		b.WriteString(`</ol><p class=muted>Nodes queue automatically: the active node serves; when it goes offline, the next online node takes over with no manual step.</p>`)
	default:
		b.WriteString(`<p>This link was already used by <b>` + html.EscapeString(entry.NodeID) + `</b>.</p>`)
		if state != nil {
			if st, pos := state(entry.NodeID); st != "" {
				if st == "active" {
					b.WriteString(`<p>Live status: <b>ACTIVE</b> — this device is currently carrying the tunnel.</p>`)
				} else {
					b.WriteString(`<p>Live status: <b>standby, queue position ` + fmt.Sprint(pos) + `</b> — it takes over automatically when the active node goes offline.</p>`)
				}
			} else {
				b.WriteString(`<p>Live status: <b>offline</b> — open Termux (or run the node script) on that device to bring it back.</p>`)
			}
		}
	}
	b.WriteString(`</body></html>`)
	return b.String()
}

func findEntry(svc *enroll.Service, token string) *enroll.Entry {
	for _, e := range svc.List() {
		if e.Token == token {
			cp := e
			return &cp
		}
	}
	return nil
}

func androidSection(token string) string {
	var b strings.Builder
	b.WriteString(`<h2>Android (Termux)</h2><ol>`)
	b.WriteString(`<li>Install <a href="https://f-droid.org/en/packages/com.termux/">Termux</a> once (F-Droid), if you don't have it.</li>`)
	b.WriteString(`<li>Open Termux and run:<pre>curl -fsSL "<b>the a.sh link below</b>" | sh</pre></li></ol>`)
	b.WriteString(`<p><button class=btn onclick="navigator.clipboard.writeText(new URL('/a.sh?t=` + html.EscapeString(token) + `', location.href).href).then(()=>this.textContent='Copied — paste it in Termux')">Copy the Termux command</button></p>`)
	return b.String()
}

func windowsSection(token string) string {
	var b strings.Builder
	b.WriteString(`<h2>Windows</h2><ol><li>Download the installer:</li></ol>`)
	b.WriteString(`<p><a class=btn href="/w.bat?t=` + html.EscapeString(token) + `">Download w.bat</a></p>`)
	b.WriteString(`<ol start=2><li>Double-click <code>w.bat</code>. It installs, enrolls, starts the node and adds it to autostart.</li></ol>`)
	return b.String()
}

func linuxSection(token string) string {
	var b strings.Builder
	b.WriteString(`<h2>Linux / Mac</h2><p>Run:</p><pre>curl -fsSL "<b>the a.sh link</b>" | sh</pre>`)
	return b.String()
}

// androidScript installs a node on Termux or any Linux shell. Rendered with
// the public base and the single-use token baked in.
const androidScript = `#!/bin/sh
# Viaduct node installer — rendered per-token; treat as a secret.
set -eu
BASE="__VIADUCT_BASE__"
TOKEN="__VIADUCT_TOKEN__"
DIR="$HOME/.viaduct-node"
mkdir -p "$DIR"
cd "$DIR"
ARCH="$(uname -m)"
case "$ARCH" in
  aarch64|arm64)  B=viaduct-android-arm64 ;;
  x86_64|amd64)   B=viaduct-linux-amd64 ;;
  armv7l|armv8l)  B=viaduct-linux-arm ;;
  *) echo "unsupported architecture: $ARCH"; exit 1 ;;
esac
echo "[1/4] downloading viaduct ($B)..."
curl -fsSL -o viaduct "$BASE/bin/$B"
chmod +x viaduct
echo "[2/4] enrolling this device (single-use link)..."
curl -fsSL -o node.json "$BASE/enroll?t=$TOKEN"
echo "[3/4] writing configuration..."
./viaduct node-init -config node.json -dir "$DIR"
rm -f node.json
cat > run-node.sh <<'LOOP'
#!/bin/sh
cd "$(dirname "$0")"
while true; do
  ./viaduct agent -config agent.json >> node.log 2>&1
  sleep 5
done
LOOP
chmod +x run-node.sh
pkill -f "viaduct agent -config" 2>/dev/null || true
echo "[4/4] starting the node..."
nohup ./run-node.sh >/dev/null 2>&1 &
sleep 2
echo ""
echo "NODE INSTALLED. Reopen Termux any time to keep it alive;"
echo "install the Termux:Boot app for full autostart."
echo "Queue status: $BASE/q"
`

// windowsScript installs a node on Windows. Rendered per-token.
const windowsScript = `@echo off
rem Viaduct node installer - rendered per-token; treat as a secret.
setlocal
set "BASE=__VIADUCT_BASE__"
set "TOKEN=__VIADUCT_TOKEN__"
set "DIR=%LOCALAPPDATA%\ViaductNode"
mkdir "%DIR%" 2>nul
cd /d "%DIR%"
echo [1/4] downloading viaduct...
curl -fsSL -o viaduct.exe "%BASE%/bin/viaduct-windows-amd64.exe" || goto :fail
echo [2/4] enrolling this device (single-use link)...
curl -fsSL -o node.json "%BASE%/enroll?t=%TOKEN%" || goto :fail
echo [3/4] writing configuration...
viaduct.exe node-init -config node.json -dir "%DIR%" || goto :fail
del node.json
echo [4/4] installing autostart + starting...
schtasks /Create /F /SC ONLOGON /TN "ViaductNode" /TR "\"%DIR%\run-node.bat\"" >nul 2>&1
start "" /min cmd /c "%DIR%\run-node.bat"
echo.
echo NODE INSTALLED. Log: %DIR%\node.log
echo Queue status: %BASE%/q
timeout /t 8 >nul
exit /b 0
:fail
echo.
echo INSTALL FAILED - see messages above. The link can be re-tapped within 10 minutes.
timeout /t 15 >nul
exit /b 1
`
