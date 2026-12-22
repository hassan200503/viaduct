// Package nodewizard serves the Node Wizard over the relay's public HTTPS
// endpoint (behind zrok): a one-click enrollment page, per-token rendered
// install scripts, node binary downloads, and the live node queue.
//
// Security model: wizard tokens are single-use (with a short idempotent
// retry window); the install scripts embed the token and are rendered
// per-request; node binaries are served only from an allowlisted directory.
package nodewizard

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hassan200503/viaduct/internal/enroll"
	"github.com/hassan200503/viaduct/internal/version"
)

// binDigest returns the hex SHA-256 and byte size of a served binary so
// node supervisors can verify downloads before swapping them in.
func binDigest(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", 0, err
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), st.Size(), nil
}

// StateFunc reports the live registry state for a node id: "active",
// "standby", or "" when the node is not currently connected.
type StateFunc func(nodeID string) (state string, pos int)

// PingFunc records a node's reachability report. It verifies the node's
// token against the enroll registry and rate-limits reports; it returns
// false for unknown nodes, bad tokens, or throttled reports.
type PingFunc func(nodeID, token, errMsg string) bool

var binAllow = regexp.MustCompile(`^(viaduct-[a-z0-9-]+|zrok2-[a-z0-9-]+)(\.exe)?$`)

// Install-diagnostics ingest: at most diagBurst accepted reports per token
// per diagWindow so a crash loop cannot become a write loop. A short burst
// must pass: a cached install posts the binary preflight, the DNS probe, the
// access-leg verification, the zrok enable and completion within seconds,
// and the failure report must still be accepted after them. Single-interval
// throttling silently dropped exactly the failure that mattered.
const (
	diagBurst  = 8
	diagWindow = 10 * time.Second
)

var (
	diagMu     sync.Mutex
	diagRecent = map[string][]time.Time{}
)

// Handler serves all wizard routes on the given mux. ping may be nil, which
// leaves the node-ping route rejecting every report.
func Handler(mux *http.ServeMux, svc *enroll.Service, binDir string, state StateFunc, ping PingFunc) {
	diagPath := ""
	if binDir != "" {
		diagPath = filepath.Join(filepath.Dir(binDir), "install-diag.log")
	}
	mux.HandleFunc("/wizard", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		t := r.URL.Query().Get("t")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(wizardPage(svc, t, state, r.UserAgent(), requestBase(r))))
	})
	mux.HandleFunc("/enroll", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		t := r.URL.Query().Get("t")
		cfg, err := svc.Enroll(t)
		if err != nil {
			http.Error(w, enrollErrText(err), http.StatusForbidden)
			return
		}
		// The node reports reachability failures back over this public
		// path - a different zrok route than the private data share - so
		// the dashboard can see a device that is trying but failing.
		cfg.PingURL = requestBase(r)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, cfg)
	})
	// node-ping: an enrolled node that cannot reach the relay's data path
	// reports that here. Authenticated with the node's own token against
	// the enroll registry, rate-limited to one accepted report per node
	// every few minutes, and strictly advisory: it only annotates the
	// dashboard's offline rows.
	mux.HandleFunc("/node-ping", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 4<<10))
		if err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		var p struct {
			NodeID string `json:"node_id"`
			Token  string `json:"token"`
			Error  string `json:"error"`
		}
		if json.Unmarshal(body, &p) != nil || p.NodeID == "" || len(p.NodeID) > 64 {
			http.Error(w, "bad payload", http.StatusBadRequest)
			return
		}
		if len(p.Error) > 200 {
			p.Error = p.Error[:200]
		}
		if ping == nil || !ping(p.NodeID, p.Token, p.Error) {
			// Unknown node, wrong token, or rate-limited: do not confirm
			// which one to an unauthenticated caller.
			http.Error(w, "not accepted", http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	// install-diag: an installer or node supervisor uploads a short report
	// (preflight failures, config errors, crash-log tails). Authenticated
	// with a live wizard token, rate-limited, size-capped, and strictly
	// additive: reports append to a file the operator reads on the relay
	// host. This is what makes a remote phone debuggable from the relay.
	mux.HandleFunc("/install-diag", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		t := r.URL.Query().Get("t")
		if t == "" || !svc.Valid(t) {
			http.Error(w, "not accepted", http.StatusForbidden)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 8<<10))
		if err != nil || len(bytes.TrimSpace(body)) == 0 {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		diagMu.Lock()
		now := time.Now()
		cutoff := now.Add(-diagWindow)
		recent := diagRecent[t][:0]
		for _, at := range diagRecent[t] {
			if at.After(cutoff) {
				recent = append(recent, at)
			}
		}
		if len(recent) >= diagBurst {
			diagRecent[t] = recent
			diagMu.Unlock()
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		diagRecent[t] = append(recent, now)
		diagMu.Unlock()
		if diagPath != "" {
			prefix := t
			if len(prefix) > 8 {
				prefix = prefix[:8]
			}
			entry := fmt.Sprintf("=== %s token %s... ===\n", time.Now().UTC().Format(time.RFC3339), prefix)
			f, err := os.OpenFile(diagPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
			if err == nil {
				_, _ = f.WriteString(entry)
				_, _ = f.Write(body)
				_, _ = f.WriteString("\n")
				_ = f.Close()
			}
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/a.sh", func(w http.ResponseWriter, r *http.Request) {
		t := r.URL.Query().Get("t")
		zs, zd, zt := svc.ZrokInfo()
		if !knownToken(svc, t) {
			// Anonymous fetch: never leak the private share leg.
			zs, zd, zt = "", "", ""
		}
		buf := []byte(render(androidScript, requestBase(r), t, zs, zd, zt, binDir))
		// Attachment + explicit length: the browser saves the exact bytes
		// and a truncated transfer is detectable instead of silent.
		w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="a.sh"`)
		w.Header().Set("Content-Length", strconv.Itoa(len(buf)))
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(buf)
	})
	mux.HandleFunc("/w.bat", func(w http.ResponseWriter, r *http.Request) {
		t := r.URL.Query().Get("t")
		zs, zd, zt := svc.ZrokInfo()
		if !knownToken(svc, t) {
			zs, zd, zt = "", "", ""
		}
		buf := []byte(render(windowsScript, requestBase(r), t, zs, zd, zt, binDir))
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", `attachment; filename="w.bat"`)
		w.Header().Set("Content-Length", strconv.Itoa(len(buf)))
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(buf)
	})
	mux.HandleFunc("/bin/manifest.txt", func(w http.ResponseWriter, r *http.Request) {
		entries, err := os.ReadDir(binDir)
		if err != nil {
			http.Error(w, "no binary dir", http.StatusNotFound)
			return
		}
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			if !e.IsDir() && binAllow.MatchString(e.Name()) {
				names = append(names, e.Name())
			}
		}
		sort.Strings(names)
		var b strings.Builder
		for _, name := range names {
			p := filepath.Join(binDir, name)
			sum, size, err := binDigest(p)
			if err != nil {
				continue
			}
			fmt.Fprintf(&b, "%s %d %s\n", name, size, sum)
		}
		if b.Len() == 0 {
			http.Error(w, "no binaries built", http.StatusNotFound)
			return
		}
		// Publish the public wizard base so self-updating nodes installed
		// before reachability reporting existed can retrofit ping_url into
		// their agent.json with no manual step.
		if svc != nil {
			if base := svc.BaseURL(); base != "" {
				fmt.Fprintf(&b, "wizard_base %s\n", base)
			}
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(b.String()))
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
		// NEVER expose tokens: /q is reachable through the public wizard URL.
		type qEntry struct {
			NodeID    string    `json:"node_id,omitempty"`
			CreatedAt time.Time `json:"created_at"`
			State     string    `json:"state,omitempty"`
			Shared    bool      `json:"shared,omitempty"`
			Uses      int       `json:"uses,omitempty"`
			MaxUses   int       `json:"max_uses,omitempty"`
		}
		out := make([]qEntry, 0)
		for _, e := range svc.List() {
			q := qEntry{NodeID: e.NodeID, CreatedAt: e.CreatedAt, Uses: e.Uses, MaxUses: e.MaxUses}
			if e.MaxUses > 0 {
				q.Shared = true
			}
			if e.NodeID != "" && state != nil {
				q.State, _ = state(e.NodeID)
			}
			out = append(out, q)
		}
		writeJSON(w, out)
	})
}

// requestBase reconstructs the public base URL. Behind zrok the public host
// arrives in X-Forwarded-Host / Host.
func requestBase(r *http.Request) string {
	scheme := "https"
	if r.TLS == nil {
		scheme = "http"
	}
	if fp := r.Header.Get("X-Forwarded-Proto"); fp != "" {
		scheme = strings.TrimSpace(strings.Split(fp, ",")[0])
	}
	host := r.Host
	if fh := r.Header.Get("X-Forwarded-Host"); fh != "" {
		host = strings.TrimSpace(strings.Split(fh, ",")[0])
	}
	return scheme + "://" + host
}

// render substitutes the base URL, token, zrok leg and per-binary SHA-256
// hashes into a script template. Any "__SHA_<binname>__" placeholder in the
// template becomes the hex SHA-256 of binDir/<binname> (empty when the file
// does not exist), letting install scripts verify their downloads.
func render(tmpl, base, token string, zrokShare, zrokDial, zrokToken string, binDir string) string {
	r := strings.NewReplacer(
		"__VIADUCT_BASE__", base,
		"__VIADUCT_TOKEN__", token,
		"__VIADUCT_ZROK__", zrokShare,
		"__VIADUCT_DIAL__", zrokDial,
		"__VIADUCT_ZTOKEN__", zrokToken,
	)
	out := r.Replace(tmpl)
	if binDir == "" {
		return out
	}
	entries, err := os.ReadDir(binDir)
	if err != nil {
		return out
	}
	pairs := make([]string, 0, len(entries)*4)
	for _, e := range entries {
		if e.IsDir() || !binAllow.MatchString(e.Name()) {
			continue
		}
		if sum := binSHA256(binDir, e.Name()); sum != "" {
			pairs = append(pairs, "__SHA_"+e.Name()+"__", sum)
		}
		if st, err := e.Info(); err == nil {
			pairs = append(pairs, "__SIZE_"+e.Name()+"__", strconv.FormatInt(st.Size(), 10))
		}
	}
	if len(pairs) == 0 {
		return out
	}
	return strings.NewReplacer(pairs...).Replace(out)
}

// binSHAHashes caches hex SHA-256 digests of wizard binaries keyed by
// name|size|mtime so repeated renders never rehash megabytes.
var binSHACache = struct {
	sync.Mutex
	m map[string]string
}{m: map[string]string{}}

func binSHA256(binDir, name string) string {
	p := filepath.Join(binDir, name)
	st, err := os.Stat(p)
	if err != nil || st.IsDir() {
		return ""
	}
	key := fmt.Sprintf("%s|%d|%d", name, st.Size(), st.ModTime().UnixNano())
	binSHACache.Lock()
	defer binSHACache.Unlock()
	if v, ok := binSHACache.m[key]; ok {
		return v
	}
	f, err := os.Open(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	sum := hex.EncodeToString(h.Sum(nil))
	binSHACache.m[key] = sum
	return sum
}

// knownToken reports whether t matches any token the service has ever
// minted (including used and revoked ones). It guards the secret-bearing
// parts of the install scripts from anonymous fetches.
func knownToken(svc *enroll.Service, t string) bool {
	if t == "" {
		return false
	}
	for _, e := range svc.List() {
		if e.Token == t {
			return true
		}
	}
	return false
}

func enrollErrText(err error) string {
	switch {
	case err == enroll.ErrUnknownToken:
		return "unknown or revoked enrollment link"
	case err == enroll.ErrTokenUsed:
		return "this enrollment link was already used (retry window expired)"
	case err == enroll.ErrExhausted:
		return "this shared link has enrolled all its devices; ask the owner to extend it"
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

// pickPlatform classifies a User-Agent into a wizard flow. "other" means we
// could not tell and show every option.
func pickPlatform(ua string) string {
	u := strings.ToLower(ua)
	switch {
	case strings.Contains(u, "android"):
		return "android"
	case strings.Contains(u, "windows"):
		return "windows"
	case strings.Contains(u, "iphone") || strings.Contains(u, "ipad"):
		return "ios"
	case strings.Contains(u, "mac os") || strings.Contains(u, "macintosh"):
		return "mac"
	case strings.Contains(u, "linux") || strings.Contains(u, "cros"):
		return "linux"
	default:
		return "other"
	}
}

// wizardPage renders the one-click setup page. It is fully self-contained
// (no external assets) so it works on any phone browser. The visitor's
// platform is auto-detected from the User-Agent: the matching flow is shown
// as one primary action and the page starts the Windows installer by itself.
func wizardPage(svc *enroll.Service, token string, state StateFunc, ua string, base string) string {
	platform := pickPlatform(ua)
	var b strings.Builder
	b.WriteString("<!doctype html><html><head><meta charset=utf-8>")
	b.WriteString(`<meta name=viewport content="width=device-width,initial-scale=1">`)
	b.WriteString("<title>Viaduct node setup</title><style>")
	b.WriteString(`body{font-family:system-ui,sans-serif;max-width:34rem;margin:2rem auto;padding:0 1rem;line-height:1.5;color:#111}
code,pre{background:#f2f2f2;border-radius:6px;padding:2px 6px;overflow-x:auto;display:block;white-space:pre-wrap;word-break:break-all}
.btn{display:inline-block;background:#0a7d4f;color:#fff;padding:.7rem 1.1rem;border-radius:8px;text-decoration:none;font-weight:600}
ol li{margin:.4rem 0}h2{margin-top:1.6rem}.muted{color:#666;font-size:.9rem}.cmd{user-select:all;-webkit-user-select:all;font-weight:600;padding:.7rem;cursor:pointer}`)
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
	case entry.MaxUses > 0:
		// Shared link: one link, many devices, one node per device.
		left := entry.MaxUses - entry.Uses
		if left < 0 {
			left = 0
		}
		if left == 0 {
			b.WriteString(`<p>This shared link has enrolled all <b>` + fmt.Sprint(entry.MaxUses) + `</b> of its devices. Ask the owner to extend or re-mint it.</p>`)
		} else {
			b.WriteString(`<p><b>Shared link</b> — every device that sets up with it becomes its own node. ` +
				fmt.Sprint(left) + ` of ` + fmt.Sprint(entry.MaxUses) + ` device slots left.</p>`)
			writeFlows(&b, platform, token, base)
			b.WriteString(`<h2>What this does</h2><ol>`)
			b.WriteString(`<li>Downloads the Viaduct node software for your device.</li>`)
			b.WriteString(`<li>Exchanges this link for this device's own credentials.</li>`)
			b.WriteString(`<li>Starts the node, which connects out to the relay and waits in queue.</li>`)
			b.WriteString(`</ol><p class=muted>Nodes queue automatically: the active node serves; when it goes offline, the next online node takes over with no manual step.</p>`)
		}
	case entry.NodeID == "":
		b.WriteString(`<p>This link is <b>unused</b> and works on this device once.</p>`)
		writeFlows(&b, platform, token, base)
		b.WriteString(`<h2>What this does</h2><ol>`)
		b.WriteString(`<li>Downloads the Viaduct node software for your device.</li>`)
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
	b.WriteString(`<script>
function copyCmd(btn, id){
  var t=document.getElementById(id).textContent.trim();
  function ok(){btn.textContent="Copied - paste it in Termux (or a terminal), press enter";}
  function fail(){btn.textContent="Long-press the command box above, choose Select all, then Copy";}
  function legacy(){
    var ta=document.createElement("textarea");ta.value=t;
    ta.style.position="fixed";ta.style.opacity="0";
    document.body.appendChild(ta);ta.focus();ta.select();
    var done=false;
    try{done=document.execCommand("copy");}catch(e){}
    ta.remove();
    if(done){ok();}else{fail();}
  }
  if(navigator.clipboard&&navigator.clipboard.writeText){
    navigator.clipboard.writeText(t).then(ok,legacy);
  } else { legacy(); }
}
</script>`)
	b.WriteString(`</body></html>`)
	return b.String()
}

// writeFlows renders the platform-matched setup flow as the primary action,
// with the other platforms folded away.
func writeFlows(b *strings.Builder, platform, token, base string) {
	switch platform {
	case "android":
		b.WriteString(androidSection(base, token))
		b.WriteString(otherPlatform(`<details><summary>Not Android? Windows / Linux / Mac</summary>`, token, `</details>`, base))
	case "windows":
		b.WriteString(windowsSection(token))
		b.WriteString(otherPlatform(`<details><summary>Not Windows? Android / Linux / Mac</summary>`, token, `</details>`, base))
	case "ios":
		b.WriteString(`<p><b>iPhone / iPad:</b> iOS does not allow background relay apps. Use this link on an Android phone, a Windows PC or a Linux/Mac machine instead — any of them can host a node for you.</p>`)
		b.WriteString(otherPlatform(`<details><summary>Set up on another device</summary>`, token, `</details>`, base))
	case "mac":
		b.WriteString(linuxSection(base, token))
		b.WriteString(otherPlatform(`<details><summary>Not Mac? Android / Windows</summary>`, token, `</details>`, base))
	case "linux":
		b.WriteString(linuxSection(base, token))
		b.WriteString(otherPlatform(`<details><summary>Not Linux? Android / Windows / Mac</summary>`, token, `</details>`, base))
	default:
		b.WriteString(androidSection(base, token))
		b.WriteString(windowsSection(token))
		b.WriteString(linuxSection(base, token))
	}
}

func otherPlatform(open, token, close, base string) string {
	var b strings.Builder
	b.WriteString(open)
	b.WriteString(androidSection(base, token))
	b.WriteString(windowsSection(token))
	b.WriteString(linuxSection(base, token))
	b.WriteString(close)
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

func androidSection(base, token string) string {
	var b strings.Builder
	cmd := `curl -fsSL -H "skip_zrok_interstitial: 1" "` + base + `/a.sh?t=` + html.EscapeString(token) + `" | sh`
	b.WriteString(`<h2>Android (Termux)</h2><ol>`)
	b.WriteString(`<li>Install <a href="https://f-droid.org/en/packages/com.termux/">Termux</a> once (F-Droid), if you don't have it. <a href="https://f-droid.org/F-Droid.apk">Direct APK</a>.</li>`)
	b.WriteString(`<li>Open Termux, paste the command, press enter:</li></ol>`)
	// The command is always visible and one tap selects it whole
	// (user-select:all): mobile browsers often refuse the clipboard API,
	// so manual long-press copy must work with zero extra steps.
	b.WriteString(`<pre id=cmd-android class=cmd>` + html.EscapeString(cmd) + `</pre>`)
	b.WriteString(`<p><button class=btn onclick="copyCmd(this,'cmd-android')">Copy the setup command</button></p>`)
	b.WriteString(`<p class=muted>Android does not let a web page run commands inside Termux, so copy-paste is the one step. The installer does everything else, keeps the node alive (wake lock) and restarts it if it ever stops.</p>`)
	b.WriteString(`<p class=muted>Android 12+ may stop background apps: run <code>adb shell settings put global settings_enable_monitor_phantom_procs false</code> once from a computer, or keep the Termux app open. If the node stops, reopen Termux: the installer hooks the shell so the node restarts automatically. Termux:Boot (F-Droid) adds autostart after a device reboot.</p>`)
	return b.String()
}

func windowsSection(token string) string {
	var b strings.Builder
	b.WriteString(`<h2>Windows</h2><p>The installer is already downloading. Double-click <code>w.bat</code> in your Downloads folder and <b>keep the window open until it says NODE INSTALLED</b> &mdash; the files are served from the relay over the internet, so progress bars move at its upload speed. If the transfer drops, the installer resumes it automatically.</p>`)
	b.WriteString(`<p><a class=btn href="/w.bat?t=` + html.EscapeString(token) + `">Download w.bat again</a></p>`)
	// Fetch-based download with the zrok interstitial skip header: some
	// visitors see zrok's once-per-visitor warning page, and a plain
	// window.location download can capture that HTML instead of the
	// installer. fetch() carries the header, so the bytes come straight
	// from the relay; the plain link stays as the no-JS fallback.
	b.WriteString(`<script>
(function(){
  var url='/w.bat?t=` + html.EscapeString(token) + `';
  if (window.fetch) {
    fetch(url,{headers:{'skip_zrok_interstitial':'1'}}).then(function(r){
      if(!r.ok) throw 0; return r.blob();
    }).then(function(b){
      var a=document.createElement('a');
      a.href=URL.createObjectURL(b); a.download='w.bat';
      document.body.appendChild(a); a.click(); a.remove();
    }).catch(function(){ window.location=url; });
  } else { window.location=url; }
})();
</script>`)
	b.WriteString(`<p class=muted>Windows may show "protected your PC" — choose <b>More info → Run anyway</b>. The installer enrolls this device, starts the node and adds it to your login autostart. Re-running it cleanly replaces an older Viaduct install.</p>`)
	return b.String()
}

func linuxSection(base, token string) string {
	var b strings.Builder
	cmd := `curl -fsSL -H "skip_zrok_interstitial: 1" "` + base + `/a.sh?t=` + html.EscapeString(token) + `" | sh`
	b.WriteString(`<h2>Linux / Mac</h2><p>Open a terminal, paste, press enter:</p>`)
	b.WriteString(`<pre id=cmd-linux class=cmd>` + html.EscapeString(cmd) + `</pre>`)
	b.WriteString(`<p><button class=btn onclick="copyCmd(this,'cmd-linux')">Copy the setup command</button></p>`)
	return b.String()
}

// androidScript installs a node on Termux or any Linux shell. Rendered with
// the public base, the single-use token and the zrok access leg baked in.
// When the platform has no static zrok2 build (32-bit ARM), the script keeps
// the direct relay address as a fallback so LAN deployments still work.
const androidScript = `#!/bin/sh
# Viaduct node installer — rendered per-token; treat as a secret.
set -eu
BASE="__VIADUCT_BASE__"
TOKEN="__VIADUCT_TOKEN__"
ZROK="__VIADUCT_ZROK__"
DIAL="__VIADUCT_DIAL__"
ZTOKEN="__VIADUCT_ZTOKEN__"
DIR="$HOME/.viaduct-node"
mkdir -p "$DIR"
cd "$DIR"
# Node secrets are created below; never let them land world-readable.
umask 077
# Hold a wake lock for the whole install so Android cannot kill the
# downloads when the screen turns off (no-op outside Termux).
command -v termux-wake-lock >/dev/null 2>&1 && termux-wake-lock 2>/dev/null || true
# diag: best-effort report to the relay operator. The server validates
# the wizard token and rate-limits to one report per minute.
diag() {
  curl -fsS -H "skip_zrok_interstitial: 1" --connect-timeout 10 --max-time 20 -X POST --data-binary "$1" "$BASE/install-diag?t=$TOKEN" >/dev/null 2>&1 || true
}
ARCH="$(uname -m)"
case "$ARCH" in
  aarch64|arm64)  B=viaduct-android-arm64;  VSZ="__SIZE_viaduct-android-arm64__";  ZBIN=zrok2-linux-arm64; ZSZ="__SIZE_zrok2-linux-arm64__";  VSHA="__SHA_viaduct-android-arm64__";  ZSHA="__SHA_zrok2-linux-arm64__"  ;;
  x86_64|amd64)   B=viaduct-linux-amd64;    VSZ="__SIZE_viaduct-linux-amd64__";    ZBIN=zrok2-linux-amd64; ZSZ="__SIZE_zrok2-linux-amd64__";  VSHA="__SHA_viaduct-linux-amd64__";    ZSHA="__SHA_zrok2-linux-amd64__"  ;;
  armv7l|armv8l)  B=viaduct-linux-arm;      VSZ="__SIZE_viaduct-linux-arm__";      ZBIN="";                ZSZ="";                            VSHA="__SHA_viaduct-linux-arm__";      ZSHA=""                           ;;
  *) echo "unsupported architecture: $ARCH"; exit 1 ;;
esac
# sha_ok <file> <hash>: exit 0 when the file's SHA-256 matches.
sha_ok() { printf '%s  %s\n' "$2" "$1" | sha256sum -c - >/dev/null 2>&1; }
# dl <url> <out>: download with resume. Public-share transfers can be cut
# mid-body by intermediate proxies; curl -C - continues a partial file and
# the loop retries until the transfer completes or attempts run out.
dl() {
  _u="$1"; _o="$2"; _n=0
  while :; do
    curl -fL -C - --progress-bar -H "skip_zrok_interstitial: 1" --connect-timeout 15 --max-time 900 -o "$_o" "$_u" && return 0
    _n=$((_n+1))
    if [ "$_n" -ge 10 ]; then return 1; fi
    echo "  transfer interrupted - resuming (attempt $_n/10) in 3s..."
    sleep 3
  done
}
# jget <file> <field>: pull one top-level JSON string field. Enrollment
# payloads are flat and machine-generated, so a grep/sed extractor is enough.
jget() { grep -o "\"$2\"[[:space:]]*:[[:space:]]*\"[^\"]*\"" "$1" | head -1 | sed "s/^\"$2\"[[:space:]]*:[[:space:]]*\"//; s/\"\$//"; }
# jlist <file> <field>: pull one top-level JSON string array verbatim.
jlist() { grep -o "\"$2\"[[:space:]]*:[[:space:]]*\[[^]]*\]" "$1" | head -1 | sed "s/^\"$2\"[[:space:]]*:[[:space:]]*//"; }
# Identity reuse: an installed node already has everything it needs to keep
# its place in the queue. Re-running this installer must NEVER exchange the
# link for a new node - that is how duplicate/burned nodes appeared. Only a
# device with no usable identity fetches (or reuses) an enrollment payload.
HAVE_ID=0
if [ -s agent.json ] && [ -s node-id.txt ] && [ -s ca.pem ] && [ -s agent.pem ] && [ -s agent-key.pem ] \
   && [ -n "$(jget agent.json node_id)" ] && [ -n "$(jget agent.json token)" ] \
   && [ -n "$(jget agent.json e2e_key)" ]; then
  HAVE_ID=1
  echo "[1/5] existing node identity found; reusing it - this device keeps its node."
fi
ENROLL_SRC=""
if [ "$HAVE_ID" = 0 ]; then
  if [ -s node.json ] && [ -n "$(jget node.json node_id)" ]; then
    ENROLL_SRC=node.json
    echo "[1/5] cached enrollment found; reusing it."
  elif [ -s enrollment.json ] && [ -n "$(jget enrollment.json node_id)" ]; then
    ENROLL_SRC=enrollment.json
    echo "[1/5] cached enrollment found; reusing it."
  else
    echo "[1/5] enrolling this device (single-use link)..."
    if ! curl -fsS -H "skip_zrok_interstitial: 1" --connect-timeout 15 --max-time 60 -o node.json "$BASE/enroll?t=$TOKEN"; then
      echo "  the server refused the enrollment. Its reason:"
      curl -sS -H "skip_zrok_interstitial: 1" --connect-timeout 15 --max-time 60 "$BASE/enroll?t=$TOKEN" || true
      echo ""
      echo "  retrying once in 5 seconds..."
      sleep 5
      if ! curl -fsS -H "skip_zrok_interstitial: 1" --connect-timeout 15 --max-time 60 -o node.json "$BASE/enroll?t=$TOKEN"; then
        rm -f node.json
        echo "ERROR: enrollment failed twice - see the server's reason above."
        exit 1
      fi
    fi
    ENROLL_SRC=node.json
    diag "enrollment completed for a new device"
  fi
fi
echo "[2/5] downloading viaduct ($B) — about 9 MB, typically 1-3 minutes; watch the bar..."
FSZ=0; [ -f viaduct ] && FSZ=$(wc -c < viaduct | tr -d ' ')
if [ "$FSZ" = "$VSZ" ] && sha_ok viaduct "$VSHA"; then
  echo "  already downloaded and verified; skipping."
else
  # A partial left by an earlier run of a DIFFERENT build must never be
  # resumed: old bytes glued to this build's tail can never verify. The
  # sidecar records which build a partial belongs to.
  if [ "$FSZ" != "$VSZ" ] && { [ ! -f .viaduct.meta ] || [ "$(cat .viaduct.meta 2>/dev/null)" != "$VSHA" ]; }; then
    echo "  removing a partial left by a different build; starting fresh."
    rm -f viaduct .viaduct.meta
  fi
  if [ "$FSZ" = "$VSZ" ]; then
    echo "  existing download is complete but fails its checksum; restarting it."
    rm -f viaduct .viaduct.meta
  fi
  VOK=0
  for VATTEMPT in 1 2; do
    echo "$VSHA" > .viaduct.meta
    if dl "$BASE/bin/$B" viaduct && sha_ok viaduct "$VSHA"; then VOK=1; break; fi
    if [ "$VATTEMPT" = 1 ]; then
      echo "  download did not verify; restarting it fresh in 10s..."
      rm -f viaduct .viaduct.meta
      sleep 10
    fi
  done
  if [ "$VOK" != 1 ]; then
    rm -f viaduct .viaduct.meta
    echo "ERROR: the download kept failing or arriving corrupted; check the"
    echo "connection and rerun the installer."
    exit 1
  fi
  rm -f .viaduct.meta
fi
chmod +x viaduct
echo "[3/5] writing configuration..."
# Keep the direct relay address as fallback before any cached payload is
# renamed. Prefer a payload's relay (public/LAN address); fall back to the
# address an existing agent config already dials.
RELAY_DIRECT=""
for f in enrollment.json node.json agent.json; do
  [ -s "$f" ] || continue
  RELAY_DIRECT="$(sed -n 's/.*"relay"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$f" | head -1)"
  [ -n "$RELAY_DIRECT" ] && break
done
# Preflight: the binary must be able to run at all on this device before
# anything depends on it. The argv probe reports exactly what the device's
# exec layer delivered, so a distant failure can be diagnosed remotely.
if ! VOUT=$(./viaduct version 2>&1); then
  AV=$(./viaduct argv 2>&1 | head -c 400)
  echo "  direct exec failed; retrying with the Termux exec hook cleared..."
  if VOUT2=$(LD_PRELOAD= ./viaduct version 2>&1); then
    : > .clear-preload
    diag "preflight: plain exec failed but LD_PRELOAD= works; argv probe: $AV"
    echo "  works with LD_PRELOAD cleared; the node will start that way."
  else
    echo "ERROR: the viaduct binary cannot run on this device. Its output:"
    echo "$VOUT" | head -5
    diag "preflight: ./viaduct version failed on $(uname -m): $VOUT; argv probe: $AV"
    exit 1
  fi
else
  diag "install preflight ok on $(uname -m); argv probe: $(./viaduct argv 2>&1 | head -c 400)"
fi
# Resolver preflight: viaduct and zrok2 are pure-Go binaries. Android has no
# /etc/resolv.conf, so without help every Go lookup goes to localhost:53 and
# fails with "connection refused". The binary installs a dnsproxyd resolver
# at startup; prove it works now, before the one-time zrok enable and the
# access-leg download depend on it. A build older than this probe is
# tolerated ("unknown command") so a stale binary cannot wedge the install;
# the relay redeploy replaces it on the next run.
if [ -n "$ZROK" ] && [ -n "$ZBIN" ]; then
  VP=""
  if [ -f .clear-preload ]; then VP="LD_PRELOAD="; fi
  echo "  checking DNS resolution..."
  if ! DNS_OUT=$($VP ./viaduct dns api-v2.zrok.io 2>&1); then
    case "$DNS_OUT" in
      *"unknown command"*)
        echo "  DNS preflight skipped: this viaduct build has no 'dns' command."
        diag "dns preflight skipped: old viaduct binary on $(uname -m)"
        ;;
      *)
        echo "ERROR: this device's Go resolver cannot look up api-v2.zrok.io,"
        echo "so the zrok access leg cannot reach the relay. Probe output:"
        echo "$DNS_OUT" | head -5 | sed 's/^/    /'
        diag "dns preflight failed on $(uname -m): $(printf '%s' "$DNS_OUT" | tr '\n' ' ' | head -c 400)"
        exit 1
        ;;
    esac
  else
    DNS_LINE=$(printf '%s\n' "$DNS_OUT" | grep '^api-v2.zrok.io:' | head -1)
    if [ -z "$DNS_LINE" ]; then DNS_LINE="lookup succeeded"; fi
    echo "  DNS resolution works: $DNS_LINE"
    diag "dns preflight ok on $(uname -m): $(printf '%s' "$DNS_OUT" | tr '\n' ' ' | head -c 400)"
  fi
fi
# Materialize the node files directly from the enrollment payload. This is
# the same transform as "viaduct node-init", done in the shell so the
# install never depends on exec quirks of the freshly downloaded binary.
# An existing identity is kept verbatim (certs, node id, token, e2e key);
# only the transport fields (relay/ping_url) are refreshed to the current
# relay configuration. Relative TLS paths resolve against the directory
# that holds agent.json itself, so plain filenames are correct here.
if [ "$HAVE_ID" = 0 ]; then
  printf '%b' "$(jget "$ENROLL_SRC" ca)" > ca.pem
  printf '%b' "$(jget "$ENROLL_SRC" cert)" > agent.pem
  printf '%b' "$(jget "$ENROLL_SRC" key)" > agent-key.pem
  NID=$(jget "$ENROLL_SRC" node_id); SNAME=$(jget "$ENROLL_SRC" server_name)
  TOK=$(jget "$ENROLL_SRC" token);    E2E=$(jget "$ENROLL_SRC" e2e_key)
  KID=$(jget "$ENROLL_SRC" key_id);   CANDJSON=$(jlist "$ENROLL_SRC" relay_candidates)
else
  NID=$(jget agent.json node_id); SNAME=$(jget agent.json server_name)
  TOK=$(jget agent.json token);    E2E=$(jget agent.json e2e_key)
  KID=$(jget agent.json key_id);   CANDJSON=$(jlist agent.json relay_candidates)
fi
[ -n "$CANDJSON" ] || CANDJSON="[]"
PURL="$BASE"
ARELAY=""
if [ -n "$ZROK" ] && [ -n "$DIAL" ]; then ARELAY="$DIAL"; fi
if [ -z "$ARELAY" ]; then
  # No zrok on this device: prefer the relay's LAN address (the primary
  # "relay" field is often 127.0.0.1 on the relay host itself).
  ARELAY=$(printf '%s' "$CANDJSON" | sed -n 's/^\[[[:space:]]*"\([^"]*\)".*/\1/p')
fi
[ -n "$ARELAY" ] || ARELAY="$RELAY_DIRECT"
MOK=1
for f in ca.pem agent.pem agent-key.pem; do
  { [ -s "$f" ] && grep -q "BEGIN" "$f"; } || MOK=0
done
if [ "$MOK" != 1 ] || [ -z "$NID" ] || [ -z "$TOK" ] || [ -z "$E2E" ] || [ -z "$SNAME" ] || [ -z "$ARELAY" ]; then
  echo "ERROR: the enrollment material could not be turned into a node config."
  diag "materialize failed: have_id=$HAVE_ID nid=${NID:-none} relay=${ARELAY:-none} ca_bytes=$(wc -c < ca.pem 2>/dev/null || echo 0)"
  exit 1
fi
umask 077
cat > agent.json <<EOJ
{
  "role": "agent",
  "relay": "$ARELAY",
  "server_name": "$SNAME",
  "node_id": "$NID",
  "tls": {"ca": "ca.pem", "cert": "agent.pem", "key": "agent-key.pem"},
  "token": "$TOK",
  "e2e_key": "$E2E",
  "key_id": "$KID",
  "relay_candidates": $CANDJSON,
  "stats_listen": "127.0.0.1:18082",
  "ping_url": "$PURL",
  "log_level": "info"
}
EOJ
printf '%s' "$NID" > node-id.txt
# Keep the enrollment payload for audit/recovery. Future installer runs
# reuse the identity above and never exchange a link for a new node.
if [ -n "$ENROLL_SRC" ] && [ "$ENROLL_SRC" != "enrollment.json" ]; then
  mv -f "$ENROLL_SRC" enrollment.json
fi
chmod 600 enrollment.json 2>/dev/null || true
rm -f node.json.old
if [ -n "$ZROK" ] && [ -n "$ZBIN" ]; then
  ZMB=$((ZSZ / 1048576))
  echo "[4/5] downloading the zrok access leg ($ZBIN, about ${ZMB} MB)..."
  echo "      this is the big one - on a phone it can take 10-30 minutes."
  echo "      Keep Termux open and the screen on; it resumes if interrupted."
  ZF=0; [ -f zrok2 ] && ZF=$(wc -c < zrok2 | tr -d ' ')
  if [ "$ZF" = "$ZSZ" ] && sha_ok zrok2 "$ZSHA"; then
    echo "  access leg already downloaded and verified."
  else
    # Same rule as the main binary: never resume a partial from a
    # different build; the sidecar records which build it belongs to.
    if [ "$ZF" != "$ZSZ" ] && { [ ! -f .zrok.meta ] || [ "$(cat .zrok.meta 2>/dev/null)" != "$ZSHA" ]; }; then
      echo "  removing a stale access-leg partial; starting fresh."
      rm -f zrok2 .zrok.meta
    fi
    if [ "$ZF" = "$ZSZ" ]; then
      echo "  existing access-leg download is complete but fails its checksum; restarting it."
      rm -f zrok2 .zrok.meta
    fi
    ZOK=0
    for ZATTEMPT in 1 2; do
      echo "$ZSHA" > .zrok.meta
      if dl "$BASE/bin/$ZBIN" zrok2 && sha_ok zrok2 "$ZSHA"; then ZOK=1; break; fi
      if [ "$ZATTEMPT" = 1 ]; then
        echo "  access-leg download did not verify; restarting it fresh in 10s..."
        rm -f zrok2 .zrok.meta
        sleep 10
      fi
    done
    if [ "$ZOK" != 1 ]; then
      rm -f zrok2 .zrok.meta
      echo "ERROR: the access-leg download kept failing. Without it this"
      echo "device cannot reach the relay, so no node was started."
      echo "Nothing is broken - rerun the installer on a stable connection."
      exit 1
    fi
    rm -f .zrok.meta
  fi
  chmod +x zrok2
  ZSHA12=$(printf '%s' "$ZSHA" | cut -c1-12)
  echo "  access leg verified: zrok2 build ${ZSHA12}."
  # The build id makes a stale installer or cached download visible in one
  # glance: the relay's /bin/manifest.txt always shows the current value.
  diag "access leg verified ($ZSZ bytes, build ${ZSHA12})"
  # zrok private access requires a one-time environment enable on this
  # device (it provisions the local identity the access uses). --headless
  # is mandatory: without it the command opens a TUI that never completes
  # in Termux. Skipped when an environment already exists; run-zrok.sh
  # re-enables a missing or revoked environment at runtime.
  if [ ! -f "$HOME/.zrok2/environment.json" ]; then
    if [ -z "$ZTOKEN" ]; then
      echo "ERROR: this relay has no zrok account token configured, so the"
      echo "access leg cannot be enabled on this device."
      diag "zrok2 enable skipped: relay has no zrok_token configured"
      exit 1
    fi
    echo "  enabling the zrok environment (one-time)..."
    if ! ./zrok2 enable --headless "$ZTOKEN" >> zrok.log 2>&1; then
      echo "ERROR: the zrok environment could not be enabled; without it the"
      echo "node cannot reach the relay. Rerun the installer to retry."
      echo "Last lines of zrok.log:"
      tail -n 12 zrok.log 2>/dev/null | sed 's/^/    /'
      diag "zrok2 enable failed on $(uname -m): $(tail -c 300 zrok.log 2>/dev/null | tr '\n' ' ')"
      exit 1
    fi
    echo "  zrok environment enabled."
    diag "zrok2 environment enabled on $(uname -m)"
  fi
  # Supervisor for the access leg. It cannot rely on the installer's
  # one-time enable: environments go missing after app updates and can be
  # revoked server-side. Re-enable when absent, and after repeated
  # failures replace the local environment so the device recovers on its
  # own instead of silently dialing a dead local port forever.
  cat > run-zrok.sh <<ZRLOOP
#!/bin/sh
cd "\$(dirname "\$0")"
FAILS=0
while true; do
  if [ ! -f "\$HOME/.zrok2/environment.json" ]; then
    if [ -n "$ZTOKEN" ]; then
      ./zrok2 enable --headless "$ZTOKEN" >> zrok.log 2>&1 || sleep 10
    fi
  fi
  ./zrok2 access private "$ZROK" --headless --bind "$DIAL" >> zrok.log 2>&1
  RC=\$?
  if [ "\$RC" -eq 0 ]; then
    FAILS=0
    sleep 3
    continue
  fi
  # A signal exit (watchdog recycle or shutdown) is not a broken
  # environment: it must not count toward the wipe-and-re-enable threshold.
  if [ "\$RC" -ge 128 ]; then
    sleep 3
    continue
  fi
  FAILS=\$((FAILS + 1))
  if [ "\$FAILS" -ge 3 ]; then
    FAILS=0
    if [ -n "$ZTOKEN" ]; then
      ./zrok2 disable >> zrok.log 2>&1
      rm -f "\$HOME/.zrok2/environment.json"
      ./zrok2 enable --headless "$ZTOKEN" >> zrok.log 2>&1 || sleep 5
    fi
  fi
  sleep 3
done
ZRLOOP
  chmod +x run-zrok.sh
fi
if [ -z "$ZROK" ] || [ -z "$ZBIN" ]; then
  # No zrok leg: point the agent straight at the relay (LAN/public deployments).
  sed -i.bak "s#\"relay\": *\"[^\"]*\"#\"relay\": \"$RELAY_DIRECT\"#" agent.json && rm -f agent.json.bak
fi
cat > update-node.sh <<UPD
#!/bin/sh
# Viaduct node self-update, run after the node process exits. Baked in at
# install time: relay base "$BASE", binary "$B", build sha "$VSHA".
cd "\$(dirname "\$0")"
curl -fsS -H "skip_zrok_interstitial: 1" --connect-timeout 15 --max-time 60 -o manifest.new "$BASE/bin/manifest.txt" 2>/dev/null || { rm -f manifest.new; exit 0; }
NSHA=\$(awk '/^$B /{print \$3}' manifest.new)
CSHA=\$(cat viaduct.sha 2>/dev/null)
[ -n "\$CSHA" ] || CSHA="$VSHA"
if [ -n "\$NSHA" ] && [ "\$NSHA" != "\$CSHA" ]; then
  curl -fL -H "skip_zrok_interstitial: 1" --connect-timeout 15 --max-time 900 -o viaduct.new "$BASE/bin/$B" 2>/dev/null
  if [ -f viaduct.new ] && sha256sum viaduct.new 2>/dev/null | awk '{print \$1}' | grep -qi "\$NSHA"; then
    rm -f viaduct.old
    mv viaduct viaduct.old 2>/dev/null
    mv viaduct.new viaduct
    chmod +x viaduct
    echo "\$NSHA" > viaduct.sha
    # Retrofit reachability reporting NOW: the new binary accepts
    # ping_url, so patching agent.json is safe (the old would reject).
    WBASE=\$(awk '/^wizard_base /{print \$2}' manifest.new 2>/dev/null)
    if [ -n "\$WBASE" ] && ! grep -q ping_url agent.json 2>/dev/null; then
      awk -v w="\$WBASE" 'BEGIN{q=sprintf("%c",34)} !d && /[{]/ { print "{"; print "  " q "ping_url" q ": " q w q ","; d=1; next } { print }' agent.json > agent.json.new && mv agent.json.new agent.json
    fi
  else
    rm -f viaduct.new
  fi
fi
rm -f manifest.new
exit 0
UPD
chmod +x update-node.sh
cat > run-node.sh <<'LOOP'
#!/bin/sh
cd "$(dirname "$0")"
# Start the access supervisor only when one is not already running; a
# reinstall must never leave two supervisors competing for the local port.
if [ -f run-zrok.sh ]; then
  ZRUN=0
  if command -v pgrep >/dev/null 2>&1; then
    pgrep -f "run-zrok.sh" >/dev/null 2>&1 && ZRUN=1
  elif [ -f zrok.pid ] && kill -0 "$(cat zrok.pid 2>/dev/null)" 2>/dev/null; then
    ZRUN=1
  fi
  if [ "$ZRUN" = 0 ]; then
    nohup ./run-zrok.sh >/dev/null 2>&1 &
    echo $! > zrok.pid
  fi
fi
# Watchdog: the OS (Termux background limits, device sleep) can kill the
# zrok access supervisor while this loop survives. Revive it every 10s so
# the node never sits dialing a dead local port.
(
  while true; do
    sleep 10
    [ -f run-zrok.sh ] || continue
    if command -v pgrep >/dev/null 2>&1; then
      pgrep -f "run-zrok.sh" >/dev/null 2>&1 && continue
    elif [ -f zrok.pid ]; then
      kill -0 "$(cat zrok.pid 2>/dev/null)" 2>/dev/null && continue
    else
      continue
    fi
    nohup ./run-zrok.sh >/dev/null 2>&1 &
    echo $! > zrok.pid
  done
) &
# Link watchdog: the agent retries internally forever, so a wedged access
# leg (listener alive but its ziti session dead) is invisible to this loop.
# Poll the agent's own stats; after ~90s without a relay link recycle the
# access leg (the supervisor respawns it), and after ~5min recycle the agent
# process itself. Restarts are local and cheap; the zrok environment is kept.
(
  BAD=0
  while true; do
    sleep 15
    OK=0
    if command -v curl >/dev/null 2>&1; then
      ST=$(curl -fsS --max-time 3 http://127.0.0.1:18082/stats 2>/dev/null) || ST=""
      case "$ST" in *'"connected":true'*) OK=1 ;; esac
    else
      OK=1
    fi
    if [ "$OK" = 1 ]; then
      BAD=0
      continue
    fi
    BAD=$((BAD + 1))
    if [ "$BAD" -eq 6 ]; then
      echo "$(date -u +%FT%TZ) watchdog: no relay link for 90s; recycling the access leg" >> node.log
      pkill -f "zrok2 access private" 2>/dev/null || true
    fi
    if [ "$BAD" -eq 20 ]; then
      echo "$(date -u +%FT%TZ) watchdog: no relay link for 5min; recycling the agent" >> node.log
      pkill -f "viaduct agent -config" 2>/dev/null || true
      BAD=0
    fi
  done
) &
# Keep the node alive with the screen off (Termux builtin; no-op elsewhere).
command -v termux-wake-lock >/dev/null 2>&1 && termux-wake-lock
# Some devices exec this binary correctly only with the Termux LD_PRELOAD
# hook out of the way; the installer records that proof in .clear-preload.
[ -f .clear-preload ] && unset LD_PRELOAD
while true; do
  ./viaduct agent -config agent.json >> node.log 2>&1
  # The node process exited. Self-report the log tail to the relay
  # operator (best-effort, throttled to one report per 10 minutes) so a
  # remote device is debuggable without hands on it.
  DURL=$(cat .diagurl 2>/dev/null)
  if [ -s node.log ] && [ -f .token ] && [ -n "$DURL" ] && command -v curl >/dev/null 2>&1; then
    now=$(date +%s); last=$(cat .last-diag 2>/dev/null || echo 0)
    if [ $((now - last)) -ge 600 ]; then
      echo $(date +%s) > .last-diag
      { echo "--- agent exited on $(uname -m), node.log tail ---"; tail -c 2500 node.log; } | \
        curl -fsS -H "skip_zrok_interstitial: 1" --connect-timeout 10 --max-time 20 -X POST --data-binary @- "$DURL?t=$(cat .token)" >/dev/null 2>&1 || true
    fi
  fi
  # Opportunistically self-update before restarting.
  [ -f update-node.sh ] && ./update-node.sh >/dev/null 2>&1
  sleep 5
done
LOOP
chmod +x run-node.sh
# One-command restart for when Termux was closed (nohup'd processes die
# with the session; reopening Termux alone does not revive the node).
cat > start-node.sh <<START
#!/bin/sh
cd "\$(dirname "\$0")"
# pgrep is the reliable check; the pidfile covers devices without procps.
if command -v pgrep >/dev/null 2>&1; then
  if pgrep -f "run-node.sh" >/dev/null 2>&1; then
    echo "Node is already running."
    exit 0
  fi
elif [ -f node.pid ] && kill -0 "\$(cat node.pid 2>/dev/null)" 2>/dev/null; then
  echo "Node is already running."
  exit 0
fi
nohup ./run-node.sh >/dev/null 2>&1 </dev/null &
echo \$! > node.pid
echo "Node started. Give it ~30 seconds, then check: $BASE/q"
START
chmod +x start-node.sh
# Termux:Boot autostart: written whenever this looks like Termux (or the
# boot directory already exists). The node starts on every device boot
# as soon as the Termux:Boot add-on is installed - no manual step.
if { [ -n "${PREFIX:-}" ] && [ "${PREFIX#*com.termux}" != "$PREFIX" ]; } || [ -d "$HOME/.termux/boot" ]; then
  mkdir -p "$HOME/.termux/boot"
  cat > "$HOME/.termux/boot/viaduct-node.sh" <<BOOTSH
#!/data/data/com.termux/files/usr/bin/sh
sh "$HOME/.viaduct-node/start-node.sh"
BOOTSH
fi
# Termux shell-open autostart: Android can kill the node's processes while
# the app stays installed, and Termux:Boot only runs at device boot. A
# guarded hook in the shell profiles revives the node whenever a Termux
# session opens, so reopening the app is enough to get back online.
HOOK='# >>> viaduct-node autostart >>>
case "$-" in *i*) if [ -x "$HOME/.viaduct-node/start-node.sh" ]; then sh "$HOME/.viaduct-node/start-node.sh" >/dev/null 2>&1 || true; fi ;; esac
# <<< viaduct-node autostart >>>'
if [ -n "${PREFIX:-}" ] && [ "${PREFIX#*com.termux}" != "$PREFIX" ]; then
  add_hook() {
    if [ -f "$1" ] && grep -q "viaduct-node autostart" "$1" 2>/dev/null; then
      return 0
    fi
    printf '\n%s\n' "$HOOK" >> "$1"
  }
  mkdir -p "$PREFIX/etc/profile.d" 2>/dev/null || true
  if [ -d "$PREFIX/etc/profile.d" ]; then
    printf '%s\n' "$HOOK" > "$PREFIX/etc/profile.d/viaduct-node.sh"
  fi
  add_hook "$HOME/.profile"
  add_hook "$HOME/.bashrc"
  [ -f "$HOME/.bash_profile" ] && add_hook "$HOME/.bash_profile"
  diag "termux shell-open autostart installed"
fi
# Stop every old loop before starting the new one. Killing the supervisor
# scripts first stops them from reviving the children mid-upgrade; otherwise
# a duplicate run-node.sh/watchdog can spawn a second access leg that fights
# this install for the local port and repeatedly wipes the zrok environment.
pkill -f "run-node.sh" 2>/dev/null || true
pkill -f "run-zrok.sh" 2>/dev/null || true
pkill -f "viaduct agent -config" 2>/dev/null || true
pkill -f "zrok2 access private" 2>/dev/null || true
# Credentials for the supervisor self-reporting endpoint.
printf '%s' "$TOKEN" > .token
printf '%s' "$BASE/install-diag" > .diagurl
echo "[5/5] starting the node..."
nohup ./run-node.sh >/dev/null 2>&1 &
echo $! > node.pid
sleep 3
# Boot report: ~20 seconds after start, self-report the first logs so the
# operator can see the boot (or diagnose a silent failure) without hands
# on the device.
cat > boot-report.sh <<'BOOT'
#!/bin/sh
cd "$(dirname "$0")"
sleep 20
D=$(cat .diagurl 2>/dev/null); T=$(cat .token 2>/dev/null)
[ -n "$D" ] && [ -n "$T" ] || exit 0
{ echo "--- boot report $(date -u +%FT%TZ) node=$(cat node-id.txt 2>/dev/null) ---"
  echo "[node.log]"; tail -c 1200 node.log 2>/dev/null
  echo ""; echo "[zrok.log]"; tail -c 800 zrok.log 2>/dev/null
} | curl -fsS -H "skip_zrok_interstitial: 1" --connect-timeout 10 --max-time 20 -X POST --data-binary @- "$D?t=$T" >/dev/null 2>&1
BOOT
chmod +x boot-report.sh
nohup ./boot-report.sh >/dev/null 2>&1 &
echo ""
echo "NODE INSTALLED. The node is starting; give it ~30 seconds and it"
echo "appears on the dashboard automatically."
echo "IMPORTANT: keep Termux open (you can minimise it). If Android stops"
echo "the node, just reopen Termux - it restarts automatically. You can"
echo "also run: sh ~/.viaduct-node/start-node.sh"
echo "Install the Termux:Boot add-on for autostart after device reboot."
echo "Queue status: $BASE/q"
`

// windowsScript installs a node on Windows. Rendered per-token; includes the
// zrok access leg and writes run-node.bat (autostart target) itself.
const windowsScript = `@echo off
rem Viaduct node installer - rendered per-token; treat as a secret.
setlocal
set "BASE=__VIADUCT_BASE__"
set "TOKEN=__VIADUCT_TOKEN__"
set "ZROK=__VIADUCT_ZROK__"
set "DIAL=__VIADUCT_DIAL__"
set "ZTOKEN=__VIADUCT_ZTOKEN__"
set "DIR=%LOCALAPPDATA%\ViaductNode"
mkdir "%DIR%" 2>nul
cd /d "%DIR%"
set "VSHA=__SHA_viaduct-windows-amd64.exe__"
set "VSZ=__SIZE_viaduct-windows-amd64.exe__"
set "ZSHA=__SHA_zrok2-windows-amd64.exe__"
set "ZSZ=__SIZE_zrok2-windows-amd64.exe__"
set /a VTRIES=0
echo [1/5] checking for an existing node identity...
rem Re-running the installer on an installed device must keep its identity:
rem exchanging the link again would mint a brand-new node and strand the
rem original one as an offline duplicate.
set "HAVE_ID=0"
if exist agent.json if exist node-id.txt if exist ca.pem if exist agent.pem if exist agent-key.pem set "HAVE_ID=1"
if "%HAVE_ID%"=="1" (
  echo   existing node identity found; reusing it - no new node.
  goto :enroll_ready
)
if exist node.json (
  echo   cached enrollment found; reusing it.
  goto :enroll_ready
)
if exist enrollment.json (
  copy /y enrollment.json node.json >nul 2>&1
  echo   cached enrollment found; reusing it.
  goto :enroll_ready
)
echo   enrolling this device (enrollment link)...
curl -fsS -H "skip_zrok_interstitial: 1" --connect-timeout 15 --max-time 60 -o node.json "%BASE%/enroll?t=%TOKEN%"
if errorlevel 1 (
  del node.json >nul 2>&1
  echo   the server refused the enrollment. Its reason:
  curl -sS -H "skip_zrok_interstitial: 1" --connect-timeout 15 --max-time 60 "%BASE%/enroll?t=%TOKEN%"
  echo.
  echo   retrying once in 5 seconds...
  %SystemRoot%\System32\timeout.exe /t 5 /nobreak >nul
  curl -fsS -H "skip_zrok_interstitial: 1" --connect-timeout 15 --max-time 60 -o node.json "%BASE%/enroll?t=%TOKEN%"
  if errorlevel 1 (
    del node.json >nul 2>&1
    goto :fail
  )
)
:enroll_ready
echo [2/5] downloading viaduct (about 12 MB - takes 1-3 minutes, watch the bar)...
rem Resume loop: partial files continue with curl -C -; a complete file with a
rem wrong checksum is deleted and re-downloaded fresh.
:dl_v
set "FSZ=0"
if exist viaduct.exe for %%A in (viaduct.exe) do set "FSZ=%%~zA"
rem A partial left by an earlier run of a DIFFERENT build must never be
rem resumed: old bytes glued to this build's tail can never verify. The
rem sidecar records which build a partial belongs to.
if not "%FSZ%"=="%VSZ%" if exist viaduct.exe (
  set "RESUME_OK="
  if exist viaduct.meta for /f "usebackq delims=" %%M in ("viaduct.meta") do if /i "%%M"=="%VSHA%" set "RESUME_OK=1"
  if not defined RESUME_OK (
    echo   removing a partial left by a different build; starting fresh.
    del viaduct.exe viaduct.meta 2>nul
  )
)
if "%FSZ%"=="%VSZ%" (
  certutil -hashfile viaduct.exe SHA256 2>nul | findstr /i "%VSHA%" >nul && goto :dl_v_ok
  echo   existing download is complete but fails its checksum; restarting it.
  del viaduct.exe viaduct.meta 2>nul
)
set /a VTRIES+=1
if %VTRIES% GTR 12 goto :fail
>"viaduct.meta" echo %VSHA%
curl -fL -C - --progress-bar -H "skip_zrok_interstitial: 1" --connect-timeout 15 --max-time 900 -o viaduct.exe "%BASE%/bin/viaduct-windows-amd64.exe"
if errorlevel 1 (
  echo   transfer interrupted - resuming in 3 seconds ^(attempt %VTRIES% of 12^)...
  %SystemRoot%\System32\timeout.exe /t 3 /nobreak >nul
)
goto :dl_v
:dl_v_ok
del viaduct.meta 2>nul
echo [3/5] writing configuration...
set "REL="
if not "%ZROK%"=="" if not "%DIAL%"=="" set "REL=%DIAL%"
if "%HAVE_ID%"=="1" goto :reuse_id
viaduct.exe node-init -config node.json -dir "%DIR%" || goto :fail
if exist node.json move /y node.json enrollment.json >nul 2>&1
goto :id_ready
:reuse_id
echo   keeping this device's enrolled identity - certificates, node id and token.
powershell -NoProfile -Command "$p='%DIR%\agent.json'; $c=Get-Content -Raw $p | ConvertFrom-Json; if ('%REL%' -ne '') { $c.relay='%REL%' }; if ($c.PSObject.Properties['ping_url']) { $c.ping_url='%BASE%' } else { $c | Add-Member -NotePropertyName ping_url -NotePropertyValue '%BASE%' -Force }; if (Test-Path '%DIR%\enrollment.json') { $n=Get-Content -Raw '%DIR%\enrollment.json' | ConvertFrom-Json; if ($n.relay_candidates) { $c | Add-Member -NotePropertyName relay_candidates -NotePropertyValue $n.relay_candidates -Force } }; $c | ConvertTo-Json -Depth 8 | Set-Content -Encoding ASCII $p"
if errorlevel 1 goto :fail
:id_ready
rem Self-update script: written line-by-line (no parenthesized block) so
rem parens in the generated text can never break the installer's parser.
> "%DIR%\update-node.bat" echo @echo off
>> "%DIR%\update-node.bat" echo rem Viaduct node self-update, called by run-node.bat every ~30 minutes.
>> "%DIR%\update-node.bat" echo rem When the relay's manifest differs from the installed build: rename the
>> "%DIR%\update-node.bat" echo rem running exe aside - allowed while running - rename the new one in,
>> "%DIR%\update-node.bat" echo rem kill the old process, and let the supervisor restart the new build.
>> "%DIR%\update-node.bat" echo cd /d "%DIR%"
>> "%DIR%\update-node.bat" echo set "CURSHA=__SHA_viaduct-windows-amd64.exe__"
>> "%DIR%\update-node.bat" echo if exist viaduct.sha set /p CURSHA=^<viaduct.sha
>> "%DIR%\update-node.bat" echo curl -fsS -H "skip_zrok_interstitial: 1" --connect-timeout 15 --max-time 60 -o manifest.new "%BASE%/bin/manifest.txt" 2^>nul
>> "%DIR%\update-node.bat" echo if errorlevel 1 goto :cleanup
>> "%DIR%\update-node.bat" echo set "VSHA_NEW="
>> "%DIR%\update-node.bat" echo for /f "tokens=3" %%%%S in ('%SystemRoot%\System32\findstr.exe /b /c:"viaduct-windows-amd64.exe " manifest.new') do set "VSHA_NEW=%%%%S"
>> "%DIR%\update-node.bat" echo if not defined VSHA_NEW goto :cleanup
>> "%DIR%\update-node.bat" echo if /i "%%VSHA_NEW%%"=="%%CURSHA%%" goto :cleanup
>> "%DIR%\update-node.bat" echo del viaduct.exe.old ^>nul 2^>^&1
>> "%DIR%\update-node.bat" echo set /a UTRIES=0
>> "%DIR%\update-node.bat" echo :u_dl
>> "%DIR%\update-node.bat" echo set /a UTRIES+=1
>> "%DIR%\update-node.bat" echo if %%UTRIES%% GTR 12 goto :cleanup
>> "%DIR%\update-node.bat" echo curl -fL -C - -H "skip_zrok_interstitial: 1" --connect-timeout 15 --max-time 900 -o viaduct.exe.new "%BASE%/bin/viaduct-windows-amd64.exe" 2^>nul
>> "%DIR%\update-node.bat" echo if errorlevel 1 (
>> "%DIR%\update-node.bat" echo   %SystemRoot%\System32\ping.exe -n 4 127.0.0.1 ^>nul
>> "%DIR%\update-node.bat" echo   goto :u_dl
>> "%DIR%\update-node.bat" echo ^)
>> "%DIR%\update-node.bat" echo %SystemRoot%\System32\certutil.exe -hashfile viaduct.exe.new SHA256 ^| %SystemRoot%\System32\findstr.exe /i "%%VSHA_NEW%%" ^>nul
>> "%DIR%\update-node.bat" echo if errorlevel 1 goto :u_bad
>> "%DIR%\update-node.bat" echo ren viaduct.exe viaduct.exe.old ^>nul 2^>^&1
>> "%DIR%\update-node.bat" echo ren viaduct.exe.new viaduct.exe ^>nul 2^>^&1
>> "%DIR%\update-node.bat" echo %SystemRoot%\System32\taskkill.exe /IM viaduct.exe /F ^>nul 2^>^&1
>> "%DIR%\update-node.bat" echo echo %%VSHA_NEW%%^>viaduct.sha
>> "%DIR%\update-node.bat" echo echo [update] node binary updated; restarting on the new build.
>> "%DIR%\update-node.bat" echo rem Retrofit reachability reporting NOW: the new binary accepts ping_url,
>> "%DIR%\update-node.bat" echo rem so patching agent.json is safe (the old one would reject the field).
>> "%DIR%\update-node.bat" echo set "WBASE="
>> "%DIR%\update-node.bat" echo for /f "tokens=2" %%%%W in ('%SystemRoot%\System32\findstr.exe /b /c:"wizard_base " manifest.new') do set "WBASE=%%%%W"
>> "%DIR%\update-node.bat" echo if defined WBASE %SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -Command "$c=Get-Content -Raw agent.json | ConvertFrom-Json; if (-not $c.ping_url) { $c | Add-Member -NotePropertyName ping_url -NotePropertyValue '%%WBASE%%' -Force; $c | ConvertTo-Json -Depth 8 | Set-Content -Encoding ASCII agent.json }"
>> "%DIR%\update-node.bat" echo goto :cleanup
>> "%DIR%\update-node.bat" echo :u_bad
>> "%DIR%\update-node.bat" echo del viaduct.exe.new ^>nul 2^>^&1
>> "%DIR%\update-node.bat" echo goto :cleanup
>> "%DIR%\update-node.bat" echo :cleanup
>> "%DIR%\update-node.bat" echo del manifest.new ^>nul 2^>^&1
>> "%DIR%\update-node.bat" echo exit /b 0
if "%ZROK%"=="" goto :no_zrok
echo [4/5] downloading the zrok access leg (takes 1-3 minutes, watch the bar)...
set /a ZTRIES=0
:dl_z
set "FSZ=0"
if exist zrok2.exe for %%A in (zrok2.exe) do set "FSZ=%%~zA"
if not "%FSZ%"=="%ZSZ%" if exist zrok2.exe (
  set "ZRESUME_OK="
  if exist zrok2.meta for /f "usebackq delims=" %%M in ("zrok2.meta") do if /i "%%M"=="%ZSHA%" set "ZRESUME_OK=1"
  if not defined ZRESUME_OK (
    echo   removing a stale access-leg partial; starting fresh.
    del zrok2.exe zrok2.meta 2>nul
  )
)
if "%FSZ%"=="%ZSZ%" (
  certutil -hashfile zrok2.exe SHA256 2>nul | findstr /i "%ZSHA%" >nul && goto :dl_z_ok
  echo   existing download is complete but fails its checksum; restarting it.
  del zrok2.exe zrok2.meta 2>nul
)
set /a ZTRIES+=1
if %ZTRIES% GTR 12 goto :dl_z_giveup
>"zrok2.meta" echo %ZSHA%
curl -fL -C - --progress-bar -H "skip_zrok_interstitial: 1" --connect-timeout 15 --max-time 900 -o zrok2.exe "%BASE%/bin/zrok2-windows-amd64.exe"
if errorlevel 1 (
  echo   transfer interrupted - resuming in 3 seconds ^(attempt %ZTRIES% of 12^)...
  %SystemRoot%\System32\timeout.exe /t 3 /nobreak >nul
)
goto :dl_z
:dl_z_giveup
if not defined ZRETRY (
  set "ZRETRY=1"
  echo   zrok2 download failed; retrying once in 10 seconds...
  %SystemRoot%\System32\timeout.exe /t 10 /nobreak >nul
  set /a ZTRIES=0
  goto dl_z
)
echo   zrok2 download failed again. Without the access leg this PC cannot
echo reach the relay, so the node was NOT started. Nothing is broken -
echo run w.bat again on a stable connection.
goto :fail
:dl_z_ok
del zrok2.meta 2>nul
rem One-time zrok environment enable: private access provisions a local
rem identity and refuses to run without it. Skipped when already enabled.
if exist "%USERPROFILE%\.zrok2\environment.json" goto :z_enabled
if "%ZTOKEN%"=="" (
  echo   this relay has no zrok account token configured; the access leg
  echo   cannot be enabled on this PC.
  goto :fail
)
echo   enabling the zrok environment ^(one-time^)...
"%DIR%\zrok2.exe" enable --headless %ZTOKEN% >> "%DIR%\zrok.log" 2>&1
if errorlevel 1 (
  echo   the zrok environment could not be enabled; see zrok.log.
  echo   Run w.bat again to retry.
  goto :fail
)
:z_enabled
rem Access-leg supervisor: self-heals a missing or revoked zrok environment
rem instead of silently dialing a dead local port forever. Written line by
rem line (no parenthesized block) so the installer's parser stays safe.
> "%DIR%\run-zrok.bat" echo @echo off
>> "%DIR%\run-zrok.bat" echo cd /d "%DIR%"
>> "%DIR%\run-zrok.bat" echo set /a ZFAILS=0
>> "%DIR%\run-zrok.bat" echo :loop
>> "%DIR%\run-zrok.bat" echo if not exist "%USERPROFILE%\.zrok2\environment.json" call :zenable
>> "%DIR%\run-zrok.bat" echo "%DIR%\zrok2.exe" access private %ZROK% --headless --bind %DIAL% ^>^> "%DIR%\zrok.log" 2^>^&1
>> "%DIR%\run-zrok.bat" echo if errorlevel 1 goto :zfail
>> "%DIR%\run-zrok.bat" echo set /a ZFAILS=0
>> "%DIR%\run-zrok.bat" echo %SystemRoot%\System32\ping.exe -n 4 127.0.0.1 ^>nul
>> "%DIR%\run-zrok.bat" echo goto loop
>> "%DIR%\run-zrok.bat" echo :zfail
>> "%DIR%\run-zrok.bat" echo set /a ZFAILS+=1
>> "%DIR%\run-zrok.bat" echo if %%ZFAILS%% GEQ 3 call :zreenable
>> "%DIR%\run-zrok.bat" echo %SystemRoot%\System32\ping.exe -n 4 127.0.0.1 ^>nul
>> "%DIR%\run-zrok.bat" echo goto loop
>> "%DIR%\run-zrok.bat" echo :zenable
>> "%DIR%\run-zrok.bat" echo if "%ZTOKEN%"=="" exit /b 0
>> "%DIR%\run-zrok.bat" echo "%DIR%\zrok2.exe" enable --headless %ZTOKEN% ^>^> "%DIR%\zrok.log" 2^>^&1
>> "%DIR%\run-zrok.bat" echo exit /b 0
>> "%DIR%\run-zrok.bat" echo :zreenable
>> "%DIR%\run-zrok.bat" echo set /a ZFAILS=0
>> "%DIR%\run-zrok.bat" echo if "%ZTOKEN%"=="" exit /b 0
>> "%DIR%\run-zrok.bat" echo "%DIR%\zrok2.exe" disable ^>^> "%DIR%\zrok.log" 2^>^&1
>> "%DIR%\run-zrok.bat" echo del /q "%USERPROFILE%\.zrok2\environment.json" ^>nul 2^>^&1
>> "%DIR%\run-zrok.bat" echo "%DIR%\zrok2.exe" enable --headless %ZTOKEN% ^>^> "%DIR%\zrok.log" 2^>^&1
>> "%DIR%\run-zrok.bat" echo exit /b 0
goto :writerunner
:no_zrok
del /q "%DIR%\run-zrok.bat" >nul 2>&1
:writerunner
rem Node loop: restarts the node process when it exits (it retries the relay
rem internally, so an exit means a crash or self-update).
> "%DIR%\run-viaduct.bat" echo @echo off
>> "%DIR%\run-viaduct.bat" echo cd /d "%DIR%"
>> "%DIR%\run-viaduct.bat" echo :loop
>> "%DIR%\run-viaduct.bat" echo "%DIR%\viaduct.exe" agent -config "%DIR%\agent.json" ^>^> "%DIR%\node.log" 2^>^&1
>> "%DIR%\run-viaduct.bat" echo %SystemRoot%\System32\ping.exe -n 6 127.0.0.1 ^>nul
>> "%DIR%\run-viaduct.bat" echo goto loop
rem Supervisor: one instance only. Before respawning a loop, confirm no other
rem window already runs that script, otherwise a restart window (node updating
rem or access re-enabling) would spawn duplicates that fight over the port.
> "%DIR%\run-node.bat" echo @echo off
>> "%DIR%\run-node.bat" echo cd /d "%DIR%"
>> "%DIR%\run-node.bat" echo call :ensure_zrok
>> "%DIR%\run-node.bat" echo call :ensure_node
>> "%DIR%\run-node.bat" echo set /a TICKS=0
>> "%DIR%\run-node.bat" echo :loop
>> "%DIR%\run-node.bat" echo set /a TICKS+=1
>> "%DIR%\run-node.bat" echo if %%TICKS%% GEQ 360 (
>> "%DIR%\run-node.bat" echo   set "TICKS=0"
>> "%DIR%\run-node.bat" echo   call "%DIR%\update-node.bat"
>> "%DIR%\run-node.bat" echo ^)
>> "%DIR%\run-node.bat" echo call :ensure_zrok
>> "%DIR%\run-node.bat" echo call :ensure_node
>> "%DIR%\run-node.bat" echo %SystemRoot%\System32\ping.exe -n 6 127.0.0.1 ^>nul
>> "%DIR%\run-node.bat" echo goto loop
>> "%DIR%\run-node.bat" echo :ensure_zrok
>> "%DIR%\run-node.bat" echo if not exist "%DIR%\run-zrok.bat" exit /b 0
>> "%DIR%\run-node.bat" echo %SystemRoot%\System32\tasklist.exe /V /FI "IMAGENAME eq cmd.exe" 2^>nul ^| %SystemRoot%\System32\find.exe /I "viaduct-zrok" ^>nul
>> "%DIR%\run-node.bat" echo if not errorlevel 1 exit /b 0
>> "%DIR%\run-node.bat" echo start "viaduct-zrok" /min cmd /c "%DIR%\run-zrok.bat"
>> "%DIR%\run-node.bat" echo exit /b 0
>> "%DIR%\run-node.bat" echo :ensure_node
>> "%DIR%\run-node.bat" echo %SystemRoot%\System32\tasklist.exe /V /FI "IMAGENAME eq cmd.exe" 2^>nul ^| %SystemRoot%\System32\find.exe /I "viaduct-node" ^>nul
>> "%DIR%\run-node.bat" echo if not errorlevel 1 exit /b 0
>> "%DIR%\run-node.bat" echo start "viaduct-node" /min cmd /c "%DIR%\run-viaduct.bat"
>> "%DIR%\run-node.bat" echo exit /b 0
goto :startit
echo [5/5] installing autostart + starting...
rem Kill stale loop windows from ANY previous install (old or new layout):
rem their child viaduct.exe/zrok2.exe would otherwise fight this fresh one.
powershell -NoProfile -Command "Get-CimInstance Win32_Process -Filter \"Name='cmd.exe'\" | Where-Object { $_.CommandLine -match 'run-(node|zrok|viaduct)\.bat' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }" >nul 2>&1
taskkill /f /im viaduct.exe >nul 2>&1
taskkill /f /im zrok2.exe >nul 2>&1
schtasks /Create /F /SC ONLOGON /TN "ViaductNode" /TR "\"%DIR%\run-node.bat\"" >nul 2>&1
start "" /min cmd /c "%DIR%\run-node.bat"
echo.
echo NODE INSTALLED. Log: %DIR%\node.log
echo Queue status: %BASE%/q
%SystemRoot%\System32\timeout.exe /t 8 >nul
exit /b 0
:fail
echo.
echo INSTALL FAILED - see messages above. The link can be re-tapped within 10 minutes.
echo Re-running the installer resumes any partial download instead of starting over.
%SystemRoot%\System32\timeout.exe /t 15 >nul
exit /b 1
`
