// Command viaduct-shelf serves a local, searchable reading portal over the
// content collected by scripts/burst.ps1 (and any other folders you point it
// at). It exists so the offline library behaves like a website: every saved
// page, file and report is indexed, and full-text search works with zero
// connectivity.
//
// The listener binds loopback only, and the module has no dependencies
// outside the standard library.
package main

import (
	"flag"
	"fmt"
	"html"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const defaultAddr = "127.0.0.1:8790"

type doc struct {
	Path    string
	Root    int
	Rel     string
	Title   string
	Size    int64
	ModTime time.Time
}

type shelf struct {
	roots    []string
	mu       sync.Mutex
	docs     []doc
	lastWalk time.Time
}

var (
	titleRe  = regexp.MustCompile(`(?si)<title[^>]*>(.*?)</title>`)
	tagRe    = regexp.MustCompile(`(?s)<[^>]*>`)
	spaceRe  = regexp.MustCompile(`\s+`)
	maxScan  = int64(8 << 20) // skip files over 8 MiB in full-text search
	titleCap = 64 << 10       // bytes read to find a title
)

func searchable(ext string) bool {
	switch strings.ToLower(ext) {
	case ".html", ".htm", ".txt", ".md":
		return true
	}
	return false
}

func listed(ext string) bool {
	switch strings.ToLower(ext) {
	case ".html", ".htm", ".txt", ".md", ".pdf", ".epub", ".mp4", ".mkv",
		".webm", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".csv",
		".json", ".log", ".zim":
		return true
	}
	return false
}

// safeJoin resolves rel under root, refusing anything that escapes it.
func safeJoin(root, rel string) (string, error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	abs, err := filepath.Abs(filepath.Join(root, rel))
	if err != nil {
		return "", err
	}
	if abs != absRoot && !strings.HasPrefix(strings.ToLower(abs), strings.ToLower(absRoot)+string(filepath.Separator)) {
		return "", fmt.Errorf("path escapes root")
	}
	return abs, nil
}

func extractTitle(data []byte, fallback string) string {
	m := titleRe.FindSubmatch(data)
	if m == nil {
		return fallback
	}
	t := strings.TrimSpace(html.UnescapeString(string(m[1])))
	if t == "" {
		return fallback
	}
	return t
}

// makeSnippet returns a tag-free context around the first case-insensitive
// match of query, or "" when the file does not contain it.
func makeSnippet(data []byte, query string) string {
	lower := strings.ToLower(string(data))
	q := strings.ToLower(query)
	idx := strings.Index(lower, q)
	if idx < 0 {
		return ""
	}
	start := idx - 120
	if start < 0 {
		start = 0
	}
	end := idx + len(q) + 180
	if end > len(data) {
		end = len(data)
	}
	raw := spaceRe.ReplaceAllString(tagRe.ReplaceAllString(string(data[start:end]), " "), " ")
	snip := html.EscapeString(strings.TrimSpace(raw))
	marked := html.EscapeString(q)
	if i := strings.Index(strings.ToLower(snip), strings.ToLower(marked)); i >= 0 {
		snip = snip[:i] + "<mark>" + snip[i:i+len(marked)] + "</mark>" + snip[i+len(marked):]
	}
	return snip
}

func (s *shelf) getDocs() []doc {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.docs != nil && time.Since(s.lastWalk) < 2*time.Minute {
		return s.docs
	}
	var out []doc
	for ri, root := range s.roots {
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d == nil || d.IsDir() {
				return nil
			}
			ext := strings.ToLower(filepath.Ext(p))
			if !listed(ext) {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return nil
			}
			rel, err := filepath.Rel(root, p)
			if err != nil {
				rel = filepath.Base(p)
			}
			title := filepath.Base(p)
			if searchable(ext) {
				if f, err := os.Open(p); err == nil {
					buf := make([]byte, titleCap)
					n, _ := f.Read(buf)
					_ = f.Close()
					title = extractTitle(buf[:n], title)
				}
			}
			out = append(out, doc{
				Path: p, Root: ri, Rel: rel, Title: title,
				Size: info.Size(), ModTime: info.ModTime(),
			})
			return nil
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Root != out[j].Root {
			return out[i].Root < out[j].Root
		}
		return out[i].Rel < out[j].Rel
	})
	s.docs = out
	s.lastWalk = time.Now()
	return out
}

func humanSize(n int64) string {
	const k = 1024
	switch {
	case n >= k*k*k:
		return fmt.Sprintf("%.1f GB", float64(n)/(k*k*k))
	case n >= k*k:
		return fmt.Sprintf("%.1f MB", float64(n)/(k*k))
	case n >= k:
		return fmt.Sprintf("%.1f KB", float64(n)/k)
	default:
		return fmt.Sprintf("%d B", n)
	}
}

func fileLink(d doc) string {
	return fmt.Sprintf("/file?r=%d&p=%s", d.Root, url.QueryEscape(filepath.ToSlash(d.Rel)))
}

const style = `body{font-family:system-ui,sans-serif;max-width:900px;margin:2rem auto;padding:0 1rem;color:#1a1a2e}
h1{font-size:1.4rem}h2{border-bottom:2px solid #e8e8ef;padding-bottom:.3rem;margin-top:2rem}
h3{color:#5a5a7a;margin:1.2rem 0 .4rem}a{color:#0b5394;text-decoration:none}a:hover{text-decoration:underline}
.meta{color:#8a8aa0;font-size:.85rem}.snip{color:#444;font-size:.9rem}
mark{background:#ffe58a}input{padding:.5rem;font-size:1rem;width:55%}button{padding:.5rem 1rem}`

func pageHead(title string) string {
	return "<!doctype html><html><head><meta charset=\"utf-8\"><title>" + html.EscapeString(title) +
		"</title><style>" + style + "</style></head><body><h1>Viaduct shelf</h1>"
}

func searchForm(q string) string {
	return "<form action=\"/search\" method=\"get\"><input name=\"q\" value=\"" + html.EscapeString(q) +
		"\" placeholder=\"search your offline library\"> <button>search</button> <a class=\"meta\" href=\"/\">index</a></form>"
}

func (s *shelf) handleIndex(w http.ResponseWriter, r *http.Request) {
	docs := s.getDocs()
	var b strings.Builder
	b.WriteString(pageHead("Viaduct shelf"))
	b.WriteString(searchForm(""))
	if len(docs) == 0 {
		b.WriteString("<p>No content yet. Run <code>scripts\\burst.ps1</code> during your data window, then refresh this page.</p>")
	}
	curRoot := -1
	lastDir := ""
	for _, d := range docs {
		if d.Root != curRoot {
			curRoot = d.Root
			b.WriteString("<h2>" + html.EscapeString(filepath.Clean(s.roots[d.Root])) + "</h2>")
			lastDir = ""
		}
		dir := filepath.ToSlash(filepath.Dir(d.Rel))
		if dir != lastDir {
			lastDir = dir
			if dir != "." && dir != "" {
				b.WriteString("<h3>" + html.EscapeString(dir) + "</h3>")
			}
		}
		fmt.Fprintf(&b, "<p><a href=\"%s\">%s</a> <span class=\"meta\">%s · %s</span></p>",
			fileLink(d), html.EscapeString(d.Title), humanSize(d.Size),
			d.ModTime.Format("2006-01-02 15:04"))
	}
	b.WriteString("</body></html>")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(b.String()))
}

func (s *shelf) handleSearch(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	docs := s.getDocs()
	var b strings.Builder
	b.WriteString(pageHead("Search: " + q))
	b.WriteString(searchForm(q))
	if q != "" {
		start := time.Now()
		shown, scanned := 0, 0
		for _, d := range docs {
			if shown >= 50 || time.Since(start) > 3*time.Second {
				break
			}
			if !searchable(strings.ToLower(filepath.Ext(d.Path))) || d.Size > maxScan {
				continue
			}
			scanned++
			data, err := os.ReadFile(d.Path)
			if err != nil {
				continue
			}
			sn := makeSnippet(data, q)
			if sn == "" {
				continue
			}
			shown++
			fmt.Fprintf(&b, "<p><a href=\"%s\">%s</a><br><span class=\"snip\">%s</span></p>",
				fileLink(d), html.EscapeString(d.Title), sn)
		}
		if shown == 0 {
			b.WriteString("<p>No matches.</p>")
		}
		fmt.Fprintf(&b, "<p class=\"meta\">%d match(es) in %d file(s) scanned, %.1fs</p>",
			shown, scanned, time.Since(start).Seconds())
	}
	b.WriteString("</body></html>")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(b.String()))
}

func (s *shelf) handleFile(w http.ResponseWriter, r *http.Request) {
	ri, err := strconv.Atoi(r.URL.Query().Get("r"))
	if err != nil || ri < 0 || ri >= len(s.roots) {
		http.Error(w, "unknown root", http.StatusNotFound)
		return
	}
	abs, err := safeJoin(s.roots[ri], r.URL.Query().Get("p"))
	if err != nil {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	switch strings.ToLower(filepath.Ext(abs)) {
	case ".md", ".txt", ".log":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	case ".html", ".htm":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
	}
	http.ServeFile(w, r, abs)
}

func openBrowser(target string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("cmd", "/c", "start", "", target)
	case "darwin":
		cmd = exec.Command("open", target)
	default:
		cmd = exec.Command("xdg-open", target)
	}
	_ = cmd.Start()
}

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func run(args []string) int {
	fs := flag.NewFlagSet("viaduct-shelf", flag.ContinueOnError)
	var roots multiFlag
	var addr string
	var open bool
	fs.Var(&roots, "root", "content folder to index (repeatable; default run/burst)")
	fs.StringVar(&addr, "addr", defaultAddr, "loopback listen address")
	fs.BoolVar(&open, "open", false, "open the browser on start")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if len(roots) == 0 {
		roots = append(roots, filepath.Join(".", "run", "burst"))
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "viaduct-shelf: bad -addr:", err)
		return 2
	}
	switch strings.ToLower(host) {
	case "127.0.0.1", "localhost", "::1":
	default:
		fmt.Fprintln(os.Stderr, "viaduct-shelf: the shelf binds loopback only; it is not meant to serve your network")
		return 2
	}
	s := &shelf{roots: roots}
	http.HandleFunc("/", s.handleIndex)
	http.HandleFunc("/search", s.handleSearch)
	http.HandleFunc("/file", s.handleFile)
	full := "http://" + addr
	fmt.Printf("shelf: %d root(s), serving %s (loopback only)\n", len(s.roots), full)
	if open {
		openBrowser(full)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "viaduct-shelf: listen:", err)
		return 1
	}
	if err := http.Serve(ln, nil); err != nil {
		fmt.Fprintln(os.Stderr, "viaduct-shelf:", err)
		return 1
	}
	return 0
}

func main() {
	os.Exit(run(os.Args[1:]))
}
