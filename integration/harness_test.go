// Package integration exercises the full Viaduct path (client SOCKS5 → relay →
// agent → origin) with real processes and real sockets. Every component runs
// in-process so tests can also drive faults deterministically: killing the
// relay, killing the agent, taking over roles and impairing the links.
package integration

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/hassan200503/viaduct/internal/agent"
	"github.com/hassan200503/viaduct/internal/auth"
	"github.com/hassan200503/viaduct/internal/certgen"
	"github.com/hassan200503/viaduct/internal/client"
	"github.com/hassan200503/viaduct/internal/config"
	"github.com/hassan200503/viaduct/internal/relay"
	"github.com/hassan200503/viaduct/internal/secure"
)

const readyTimeout = 20 * time.Second

// freePort returns a loopback port that was free a moment ago. The caller
// binds it immediately afterwards. Ports come from a rotating range outside
// the usual OS ephemeral range (32768-60999 on Linux, 49152-65535 on Windows)
// so an outgoing dial cannot grab the port between the probe and the bind,
// and each call gets a different port so two listeners never collide.
var (
	portMu   sync.Mutex
	portNext int
)

const (
	portRangeStart = 20000
	portRangeSize  = 10000
)

func freePort(t *testing.T) int {
	t.Helper()
	portMu.Lock()
	defer portMu.Unlock()
	if portNext == 0 {
		var b [2]byte
		if _, err := rand.Read(b[:]); err != nil {
			t.Fatalf("free port: %v", err)
		}
		portNext = portRangeStart + (int(b[0])<<8|int(b[1]))%portRangeSize
	}
	for i := 0; i < portRangeSize; i++ {
		port := portNext
		portNext++
		if portNext >= portRangeStart+portRangeSize {
			portNext = portRangeStart
		}
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			continue
		}
		_ = ln.Close()
		return port
	}
	t.Fatal("free port: no port available in test range")
	return 0
}

// logf returns a test-scoped logger. Set VIADUCT_TEST_LOG=debug for detail.
func logf(t *testing.T, role string) *slog.Logger {
	t.Helper()
	level := slog.LevelWarn
	if os.Getenv("VIADUCT_TEST_LOG") == "debug" {
		level = slog.LevelDebug
	}
	return slog.New(slog.NewTextHandler(testWriter{t, role}, &slog.HandlerOptions{Level: level})).
		With("role", role)
}

type testWriter struct {
	t    *testing.T
	role string
}

func (w testWriter) Write(p []byte) (int, error) {
	w.t.Logf("[%s] %s", w.role, bytes.TrimRight(p, "\n"))
	return len(p), nil
}

func mustRand(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand: %v", err)
	}
	return b
}

// pki is a self-contained CA, certificates, tokens and E2E key for one test.
type pki struct {
	dir         string
	agentToken  []byte
	clientToken []byte
	e2eKey      []byte
}

func newPKI(t *testing.T) *pki {
	t.Helper()
	dir := t.TempDir()
	ca, err := certgen.NewCA("Viaduct Test CA")
	if err != nil {
		t.Fatalf("CA: %v", err)
	}
	relayLeaf, err := ca.NewLeaf(certgen.LeafOptions{
		CommonName: "relay.test", DNSNames: []string{"relay.test"},
		IPs: []net.IP{net.ParseIP("127.0.0.1")}, Server: true,
	})
	if err != nil {
		t.Fatalf("relay cert: %v", err)
	}
	agentLeaf, err := ca.NewLeaf(certgen.LeafOptions{CommonName: "agent"})
	if err != nil {
		t.Fatalf("agent cert: %v", err)
	}
	clientLeaf, err := ca.NewLeaf(certgen.LeafOptions{CommonName: "client"})
	if err != nil {
		t.Fatalf("client cert: %v", err)
	}
	files := map[string]struct {
		data []byte
		mode os.FileMode
	}{
		"ca.pem":         {ca.CertPEM, 0o644},
		"relay.pem":      {relayLeaf.CertPEM, 0o644},
		"relay-key.pem":  {relayLeaf.KeyPEM, 0o600},
		"agent.pem":      {agentLeaf.CertPEM, 0o644},
		"agent-key.pem":  {agentLeaf.KeyPEM, 0o600},
		"client.pem":     {clientLeaf.CertPEM, 0o644},
		"client-key.pem": {clientLeaf.KeyPEM, 0o600},
	}
	for name, f := range files {
		if err := certgen.WriteFile(filepath.Join(dir, name), f.data, f.mode); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	// A second client certificate with the wrong role CN proves the relay
	// binds the certificate identity to the claimed role.
	badLeaf, err := ca.NewLeaf(certgen.LeafOptions{CommonName: "agent"})
	if err != nil {
		t.Fatal(err)
	}
	if err := certgen.WriteFile(filepath.Join(dir, "impostor.pem"), badLeaf.CertPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := certgen.WriteFile(filepath.Join(dir, "impostor-key.pem"), badLeaf.KeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return &pki{
		dir:         dir,
		agentToken:  mustRand(t, auth.TokenLen),
		clientToken: mustRand(t, auth.TokenLen),
		e2eKey:      mustRand(t, secure.KeyLen),
	}
}

func (p *pki) writeConfig(t *testing.T, name string, v any) string {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(p.dir, name)
	if err := os.WriteFile(path, append(b, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func (p *pki) relayConfig(t *testing.T, listenPort, healthPort int) *config.RelayConfig {
	t.Helper()
	path := p.writeConfig(t, "relay.json", config.RelayConfig{
		Role:         "relay",
		Listen:       fmt.Sprintf("127.0.0.1:%d", listenPort),
		HealthListen: fmt.Sprintf("127.0.0.1:%d", healthPort),
		TLS:          config.TLSFiles{CA: "ca.pem", Cert: "relay.pem", Key: "relay-key.pem"},
		AgentToken:   auth.Encode(p.agentToken),
		ClientToken:  auth.Encode(p.clientToken),
		LogLevel:     "info",
	})
	cfg, err := config.LoadRelay(path)
	if err != nil {
		t.Fatalf("relay config: %v", err)
	}
	return cfg
}

func (p *pki) agentConfig(t *testing.T, relayAddr string, statsPort int) *config.AgentConfig {
	t.Helper()
	path := p.writeConfig(t, "agent.json", config.AgentConfig{
		Role:        "agent",
		Relay:       relayAddr,
		ServerName:  "relay.test",
		TLS:         config.TLSFiles{CA: "ca.pem", Cert: "agent.pem", Key: "agent-key.pem"},
		Token:       auth.Encode(p.agentToken),
		E2EKey:      auth.Encode(p.e2eKey),
		StatsListen: fmt.Sprintf("127.0.0.1:%d", statsPort),
		LogLevel:    "info",
	})
	cfg, err := config.LoadAgent(path)
	if err != nil {
		t.Fatalf("agent config: %v", err)
	}
	return cfg
}

func (p *pki) clientConfig(t *testing.T, relayAddr string, socksPort, dashPort int, httpProxyPort ...int) *config.ClientConfig {
	t.Helper()
	cfg := config.ClientConfig{
		Role:            "client",
		Relay:           relayAddr,
		ServerName:      "relay.test",
		TLS:             config.TLSFiles{CA: "ca.pem", Cert: "client.pem", Key: "client-key.pem"},
		Token:           auth.Encode(p.clientToken),
		E2EKey:          auth.Encode(p.e2eKey),
		SOCKSListen:     fmt.Sprintf("127.0.0.1:%d", socksPort),
		DashboardListen: fmt.Sprintf("127.0.0.1:%d", dashPort),
		LogLevel:        "info",
	}
	if len(httpProxyPort) > 0 && httpProxyPort[0] > 0 {
		cfg.HTTPProxyListen = fmt.Sprintf("127.0.0.1:%d", httpProxyPort[0])
	}
	path := p.writeConfig(t, "client.json", cfg)
	loaded, err := config.LoadClient(path)
	if err != nil {
		t.Fatalf("client config: %v", err)
	}
	return loaded
}

// origin is the deterministic HTTP server the agent reaches through the tunnel.
func startOrigin(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "origin ok\n")
	})
	mux.HandleFunc("/bytes", func(w http.ResponseWriter, r *http.Request) {
		var n int
		if _, err := fmt.Sscanf(r.URL.Query().Get("n"), "%d", &n); err != nil || n < 0 || n > 16<<20 {
			http.Error(w, "invalid n", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Length", fmt.Sprintf("%d", n))
		pattern := bytes.Repeat([]byte("0123456789abcdef"), 2048)
		for n > 0 {
			m := n
			if m > len(pattern) {
				m = len(pattern)
			}
			if _, err := w.Write(pattern[:m]); err != nil {
				return
			}
			n -= m
		}
	})
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8<<20))
		if err != nil {
			http.Error(w, "read error", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(body)))
		_, _ = w.Write(body)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// Env is one running topology: relay + agent + client + origin.
type Env struct {
	t  *testing.T
	PK *pki

	OriginURL  string
	OriginHost string
	OriginPort int

	RelayAddr     string
	HealthAddr    string
	StatsAddr     string
	SOCKSHost     string
	SOCKSPort     int
	HTTPProxyHost string
	HTTPProxyPort int
	Dashboard     string

	relayCfg  *config.RelayConfig
	agentCfg  *config.AgentConfig
	clientCfg *config.ClientConfig

	relayCancel  context.CancelFunc
	agentCancel  context.CancelFunc
	clientCancel context.CancelFunc

	// RelayProxyAddr, when set before Start, routes the client through a TCP
	// proxy instead of connecting to the relay directly.
	ClientRelayAddr string

	mu         sync.Mutex
	relayDone  chan struct{}
	agentDone  chan struct{}
	clientDone chan struct{}
	relayErr   error
	agentErr   error
	clientErr  error
}

// Start brings up a complete topology with optional relay underlay addresses.
// relayPort/relayHealthPort are the real relay listeners; agentRelayAddr and
// clientRelayAddr are what those roles dial (usually the same, but a TCP proxy
// may sit in between for impairment and fault injection).
func Start(t *testing.T, agentRelayAddr, clientRelayAddr string) *Env {
	t.Helper()
	p := newPKI(t)
	origin := startOrigin(t)
	originURL := origin.URL
	host, portStr, err := net.SplitHostPort(origin.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	var port int
	fmt.Sscanf(portStr, "%d", &port)

	relayPort := freePort(t)
	healthPort := freePort(t)
	statsPort := freePort(t)
	socksPort := freePort(t)
	httpProxyPort := freePort(t)
	dashPort := freePort(t)
	relayAddr := fmt.Sprintf("127.0.0.1:%d", relayPort)
	if agentRelayAddr == "" {
		agentRelayAddr = relayAddr
	}
	if clientRelayAddr == "" {
		clientRelayAddr = relayAddr
	}

	env := &Env{
		t: t, PK: p,
		OriginURL: originURL, OriginHost: host, OriginPort: port,
		RelayAddr: relayAddr, HealthAddr: fmt.Sprintf("127.0.0.1:%d", healthPort),
		StatsAddr: fmt.Sprintf("127.0.0.1:%d", statsPort),
		SOCKSHost: "127.0.0.1", SOCKSPort: socksPort,
		HTTPProxyHost: "127.0.0.1", HTTPProxyPort: httpProxyPort,
		Dashboard:  fmt.Sprintf("http://127.0.0.1:%d", dashPort),
		relayCfg:   p.relayConfig(t, relayPort, healthPort),
		agentCfg:   p.agentConfig(t, agentRelayAddr, statsPort),
		clientCfg:  p.clientConfig(t, clientRelayAddr, socksPort, dashPort, httpProxyPort),
		relayDone:  make(chan struct{}),
		agentDone:  make(chan struct{}),
		clientDone: make(chan struct{}),
	}
	env.startRelay(t)
	env.startAgent(t)
	env.startClient(t)
	t.Cleanup(env.Stop)
	env.waitReady(t)
	return env
}

func (e *Env) startRelay(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	e.relayCancel = cancel
	srv, err := relay.New(e.relayCfg, logf(t, "relay"))
	if err != nil {
		t.Fatalf("relay.New: %v", err)
	}
	done := make(chan struct{})
	e.relayDone = done
	go func() {
		defer close(done)
		err := srv.Run(ctx)
		e.mu.Lock()
		e.relayErr = err
		e.mu.Unlock()
	}()
	e.waitHTTP(t, "http://"+e.HealthAddr+"/healthz")
}

func (e *Env) startAgent(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	e.agentCancel = cancel
	a, err := agent.New(e.agentCfg, logf(t, "agent"))
	if err != nil {
		t.Fatalf("agent.New: %v", err)
	}
	done := make(chan struct{})
	e.agentDone = done
	go func() {
		defer close(done)
		err := a.Run(ctx)
		e.mu.Lock()
		e.agentErr = err
		e.mu.Unlock()
	}()
	e.waitHTTP(t, "http://"+e.StatsAddr+"/healthz")
}

func (e *Env) startClient(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	e.clientCancel = cancel
	c, err := client.New(e.clientCfg, logf(t, "client"))
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	done := make(chan struct{})
	e.clientDone = done
	go func() {
		defer close(done)
		err := c.Run(ctx)
		e.mu.Lock()
		e.clientErr = err
		e.mu.Unlock()
	}()
	e.waitHTTP(t, e.Dashboard+"/healthz")
}

// Stop shuts every role down and waits for graceful exits.
func (e *Env) Stop() {
	if e.clientCancel != nil {
		e.clientCancel()
	}
	if e.agentCancel != nil {
		e.agentCancel()
	}
	if e.relayCancel != nil {
		e.relayCancel()
	}
	waitClosed(e.clientDone, 10*time.Second)
	waitClosed(e.agentDone, 10*time.Second)
	waitClosed(e.relayDone, 10*time.Second)
}

// KillRelay terminates the relay process without a graceful handshake.
func (e *Env) KillRelay(t *testing.T) {
	t.Helper()
	e.relayCancel()
	waitClosed(e.relayDone, 10*time.Second)
}

// KillAgent terminates the agent process without a graceful handshake.
func (e *Env) KillAgent(t *testing.T) {
	t.Helper()
	e.agentCancel()
	waitClosed(e.agentDone, 10*time.Second)
}

// RestartRelay starts a fresh relay with the same config and waits for the
// tunnel to pair again.
func (e *Env) RestartRelay(t *testing.T) {
	t.Helper()
	e.startRelay(t)
	e.WaitTunnel(t)
}

// RestartAgent starts a fresh agent with the same config.
func (e *Env) RestartAgent(t *testing.T) {
	t.Helper()
	e.startAgent(t)
	e.WaitTunnel(t)
}

func waitClosed(done chan struct{}, d time.Duration) {
	if done == nil {
		return
	}
	select {
	case <-done:
	case <-time.After(d):
	}
}

func (e *Env) waitHTTP(t *testing.T, url string) {
	t.Helper()
	deadline := time.Now().Add(readyTimeout)
	var lastErr error
	for time.Now().Before(deadline) {
		resp, err := http.Get(url)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
			lastErr = fmt.Errorf("%s: status %d", url, resp.StatusCode)
		} else {
			lastErr = err
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("waiting for %s: %v", url, lastErr)
}

// waitReady waits until the client reports a paired session.
func (e *Env) waitReady(t *testing.T) {
	t.Helper()
	e.WaitTunnel(t)
}

// Status is the subset of /api/status used by tests.
type Status struct {
	Connected         bool   `json:"connected"`
	SessionActive     bool   `json:"session_active"`
	ActiveChannels    int    `json:"active_channels"`
	BytesDown         uint64 `json:"bytes_down"`
	BytesUp           uint64 `json:"bytes_up"`
	HTTPProxyListen   string `json:"http_proxy_listen"`
	SystemProxy       bool   `json:"system_proxy"`
	SystemProxyActive bool   `json:"system_proxy_active"`
	ReconnectAttempts int64  `json:"reconnect_attempts"`
	LastError         string `json:"last_error"`
	Relay             *struct {
		AgentConnected  bool `json:"agent_connected"`
		ClientConnected bool `json:"client_connected"`
		Paired          bool `json:"paired"`
	} `json:"relay"`
}

// GetStatus fetches the dashboard JSON.
func (e *Env) GetStatus(t *testing.T) Status {
	t.Helper()
	var st Status
	e.GetJSON(t, e.Dashboard+"/api/status", &st)
	return st
}

// GetJSON decodes a JSON URL.
func (e *Env) GetJSON(t *testing.T, url string, v any) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: status %d", url, resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(v); err != nil {
		t.Fatalf("decode %s: %v", url, err)
	}
}

// WaitTunnel blocks until the client's dashboard shows a live E2E session.
func (e *Env) WaitTunnel(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(readyTimeout)
	var last Status
	for time.Now().Before(deadline) {
		resp, err := http.Get(e.Dashboard + "/api/status")
		if err != nil {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		_ = json.NewDecoder(resp.Body).Decode(&last)
		_ = resp.Body.Close()
		if last.Connected && last.SessionActive && last.Relay != nil && last.Relay.AgentConnected && last.Relay.Paired {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("tunnel did not become ready: %+v", last)
}

// WaitCond polls until cond is true or the timeout elapses.
func (e *Env) WaitCond(t *testing.T, what string, d time.Duration, cond func(Status) bool) Status {
	t.Helper()
	deadline := time.Now().Add(d)
	var last Status
	for time.Now().Before(deadline) {
		last = e.GetStatus(t)
		if cond(last) {
			return last
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("condition %q not met within %v: %+v", what, d, last)
	return last
}

// SOCKS returns the proxy URL for http.Client.
func (e *Env) SOCKS() string {
	return fmt.Sprintf("socks5://%s:%d", e.SOCKSHost, e.SOCKSPort)
}

func (e *Env) HTTPProxyAddr() string {
	return fmt.Sprintf("%s:%d", e.HTTPProxyHost, e.HTTPProxyPort)
}

func (e *Env) HTTPProxyURL() string {
	return "http://" + e.HTTPProxyAddr()
}

func (e *Env) HTTPProxyClient(timeout time.Duration) *http.Client {
	proxyURL, _ := url.Parse(e.HTTPProxyURL())
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy:               http.ProxyURL(proxyURL),
			MaxIdleConns:        100,
			MaxIdleConnsPerHost: 100,
			IdleConnTimeout:     30 * time.Second,
		},
	}
}

// HTTPClient builds a client whose every request goes through the tunnel.
func (e *Env) HTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return socks5Dial(ctx, e.SOCKSHost, e.SOCKSPort, addr)
			},
			MaxIdleConns:        100,
			MaxIdleConnsPerHost: 100,
			IdleConnTimeout:     30 * time.Second,
		},
	}
}

// Get fetches a URL through the tunnel and returns the body.
func (e *Env) Get(t *testing.T, path string) []byte {
	t.Helper()
	c := e.HTTPClient(60 * time.Second)
	defer c.CloseIdleConnections()
	resp, err := c.Get(e.OriginURL + path)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: status %d: %s", path, resp.StatusCode, body)
	}
	return body
}

// Post sends a body through the tunnel and returns the echoed response.
func (e *Env) Post(t *testing.T, path string, body []byte) []byte {
	t.Helper()
	c := e.HTTPClient(60 * time.Second)
	defer c.CloseIdleConnections()
	resp, err := c.Post(e.OriginURL+path, "application/octet-stream", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return out
}

// DirectURL is the origin without the tunnel, for baseline comparison.
func (e *Env) DirectURL() string { return e.OriginURL }

// socks5Dial is a deliberately small SOCKS5 CONNECT client: no
// authentication, IPv4 address type. The request hostname travels through the
// proxy so DNS is resolved by the agent, matching browser "remote DNS" mode.
func socks5Dial(ctx context.Context, proxyHost string, proxyPort int, target string) (net.Conn, error) {
	d := net.Dialer{Timeout: 10 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(proxyHost, fmt.Sprintf("%d", proxyPort)))
	if err != nil {
		return nil, err
	}
	fail := func(err error) (net.Conn, error) {
		_ = conn.Close()
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	}
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		return fail(err)
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return fail(err)
	}
	if resp[0] != 5 || resp[1] != 0 {
		return fail(fmt.Errorf("socks: negotiation rejected: %v", resp))
	}
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return fail(err)
	}
	var port int
	if _, err := fmt.Sscanf(portStr, "%d", &port); err != nil {
		return fail(err)
	}
	req := []byte{5, 1, 0}
	if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
		req = append(req, 1)
		req = append(req, ip.To4()...)
	} else {
		if len(host) > 255 {
			return fail(fmt.Errorf("socks: hostname too long"))
		}
		req = append(req, 3, byte(len(host)))
		req = append(req, host...)
	}
	req = append(req, byte(port>>8), byte(port))
	if _, err := conn.Write(req); err != nil {
		return fail(err)
	}
	var head [4]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return fail(err)
	}
	if head[0] != 5 || head[1] != 0 {
		return fail(fmt.Errorf("socks: connect failed with reply code %d", head[1]))
	}
	switch head[3] {
	case 1:
		if _, err := io.ReadFull(conn, make([]byte, 4+2)); err != nil {
			return fail(err)
		}
	case 4:
		if _, err := io.ReadFull(conn, make([]byte, 16+2)); err != nil {
			return fail(err)
		}
	case 3:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return fail(err)
		}
		if _, err := io.ReadFull(conn, make([]byte, int(l[0])+2)); err != nil {
			return fail(err)
		}
	default:
		return fail(fmt.Errorf("socks: unknown bound address type %d", head[3]))
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}
