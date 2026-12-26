// Package agent implements the egress-node role. It maintains an outbound
// authenticated connection to the relay and opens TCP connections to internet
// targets on behalf of the paired client.
package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hassan200503/viaduct/internal/backoff"
	"github.com/hassan200503/viaduct/internal/certgen"
	"github.com/hassan200503/viaduct/internal/config"
	"github.com/hassan200503/viaduct/internal/link"
	"github.com/hassan200503/viaduct/internal/netif"
	"github.com/hassan200503/viaduct/internal/policy"
	"github.com/hassan200503/viaduct/internal/status"
	"github.com/hassan200503/viaduct/internal/version"
)

const (
	statsInterval       = 2 * time.Second
	egressInterval      = 5 * time.Second
	egressDialTimeout   = 3 * time.Second
	egressProbeTimeout  = 4 * time.Second
	relayAttemptTimeout = 6 * time.Second
)

// Agent is the egress-side process.
type Agent struct {
	cfg    *config.AgentConfig
	log    *slog.Logger
	tlsCfg *tls.Config
	token  []byte
	e2eKey []byte
	// keyID is set when this node holds its own derived end-to-end key.
	// Empty keeps the legacy shared-key behavior. keyMu guards keyID and
	// e2eKey because rotation can update them while the tunnel runs.
	keyMu sync.RWMutex
	keyID string
	start time.Time

	connected     atomic.Bool
	sessionActive atomic.Bool
	activeChans   atomic.Int64
	bytesIn       atomic.Uint64
	bytesOut      atomic.Uint64
	lastPing      atomic.Int64 // unix seconds of the last reachability report

	// Egress health: -1 unknown (no probe completed yet), 0 down, 1 up.
	// Reported to the relay with every stats frame so it can move the client
	// to a node that still has internet.
	egressState atomic.Int32
	egressAt    atomic.Int64 // unix nanos of the last completed probe
	egressErr   atomic.Pointer[string]

	// lastGood remembers the relay address that last authenticated, so a
	// reconnect tries it before the rest of the candidate list.
	lastGood atomic.Pointer[string]

	// egress pins target and probe dials to a physical adapter when the
	// agent shares a machine with the TUN front end.
	egress *netif.Binder

	// Data-plane egress policy pushed by the relay. policyMu guards the
	// enforcement flag, the compiled engine and chunk assembly. The engine
	// pointer is swapped atomically under the lock and never mutated.
	policyMu            sync.RWMutex
	policyEnforced      bool
	policyEngine        *policy.Engine
	policyDigest        string
	policyPendingDigest string
	policyPendingSeq    int
	policyPending       []byte
	policyAllows        atomic.Uint64
	policyDenies        atomic.Uint64

	mu     sync.Mutex
	tunnel *tunnel
}

// New validates configuration and prepares the agent.
func New(cfg *config.AgentConfig, logger *slog.Logger) (*Agent, error) {
	if logger == nil {
		logger = slog.Default()
	}
	link.SetPublicIPLookup(cfg.PublicIPLookup, cfg.PublicIPLookupURL)
	token, err := cfg.TokenBytes()
	if err != nil {
		return nil, fmt.Errorf("agent: token: %w", err)
	}
	e2eKey, err := cfg.E2EKeyBytes()
	if err != nil {
		return nil, fmt.Errorf("agent: e2e key: %w", err)
	}
	tlsCfg, err := certgen.ClientTLSConfig(cfg.TLS.Cert, cfg.TLS.Key, cfg.TLS.CA, cfg.ServerName)
	if err != nil {
		return nil, err
	}
	// Load the client certificate on each handshake so a renewed short-lived
	// node certificate takes effect without restarting the process.
	reloader := newCertReloader(cfg.TLS.Cert, cfg.TLS.Key)
	tlsCfg.GetClientCertificate = reloader.get
	tlsCfg.Certificates = nil
	a := &Agent{cfg: cfg, log: logger, tlsCfg: tlsCfg, token: token, e2eKey: e2eKey, keyID: cfg.KeyID, start: time.Now()}
	a.egressState.Store(-1)
	if cfg.EgressInterface != "" {
		binder, err := netif.New(cfg.EgressInterface)
		if err != nil {
			return nil, fmt.Errorf("agent: egress_interface: %w", err)
		}
		a.egress = binder
		logger.Info("agent egress pinned to interface", "interface", binder.Name())
	}
	return a, nil
}

// Run starts the local stats endpoint and the relay connection loop.
func (a *Agent) Run(ctx context.Context) error {
	statsLn, err := net.Listen("tcp", a.cfg.StatsListen)
	if err != nil {
		return fmt.Errorf("agent: stats listen %s: %w", a.cfg.StatsListen, err)
	}
	statsSrv := &http.Server{
		Handler:           a.statsHandler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
	}
	go func() {
		if err := statsSrv.Serve(statsLn); err != nil && err != http.ErrServerClosed {
			a.log.Error("stats server stopped", "err", err)
		}
	}()
	defer func() {
		shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = statsSrv.Shutdown(shCtx)
	}()
	a.log.Info("agent starting",
		"relay", a.cfg.Relay, "stats", a.cfg.StatsListen, "version", version.Version)
	go a.egressLoop(ctx)
	go a.renewLoop(ctx)
	go a.keyLoop(ctx)

	attempt := 0
	for ctx.Err() == nil {
		lnk, info, err := a.dialRelay(ctx)
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			delay := backoff.Duration(attempt)
			attempt++
			a.log.Warn("relay connection failed", "err", err, "retry_in", delay.Round(time.Millisecond))
			go a.reportUnreachable(err)
			if !backoff.Sleep(delay, ctx.Done()) {
				break
			}
			continue
		}
		attempt = 0
		a.connected.Store(true)
		a.log.Info("relay connected", "relay", lnk.RemoteAddr())
		// Every relay connection starts with no loaded policy. When the relay
		// enforces policy it pushes a snapshot before this agent is paired;
		// shares are denied with policy_not_ready until that snapshot lands.
		a.setPolicyMode(info.OK.PolicyEnforced)

		t := newTunnel(ctx, a, lnk, info.Heartbeat)
		a.mu.Lock()
		a.tunnel = t
		a.mu.Unlock()

		err = t.run()
		a.mu.Lock()
		if a.tunnel == t {
			a.tunnel = nil
		}
		a.mu.Unlock()
		a.connected.Store(false)
		a.sessionActive.Store(false)
		a.activeChans.Store(0)
		_ = lnk.Close()
		if ctx.Err() != nil {
			break
		}
		delay := backoff.Duration(attempt)
		attempt++
		a.log.Warn("relay connection lost", "err", err, "retry_in", delay.Round(time.Millisecond))
		if !backoff.Sleep(delay, ctx.Done()) {
			break
		}
	}
	a.log.Info("agent stopped")
	return nil
}

func (a *Agent) snapshot() status.AgentStats {
	st := status.AgentStats{
		Connected:      a.connected.Load(),
		SessionActive:  a.sessionActive.Load(),
		ActiveChannels: int(a.activeChans.Load()),
		BytesIn:        a.bytesIn.Load(),
		BytesOut:       a.bytesOut.Load(),
		UptimeSeconds:  int64(time.Since(a.start).Seconds()),
		Version:        version.Version,
		Runtime:        status.ReadRuntime(),
		At:             time.Now().UTC(),
		PolicyAllows:   a.policyAllows.Load(),
		PolicyDenies:   a.policyDenies.Load(),
	}
	if enforced, engine, digest := a.currentPolicy(); enforced {
		st.PolicyEnforced = true
		st.PolicyDigest = digest
		if engine != nil {
			st.PolicyRules = engine.RuleCount()
		}
	}
	if state := a.egressState.Load(); state >= 0 {
		ok := state == 1
		at := time.Unix(0, a.egressAt.Load()).UTC()
		st.EgressOK = &ok
		st.EgressCheckedAt = &at
		if errp := a.egressErr.Load(); errp != nil {
			st.EgressError = *errp
		}
	}
	return st
}

// relayAddrs returns the relay dial list: last-known-good first, then the
// configured primary and candidates, deduplicated.
func (a *Agent) relayAddrs() []string {
	addrs := make([]string, 0, 1+len(a.cfg.RelayCandidates))
	seen := make(map[string]bool, 1+len(a.cfg.RelayCandidates))
	add := func(addr string) {
		if addr == "" || seen[addr] {
			return
		}
		seen[addr] = true
		addrs = append(addrs, addr)
	}
	if good := a.lastGood.Load(); good != nil {
		add(*good)
	}
	add(a.cfg.Relay)
	for _, addr := range a.cfg.RelayCandidates {
		add(addr)
	}
	return addrs
}

// dialRelay tries every candidate with a short per-attempt budget so a dead
// public path (typically a 10s timeout) cannot stall a working LAN path in
// the same retry cycle.
func (a *Agent) dialRelay(ctx context.Context) (*link.Conn, link.AuthInfo, error) {
	var lastErr error
	for _, addr := range a.relayAddrs() {
		if ctx.Err() != nil {
			return nil, link.AuthInfo{}, ctx.Err()
		}
		dctx, cancel := context.WithTimeout(ctx, relayAttemptTimeout)
		var lnk *link.Conn
		var info link.AuthInfo
		var err error
		if a.cfg.NodeID != "" {
			// Enrolled wizard node: present its identity and current key id so
			// the relay can queue and fail over between nodes and tell the
			// client which end-to-end key to derive.
			keyID, _ := a.nodeKey()
			lnk, info, err = link.DialNodeKey(dctx, a.tlsCfg, addr, "agent", a.token, a.cfg.NodeID, keyID)
		} else {
			lnk, info, err = link.Dial(dctx, a.tlsCfg, addr, "agent", a.token)
		}
		cancel()
		if err == nil {
			good := addr
			a.lastGood.Store(&good)
			return lnk, info, nil
		}
		lastErr = err
		a.log.Debug("relay attempt failed", "addr", addr, "err", err)
	}
	if lastErr == nil {
		lastErr = errors.New("agent: no relay address configured")
	}
	return nil, link.AuthInfo{}, lastErr
}

// egressLoop keeps the direct-internet verdict fresh so stats frames carry a
// recent answer. The verdict flips to down only after a probe completes: a
// cancelled probe (shutdown) must never be reported as an outage.
func (a *Agent) egressLoop(ctx context.Context) {
	a.probeEgress(ctx)
	ticker := time.NewTicker(egressInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			a.probeEgress(ctx)
		}
	}
}

// probeEgress dials every configured target in parallel and treats any
// success as proof of internet. Targets are raw IP:port pairs, so the probe
// needs no DNS (which may be exactly what is broken).
func (a *Agent) probeEgress(ctx context.Context) {
	targets := a.cfg.EgressProbe
	if len(targets) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, egressProbeTimeout)
	defer cancel()
	results := make(chan error, len(targets))
	for _, target := range targets {
		go func(addr string) {
			d := &net.Dialer{Timeout: egressDialTimeout}
			a.egress.Apply(d)
			conn, err := d.DialContext(ctx, "tcp", addr)
			if err == nil {
				_ = conn.Close()
			}
			results <- err
		}(target)
	}
	var firstErr error
	for range targets {
		err := <-results
		if err == nil {
			a.egressState.Store(1)
			a.egressAt.Store(time.Now().UnixNano())
			a.egressErr.Store(nil)
			return
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	if ctx.Err() != nil {
		return
	}
	msg := "all egress probes failed"
	if firstErr != nil {
		msg += ": " + firstErr.Error()
	}
	a.egressState.Store(0)
	a.egressAt.Store(time.Now().UnixNano())
	a.egressErr.Store(&msg)
}

func (a *Agent) statsHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/stats", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(a.snapshot())
	})
	return mux
}

// reportUnreachable tells the relay's public node-ping path that the data
// path is down, so the relay dashboard can distinguish a dark device from
// one that is trying and failing. Throttled to at most one report every 4
// minutes (the relay throttles per node as well) and strictly best-effort:
// any failure here is silently ignored and dialing continues on schedule.
func (a *Agent) reportUnreachable(dialErr error) {
	if a.cfg.PingURL == "" || a.cfg.NodeID == "" || dialErr == nil {
		return
	}
	now := time.Now().Unix()
	last := a.lastPing.Load()
	if last != 0 && now-last < 240 {
		return
	}
	if !a.lastPing.CompareAndSwap(last, now) {
		return
	}
	body, err := json.Marshal(map[string]string{
		"node_id": a.cfg.NodeID,
		"token":   base64.RawURLEncoding.EncodeToString(a.token),
		"error":   a.describeDialError(dialErr),
	})
	if err != nil {
		a.lastPing.Store(0)
		return
	}
	req, err := http.NewRequest(http.MethodPost,
		strings.TrimRight(a.cfg.PingURL, "/")+"/node-ping", bytes.NewReader(body))
	if err != nil {
		a.lastPing.Store(0)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	// zrok's public share answers a request without this header with its
	// HTML interstitial (HTTP 200), so the report would never reach the
	// relay and the dashboard would keep calling the device dark.
	req.Header.Set("skip_zrok_interstitial", "1")
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		a.lastPing.Store(0)
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	_ = resp.Body.Close()
	// 204 means the relay recorded it; 429 means the relay throttled it.
	// Both prove the report reached the relay, so keep the local throttle.
	// Anything else (interstitial HTML, proxy error, 5xx) did not, and the
	// next dial failure should be allowed to try again immediately.
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusTooManyRequests {
		a.lastPing.Store(0)
	}
}

// describeDialError labels the most common remote-install failure in the
// report the owner sees: the device's local zrok access leg is not running,
// so 127.0.0.1:<dial> refuses the agent's transport connection even though
// the device itself is online. The raw error is preserved as the suffix.
func (a *Agent) describeDialError(dialErr error) string {
	msg := dialErr.Error()
	host, _, err := net.SplitHostPort(a.cfg.Relay)
	if err == nil && isLoopbackHost(host) && strings.Contains(strings.ToLower(msg), "refused") {
		return "local zrok access leg is not running (dial " + a.cfg.Relay +
			" refused); rerun the node installer: " + msg
	}
	return msg
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
