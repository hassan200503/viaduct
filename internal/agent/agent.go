// Package agent implements the campus-side role. It maintains an outbound
// authenticated connection to the relay and opens TCP connections to internet
// targets on behalf of the paired client.
package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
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
	"github.com/hassan200503/viaduct/internal/status"
	"github.com/hassan200503/viaduct/internal/version"
)

const statsInterval = 2 * time.Second

// Agent is the campus-side process.
type Agent struct {
	cfg    *config.AgentConfig
	log    *slog.Logger
	tlsCfg *tls.Config
	token  []byte
	e2eKey []byte
	start  time.Time

	connected     atomic.Bool
	sessionActive atomic.Bool
	activeChans   atomic.Int64
	bytesIn       atomic.Uint64
	bytesOut      atomic.Uint64
	lastPing      atomic.Int64 // unix seconds of the last reachability report

	mu     sync.Mutex
	tunnel *tunnel
}

// New validates configuration and prepares the agent.
func New(cfg *config.AgentConfig, logger *slog.Logger) (*Agent, error) {
	if logger == nil {
		logger = slog.Default()
	}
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
	return &Agent{cfg: cfg, log: logger, tlsCfg: tlsCfg, token: token, e2eKey: e2eKey, start: time.Now()}, nil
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

	attempt := 0
	for ctx.Err() == nil {
		var lnk *link.Conn
		var info link.AuthInfo
		var err error
		if a.cfg.NodeID != "" {
			// Enrolled wizard node: present its identity so the relay can
			// queue and fail over between nodes.
			lnk, info, err = link.DialNode(ctx, a.tlsCfg, a.cfg.Relay, "agent", a.token, a.cfg.NodeID)
		} else {
			lnk, info, err = link.Dial(ctx, a.tlsCfg, a.cfg.Relay, "agent", a.token)
		}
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
	return status.AgentStats{
		Connected:      a.connected.Load(),
		SessionActive:  a.sessionActive.Load(),
		ActiveChannels: int(a.activeChans.Load()),
		BytesIn:        a.bytesIn.Load(),
		BytesOut:       a.bytesOut.Load(),
		UptimeSeconds:  int64(time.Since(a.start).Seconds()),
		Version:        version.Version,
		Runtime:        status.ReadRuntime(),
		At:             time.Now().UTC(),
	}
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
// path is down, so the owner's dashboard can distinguish a dark device from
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
		"error":   dialErr.Error(),
	})
	if err != nil {
		return
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Post(strings.TrimRight(a.cfg.PingURL, "/")+"/node-ping", "application/json", bytes.NewReader(body))
	if err != nil {
		return
	}
	_ = resp.Body.Close()
}
