// Package client implements the home-side role: a SOCKS5 proxy, a local
// dashboard, the E2E session, and automatic reconnection to the relay.
package client

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hassan200503/viaduct/internal/backoff"
	"github.com/hassan200503/viaduct/internal/certgen"
	"github.com/hassan200503/viaduct/internal/config"
	"github.com/hassan200503/viaduct/internal/link"
	"github.com/hassan200503/viaduct/internal/logbuf"
	"github.com/hassan200503/viaduct/internal/status"
	"github.com/hassan200503/viaduct/internal/version"
)

const historyLen = 90

// Sample is one throughput history point.
type Sample struct {
	At      time.Time `json:"at"`
	DownBPS float64   `json:"down_bps"`
	UpBPS   float64   `json:"up_bps"`
}

// Client is the home-side process.
type Client struct {
	cfg    *config.ClientConfig
	log    *slog.Logger
	tlsCfg *tls.Config
	token  []byte
	e2eKey []byte
	start  time.Time
	events *logbuf.Buffer

	connected            atomic.Bool
	sessionActive        atomic.Bool
	systemProxyActive    atomic.Bool
	systemEnvProxyActive atomic.Bool
	activeChans          atomic.Int64
	bytesDown            atomic.Uint64
	bytesUp              atomic.Uint64
	reconnects           atomic.Int64
	fallbackConns        atomic.Int64
	fallbackActive       atomic.Int64
	tunnelDownUntil      atomic.Int64

	pathMu     sync.Mutex
	activePath string
	pathReason string

	lastErrMu sync.Mutex
	lastErr   string

	tunMu  sync.Mutex
	tunnel *tunnel

	relayMu       sync.Mutex
	relayStatus   *status.RelayStatus
	relayStatusAt time.Time

	// Dashboard event-stream fan-out: each /api/events subscriber registers a
	// buffered channel and state changes wake every subscriber at once.
	dashMu   sync.Mutex
	dashSubs map[chan struct{}]struct{}

	histMu     sync.Mutex
	history    []Sample
	lastDown   uint64
	lastUp     uint64
	lastSample time.Time

	socksMu    sync.Mutex
	socksConns map[net.Conn]struct{}
	socksWG    sync.WaitGroup
}

// New validates configuration and prepares the client.
func New(cfg *config.ClientConfig, logger *slog.Logger) (*Client, error) {
	if logger == nil {
		logger = slog.Default()
	}
	link.SetPublicIPLookup(cfg.PublicIPLookup, cfg.PublicIPLookupURL)
	token, err := cfg.TokenBytes()
	if err != nil {
		return nil, fmt.Errorf("client: token: %w", err)
	}
	e2eKey, err := cfg.E2EKeyBytes()
	if err != nil {
		return nil, fmt.Errorf("client: e2e key: %w", err)
	}
	tlsCfg, err := certgen.ClientTLSConfig(cfg.TLS.Cert, cfg.TLS.Key, cfg.TLS.CA, cfg.ServerName)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	return &Client{
		cfg:        cfg,
		log:        logger,
		tlsCfg:     tlsCfg,
		token:      token,
		e2eKey:     e2eKey,
		start:      now,
		events:     logbuf.New(200),
		history:    make([]Sample, 0, historyLen),
		socksConns: make(map[net.Conn]struct{}),
	}, nil
}

// Run starts the local listeners and maintains the relay connection until ctx
// is canceled.
func (c *Client) Run(ctx context.Context) error {
	socksLn, err := net.Listen("tcp", c.cfg.SOCKSListen)
	if err != nil {
		return fmt.Errorf("client: SOCKS listen %s: %w", c.cfg.SOCKSListen, err)
	}
	dashLn, err := net.Listen("tcp", c.cfg.DashboardListen)
	if err != nil {
		socksLn.Close()
		return fmt.Errorf("client: dashboard listen %s: %w", c.cfg.DashboardListen, err)
	}
	var httpProxyLn net.Listener
	if c.cfg.HTTPProxyListen != "" {
		httpProxyLn, err = net.Listen("tcp", c.cfg.HTTPProxyListen)
		if err != nil {
			socksLn.Close()
			dashLn.Close()
			return fmt.Errorf("client: HTTP proxy listen %s: %w", c.cfg.HTTPProxyListen, err)
		}
	}
	dashSrv := &http.Server{
		Handler:           c.dashboardHandler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		// No WriteTimeout: the /api/events stream writes for as long as the
		// browser stays on the dashboard and is bounded by the request
		// context, not by a fixed deadline.
		WriteTimeout: 0,
		IdleTimeout:  60 * time.Second,
	}
	go func() {
		if err := dashSrv.Serve(dashLn); err != nil && err != http.ErrServerClosed {
			c.log.Error("dashboard server stopped", "err", err)
		}
	}()
	if httpProxyLn != nil {
		c.events.Add("info", "Client started; SOCKS on %s, HTTP proxy on %s", c.cfg.SOCKSListen, c.cfg.HTTPProxyListen)
	} else {
		c.events.Add("info", "Client started; SOCKS on %s", c.cfg.SOCKSListen)
	}
	c.log.Info("client starting",
		"relay", c.cfg.Relay, "socks", c.cfg.SOCKSListen,
		"http_proxy", c.cfg.HTTPProxyListen, "system_proxy", c.cfg.SystemProxy,
		"system_env_proxy", c.cfg.SystemEnvProxy, "connect_policy", c.cfg.ConnectPolicy,
		"dashboard", "http://"+c.cfg.DashboardListen, "version", version.Version)

	c.socksWG.Add(1)
	go func() {
		defer c.socksWG.Done()
		c.acceptSOCKS(socksLn)
	}()
	if httpProxyLn != nil {
		c.socksWG.Add(1)
		go func() {
			defer c.socksWG.Done()
			c.acceptHTTPProxy(httpProxyLn)
		}()
	}
	if c.cfg.SystemProxy {
		if err := enableSystemProxy(c.cfg.HTTPProxyListen); err != nil {
			c.events.Add("warn", "System proxy enable failed: %s", shortErr(err))
			c.log.Warn("system proxy enable failed", "err", err)
		} else {
			c.systemProxyActive.Store(true)
			c.events.Add("info", "Windows system proxy set to %s", c.cfg.HTTPProxyListen)
			c.log.Info("system proxy enabled", "proxy", c.cfg.HTTPProxyListen)
		}
		defer func() {
			restored, err := restoreSystemProxy()
			c.systemProxyActive.Store(false)
			if err != nil {
				c.log.Warn("restoring previous system proxy failed", "err", err)
			} else if restored {
				c.events.Add("info", "Restored previous Windows system proxy settings")
				c.log.Info("restored previous system proxy settings")
			}
		}()
	} else {
		restored, err := restoreStaleSystemProxy()
		if err != nil {
			c.log.Warn("restoring stale system proxy failed", "err", err)
		} else if restored {
			c.events.Add("info", "Restored previous Windows system proxy settings")
			c.log.Info("restored stale system proxy settings")
		}
	}
	if c.cfg.SystemEnvProxy {
		if err := enableSystemEnvProxy(c.cfg.HTTPProxyListen); err != nil {
			c.events.Add("warn", "System environment proxy enable failed: %s", shortErr(err))
			c.log.Warn("system environment proxy enable failed", "err", err)
		} else {
			c.systemEnvProxyActive.Store(true)
			c.events.Add("info", "HTTP_PROXY/HTTPS_PROXY set to %s for new programs", c.cfg.HTTPProxyListen)
			c.log.Info("system environment proxy enabled", "proxy", c.cfg.HTTPProxyListen)
		}
		defer func() {
			restored, err := restoreSystemEnvProxy()
			c.systemEnvProxyActive.Store(false)
			if err != nil {
				c.log.Warn("restoring previous environment proxy failed", "err", err)
			} else if restored {
				c.events.Add("info", "Restored previous HTTP_PROXY/HTTPS_PROXY settings")
				c.log.Info("restored previous environment proxy settings")
			}
		}()
	} else {
		restored, err := restoreStaleSystemEnvProxy()
		if err != nil {
			c.log.Warn("restoring stale environment proxy failed", "err", err)
		} else if restored {
			c.events.Add("info", "Restored previous HTTP_PROXY/HTTPS_PROXY settings")
			c.log.Info("restored stale environment proxy settings")
		}
	}
	if c.cfg.SystemProxy || c.cfg.SystemEnvProxy {
		// Keep the proxy settings truthful if another program or the user
		// turns them off while this client is running. This defer is
		// registered after the restore defers, so it runs first and the
		// watcher cannot re-enable a proxy during shutdown.
		watchDone := make(chan struct{})
		go func() {
			defer close(watchDone)
			c.watchProxyState(ctx)
		}()
		defer func() { <-watchDone }()
	}
	go c.sampleLoop(ctx)
	go func() {
		<-ctx.Done()
		socksLn.Close()
		if httpProxyLn != nil {
			httpProxyLn.Close()
		}
		c.closeSOCKSConns()
		shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = dashSrv.Shutdown(shCtx)
	}()

	c.connectLoop(ctx)

	socksLn.Close()
	if httpProxyLn != nil {
		httpProxyLn.Close()
	}
	c.closeSOCKSConns()
	c.socksWG.Wait()
	shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = dashSrv.Shutdown(shCtx)
	c.log.Info("client stopped")
	return nil
}

func (c *Client) connectLoop(ctx context.Context) {
	attempt := 0
	for ctx.Err() == nil {
		lnk, info, err := link.Dial(ctx, c.tlsCfg, c.cfg.Relay, "client", c.token)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			attempt++
			c.reconnects.Store(int64(attempt))
			c.setLastError(err.Error())
			c.events.Add("warn", "Relay connection failed (%s); retrying", shortErr(err))
			c.log.Warn("relay connection failed", "err", err, "attempt", attempt)
			if !backoff.Sleep(backoff.Duration(attempt-1), ctx.Done()) {
				return
			}
			continue
		}
		attempt = 0
		c.reconnects.Store(0)
		c.connected.Store(true)
		c.clearLastError()
		c.events.Add("info", "Relay connection established")
		c.notifyDash()
		c.log.Info("relay connected", "relay", lnk.RemoteAddr())

		t := newTunnel(ctx, c, lnk, info.Heartbeat)
		c.tunMu.Lock()
		c.tunnel = t
		c.tunMu.Unlock()

		err = t.run()

		c.tunMu.Lock()
		if c.tunnel == t {
			c.tunnel = nil
		}
		c.tunMu.Unlock()
		c.connected.Store(false)
		c.sessionActive.Store(false)
		c.activeChans.Store(0)
		c.setRelayStatus(nil)
		if ctx.Err() == nil {
			c.events.Add("warn", "Relay connection lost (%s)", shortErr(err))
			c.log.Warn("relay connection lost", "err", err)
			c.setLastError(err.Error())
			attempt++
			c.reconnects.Store(int64(attempt))
			if !backoff.Sleep(backoff.Duration(attempt-1), ctx.Done()) {
				return
			}
		}
	}
}

func (c *Client) currentTunnel() *tunnel {
	c.tunMu.Lock()
	defer c.tunMu.Unlock()
	if c.tunnel == nil || c.tunnel.closed.Load() {
		return nil
	}
	return c.tunnel
}

func (c *Client) sampleLoop(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	last := time.Now()
	c.lastDown = c.bytesDown.Load()
	c.lastUp = c.bytesUp.Load()
	c.lastSample = last
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			down := c.bytesDown.Load()
			up := c.bytesUp.Load()
			secs := now.Sub(last).Seconds()
			if secs <= 0 {
				continue
			}
			var d, u float64
			if down >= c.lastDown {
				d = float64(down-c.lastDown) / secs
			}
			if up >= c.lastUp {
				u = float64(up-c.lastUp) / secs
			}
			c.lastDown, c.lastUp, c.lastSample = down, up, now
			last = now
			c.histMu.Lock()
			c.history = append(c.history, Sample{At: now.UTC(), DownBPS: d, UpBPS: u})
			if len(c.history) > historyLen {
				c.history = c.history[len(c.history)-historyLen:]
			}
			c.histMu.Unlock()
		}
	}
}

func (c *Client) setLastError(msg string) {
	c.lastErrMu.Lock()
	c.lastErr = msg
	c.lastErrMu.Unlock()
}

func (c *Client) clearLastError() {
	c.lastErrMu.Lock()
	c.lastErr = ""
	c.lastErrMu.Unlock()
}

func (c *Client) lastError() string {
	c.lastErrMu.Lock()
	defer c.lastErrMu.Unlock()
	return c.lastErr
}

func (c *Client) setRelayStatus(st *status.RelayStatus) {
	var copyStatus *status.RelayStatus
	if st != nil {
		copied := *st
		if st.Agent != nil {
			a := *st.Agent
			copied.Agent = &a
		}
		copyStatus = &copied
	}
	c.relayMu.Lock()
	prev := c.relayStatus
	c.relayStatus = copyStatus
	c.relayStatusAt = time.Now()
	c.relayMu.Unlock()
	c.notifyDash()
	if copyStatus == nil {
		return
	}
	prevAgent := prev != nil && prev.AgentConnected
	if copyStatus.AgentConnected != prevAgent {
		if copyStatus.AgentConnected {
			c.events.Add("info", "Agent connected")
		} else {
			c.events.Add("warn", "Agent disconnected")
		}
	}
}

func (c *Client) relaySnapshot() *status.RelayStatus {
	st, _ := c.relaySnapshotAt()
	return st
}

func (c *Client) relaySnapshotAt() (*status.RelayStatus, time.Time) {
	c.relayMu.Lock()
	defer c.relayMu.Unlock()
	return c.relayStatus, c.relayStatusAt
}

func (c *Client) historySnapshot() []Sample {
	c.histMu.Lock()
	defer c.histMu.Unlock()
	out := make([]Sample, len(c.history))
	copy(out, c.history)
	return out
}

func (c *Client) addEventsConn(conn net.Conn) {
	c.socksMu.Lock()
	c.socksConns[conn] = struct{}{}
	c.socksMu.Unlock()
}

func (c *Client) removeEventsConn(conn net.Conn) {
	c.socksMu.Lock()
	delete(c.socksConns, conn)
	c.socksMu.Unlock()
}

func (c *Client) closeSOCKSConns() {
	c.socksMu.Lock()
	for conn := range c.socksConns {
		_ = conn.Close()
	}
	c.socksMu.Unlock()
}

func shortErr(err error) string {
	if err == nil {
		return "closed"
	}
	s := err.Error()
	if len(s) > 160 {
		s = s[:160]
	}
	return s
}
