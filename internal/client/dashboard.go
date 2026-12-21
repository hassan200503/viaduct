package client

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/hassan200503/viaduct/internal/logbuf"
	"github.com/hassan200503/viaduct/internal/proto"
	"github.com/hassan200503/viaduct/internal/status"
	"github.com/hassan200503/viaduct/internal/version"
)

//go:embed dashboard.html
var dashboardHTML []byte

type dashStatus struct {
	Version           string              `json:"version"`
	Now               time.Time           `json:"now"`
	UptimeSeconds     int64               `json:"uptime_seconds"`
	Connected         bool                `json:"connected"`
	SessionActive     bool                `json:"session_active"`
	ActiveChannels    int                 `json:"active_channels"`
	BytesDown         uint64              `json:"bytes_down"`
	BytesUp           uint64              `json:"bytes_up"`
	SOCKSListen       string              `json:"socks_listen"`
	HTTPProxyListen   string              `json:"http_proxy_listen"`
	DashboardListen   string              `json:"dashboard_listen"`
	SystemProxy       bool                `json:"system_proxy"`
	SystemProxyActive bool                `json:"system_proxy_active"`
	SystemEnvProxy    bool                `json:"system_env_proxy"`
	SystemEnvActive   bool                `json:"system_env_proxy_active"`
	ConnectPolicy     string              `json:"connect_policy"`
	DirectFallbacks   int64               `json:"direct_fallbacks"`
	DirectActive      int64               `json:"direct_active"`
	ActivePath        string              `json:"active_path"`
	PathReason        string              `json:"path_reason"`
	ReconnectAttempts int64               `json:"reconnect_attempts"`
	LastError         string              `json:"last_error"`
	Relay             *status.RelayStatus `json:"relay"`
	History           []Sample            `json:"history"`
	Events            []logbuf.Entry      `json:"events"`
}

// dashboardPayload builds the JSON snapshot shared by /api/status and the
// /api/events stream so both endpoints can never drift apart.
func (c *Client) dashboardPayload() dashStatus {
	activePath, pathReason := c.trafficPath()
	return dashStatus{
		Version:           version.Version,
		Now:               time.Now().UTC(),
		UptimeSeconds:     int64(time.Since(c.start).Seconds()),
		Connected:         c.connected.Load(),
		SessionActive:     c.sessionActive.Load(),
		ActiveChannels:    int(c.activeChans.Load()),
		BytesDown:         c.bytesDown.Load(),
		BytesUp:           c.bytesUp.Load(),
		SOCKSListen:       c.cfg.SOCKSListen,
		HTTPProxyListen:   c.cfg.HTTPProxyListen,
		DashboardListen:   c.cfg.DashboardListen,
		SystemProxy:       c.cfg.SystemProxy,
		SystemProxyActive: c.systemProxyActive.Load(),
		SystemEnvProxy:    c.cfg.SystemEnvProxy,
		SystemEnvActive:   c.systemEnvProxyActive.Load(),
		ConnectPolicy:     c.cfg.ConnectPolicy,
		DirectFallbacks:   c.fallbackConns.Load(),
		DirectActive:      c.fallbackActive.Load(),
		ActivePath:        activePath,
		PathReason:        pathReason,
		ReconnectAttempts: c.reconnects.Load(),
		LastError:         c.lastError(),
		Relay:             c.relaySnapshot(),
		History:           c.historySnapshot(),
		Events:            c.events.Snapshot(),
	}
}

// notifyDash wakes every event-stream subscriber. Non-blocking: a subscriber
// that fell behind keeps its pending kick and coalesces the extras, so a
// burst of state changes can never queue unbounded work.
func (c *Client) notifyDash() {
	c.dashMu.Lock()
	defer c.dashMu.Unlock()
	for ch := range c.dashSubs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

func (c *Client) addDashSub() chan struct{} {
	ch := make(chan struct{}, 1)
	c.dashMu.Lock()
	if c.dashSubs == nil {
		c.dashSubs = make(map[chan struct{}]struct{})
	}
	c.dashSubs[ch] = struct{}{}
	c.dashMu.Unlock()
	return ch
}

func (c *Client) removeDashSub(ch chan struct{}) {
	c.dashMu.Lock()
	delete(c.dashSubs, ch)
	c.dashMu.Unlock()
}

func (c *Client) dashboardHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(dashboardHTML)
	})
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		payload := c.dashboardPayload()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(payload)
	})
	mux.HandleFunc("/api/events", func(w http.ResponseWriter, r *http.Request) {
		// Server-sent events: node online/offline and last-seen changes are
		// kicked the instant the relay reports them; the one-second cadence
		// keeps counters and charts fresh exactly like the old polling did.
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, ": stream open\n\n")
		flusher.Flush()

		subs := c.addDashSub()
		defer c.removeDashSub(subs)
		send := func() bool {
			payload, err := json.Marshal(c.dashboardPayload())
			if err != nil {
				return true // encoding is static; retry on the next kick
			}
			if _, err := fmt.Fprintf(w, "event: status\ndata: %s\n\n", payload); err != nil {
				return false // subscriber went away
			}
			flusher.Flush()
			return true
		}
		if !send() {
			return
		}
		cadence := time.NewTicker(time.Second)
		defer cadence.Stop()
		keepalive := time.NewTicker(15 * time.Second)
		defer keepalive.Stop()
		for {
			select {
			case <-r.Context().Done():
				return
			case <-subs:
				if !send() {
					return
				}
			case <-cadence.C:
				if !send() {
					return
				}
			case <-keepalive.C:
				if _, err := io.WriteString(w, ": keepalive\n\n"); err != nil {
					return
				}
				flusher.Flush()
			}
		}
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/api/switch", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			http.Error(w, `{"ok":false,"code":"method","message":"POST required"}`, http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			NodeID string `json:"node"`
		}
		if r.Body != nil {
			body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<10))
			if err != nil {
				http.Error(w, `{"ok":false,"code":"bad_request","message":"unreadable body"}`, http.StatusBadRequest)
				return
			}
			if len(body) > 0 {
				if err := json.Unmarshal(body, &req); err != nil {
					http.Error(w, `{"ok":false,"code":"bad_request","message":"JSON body expected"}`, http.StatusBadRequest)
					return
				}
			}
		}
		if len(req.NodeID) > 64 {
			http.Error(w, `{"ok":false,"code":"bad_request","message":"node id too long"}`, http.StatusBadRequest)
			return
		}
		t := c.currentTunnel()
		if t == nil {
			http.Error(w, `{"ok":false,"code":"offline","message":"client is not connected to the relay"}`, http.StatusServiceUnavailable)
			return
		}
		reply, err := t.requestControl(proto.Control{Op: "switch_node", NodeID: req.NodeID}, 8*time.Second)
		if err != nil {
			http.Error(w, fmt.Sprintf(`{"ok":false,"code":"unreachable","message":%q}`,
				strings.ReplaceAll(err.Error(), `"`, "'")), http.StatusBadGateway)
			return
		}
		_ = json.NewEncoder(w).Encode(reply)
	})
	return securityHeaders(mux)
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy",
			"default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}
