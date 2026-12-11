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
	DashboardListen   string              `json:"dashboard_listen"`
	ReconnectAttempts int64               `json:"reconnect_attempts"`
	LastError         string              `json:"last_error"`
	Relay             *status.RelayStatus `json:"relay"`
	History           []Sample            `json:"history"`
	Events            []logbuf.Entry      `json:"events"`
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
		payload := dashStatus{
			Version:           version.Version,
			Now:               time.Now().UTC(),
			UptimeSeconds:     int64(time.Since(c.start).Seconds()),
			Connected:         c.connected.Load(),
			SessionActive:     c.sessionActive.Load(),
			ActiveChannels:    int(c.activeChans.Load()),
			BytesDown:         c.bytesDown.Load(),
			BytesUp:           c.bytesUp.Load(),
			SOCKSListen:       c.cfg.SOCKSListen,
			DashboardListen:   c.cfg.DashboardListen,
			ReconnectAttempts: c.reconnects.Load(),
			LastError:         c.lastError(),
			Relay:             c.relaySnapshot(),
			History:           c.historySnapshot(),
			Events:            c.events.Snapshot(),
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(payload)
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
