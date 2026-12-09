package client

import (
	_ "embed"
	"encoding/json"
	"net/http"
	"time"

	"github.com/hassan200503/viaduct/internal/logbuf"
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
