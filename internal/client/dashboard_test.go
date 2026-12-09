package client

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hassan200503/viaduct/internal/config"
	"github.com/hassan200503/viaduct/internal/logbuf"
)

func testClient() *Client {
	return &Client{
		cfg: &config.ClientConfig{
			SOCKSListen:     "127.0.0.1:1080",
			DashboardListen: "127.0.0.1:8787",
		},
		start:   time.Now().Add(-time.Minute),
		events:  logbuf.New(10),
		history: []Sample{},
	}
}

func TestDashboardServesHTMLAndSecurityHeaders(t *testing.T) {
	h := testClient().dashboardHandler()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("content-type = %q", ct)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Error("missing no-store")
	}
	csp := rec.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Errorf("weak CSP: %q", csp)
	}
	if rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Error("missing X-Frame-Options")
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Error("missing nosniff")
	}
	body := rec.Body.String()
	if !strings.Contains(strings.ToLower(body), "<title>") || !strings.Contains(body, "VIADUCT") {
		t.Error("dashboard HTML body looks wrong")
	}
}

func TestDashboardMethodsAndPaths(t *testing.T) {
	h := testClient().dashboardHandler()
	cases := []struct {
		method, path string
		want         int
	}{
		{http.MethodHead, "/", http.StatusOK},
		{http.MethodPost, "/", http.StatusMethodNotAllowed},
		{http.MethodGet, "/nope", http.StatusNotFound},
		{http.MethodPost, "/api/status", http.StatusMethodNotAllowed},
	}
	for _, tc := range cases {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
		if rec.Code != tc.want {
			t.Errorf("%s %s = %d, want %d", tc.method, tc.path, rec.Code, tc.want)
		}
	}
}

func TestDashboardStatusJSON(t *testing.T) {
	c := testClient()
	c.bytesDown.Store(1234)
	c.bytesUp.Store(56)
	h := c.dashboardHandler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/status", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	var got map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	for _, key := range []string{
		"version", "now", "uptime_seconds", "connected", "session_active",
		"active_channels", "bytes_down", "bytes_up", "socks_listen",
		"dashboard_listen", "reconnect_attempts", "last_error", "relay",
		"history", "events",
	} {
		if _, ok := got[key]; !ok {
			t.Errorf("status JSON missing %q", key)
		}
	}
	if got["socks_listen"] != "127.0.0.1:1080" || got["bytes_down"].(float64) != 1234 {
		t.Errorf("unexpected values: %v", got)
	}
	if got["connected"] != false || got["session_active"] != false {
		t.Error("fresh client must report disconnected")
	}
}

func TestDashboardHealthz(t *testing.T) {
	h := testClient().dashboardHandler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "ok\n" {
		t.Fatalf("healthz = %d %q", rec.Code, rec.Body.String())
	}
}
