package relay

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hassan200503/viaduct/internal/config"
)

func TestPublicDashboardRequiresTokenAndServesStatus(t *testing.T) {
	s := &Server{
		cfg:   &config.RelayConfig{DashboardToken: "test-dashboard-token-1234567890"},
		log:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		start: time.Now(),
	}
	h := s.dashboardHandler()

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "Viaduct Relay") ||
		!strings.Contains(rec.Body.String(), "Signal strength") {
		t.Fatal("dashboard page missing title or signal panel")
	}
	if rec.Header().Get("Content-Security-Policy") == "" {
		t.Fatal("dashboard page missing CSP header")
	}

	req = httptest.NewRequest(http.MethodGet, "/api/status", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status without token = %d, want 401", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/status", nil)
	req.Header.Set("Authorization", "Bearer wrong-token")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status with wrong token = %d, want 401", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/status", nil)
	req.Header.Set("Authorization", "Bearer test-dashboard-token-1234567890")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status with token = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `"agent_connected":false`) {
		t.Fatalf("status JSON missing expected field: %s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"traffic":{`) ||
		!strings.Contains(rec.Body.String(), `"history":[`) {
		t.Fatalf("status JSON missing traffic history: %s", rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("status Cache-Control = %q", rec.Header().Get("Cache-Control"))
	}
	if rec.Header().Get("Permissions-Policy") == "" {
		t.Fatal("dashboard missing Permissions-Policy header")
	}
}

func TestDashboardReflectsMeasuredTraffic(t *testing.T) {
	s := &Server{
		cfg:   &config.RelayConfig{DashboardToken: "test-dashboard-token-1234567890"},
		log:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		start: time.Now(),
	}
	base := time.Now().UTC().Add(-2 * time.Second)
	s.traffic.observe(0, 0, base)
	s.traffic.observe(2500, 1000, base.Add(time.Second))
	s.bytesAgent.Store(2500)
	s.bytesClient.Store(1000)

	req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	req.Header.Set("Authorization", "Bearer test-dashboard-token-1234567890")
	rec := httptest.NewRecorder()
	s.dashboardHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		`"down_bps":2500`, `"up_bps":1000`,
		`"bytes_agent_to_client":2500`, `"bytes_client_to_agent":1000`,
		`"down_total":2500`, `"up_total":1000`, `"window_seconds":90`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("status JSON missing %s: %s", want, body)
		}
	}
}
