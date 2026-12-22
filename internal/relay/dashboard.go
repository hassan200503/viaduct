package relay

import (
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/hassan200503/viaduct/internal/audit"
	"github.com/hassan200503/viaduct/internal/status"
)

//go:embed dashboard.html
var relayDashboardHTML []byte

// dashboardStatus keeps every field of the relay status and adds measured
// throughput history that only the authenticated dashboard needs. The status
// frame sent to the PC client stays unchanged.
type dashboardStatus struct {
	status.RelayStatus
	Traffic TrafficView `json:"traffic"`
}

// dashboardHandler serves the always-on, read-only relay dashboard. The page
// itself exposes no data; /api/status requires the configured bearer token.
// The PC client does not need to be running for this listener to work.
func (s *Server) dashboardHandler() http.Handler {
	token := []byte(s.cfg.DashboardToken)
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
		_, _ = w.Write(relayDashboardHTML)
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		const prefix = "Bearer "
		ip := remoteIP(r.RemoteAddr)
		if wait := s.dashLimiter.RetryAfter(ip); wait > 0 {
			secs := int(wait.Seconds() + 0.999)
			if secs < 1 {
				secs = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(secs))
			s.audit.Log(audit.Event{Event: "dashboard.rate_limited", Outcome: "denied", Remote: ip, Detail: "retry after " + wait.Round(time.Second).String()})
			http.Error(w, `{"error":"too many failed attempts"}`, http.StatusTooManyRequests)
			return
		}
		authz := r.Header.Get("Authorization")
		if !strings.HasPrefix(authz, prefix) {
			s.dashLimiter.Fail(ip)
			s.audit.Log(audit.Event{Event: "dashboard.auth_failed", Outcome: "denied", Remote: ip, Detail: "missing token"})
			http.Error(w, `{"error":"token required"}`, http.StatusUnauthorized)
			return
		}
		got := []byte(strings.TrimPrefix(authz, prefix))
		if subtle.ConstantTimeCompare(got, token) != 1 {
			s.dashLimiter.Fail(ip)
			s.audit.Log(audit.Event{Event: "dashboard.auth_failed", Outcome: "denied", Remote: ip, Detail: "invalid token"})
			http.Error(w, `{"error":"invalid token"}`, http.StatusUnauthorized)
			return
		}
		s.dashLimiter.Reset(ip)
		st := s.snapshot()
		// Sample on request as well as in the relay loop, so a test or a
		// short-lived dashboard always gets a current point.
		s.traffic.observe(st.BytesAgentToClient, st.BytesClientToAgent, time.Now())
		payload := dashboardStatus{
			RelayStatus: st,
			Traffic:     s.traffic.view(st.BytesAgentToClient, st.BytesClientToAgent),
		}
		if err := json.NewEncoder(w).Encode(payload); err != nil {
			s.log.Debug("public dashboard status encode failed", "err", err)
		}
	})
	return dashboardSecurityHeaders(mux)
}

func dashboardSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy",
			"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
		if r.TLS != nil {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}
