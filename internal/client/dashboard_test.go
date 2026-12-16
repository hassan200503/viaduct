package client

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hassan200503/viaduct/internal/config"
	"github.com/hassan200503/viaduct/internal/logbuf"
	"github.com/hassan200503/viaduct/internal/status"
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
		{http.MethodPost, "/api/events", http.StatusMethodNotAllowed},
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
		"http_proxy_listen", "dashboard_listen", "system_proxy",
		"system_proxy_active", "reconnect_attempts", "last_error", "relay",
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

// TestDashboardEventStreamPushesStatusChanges verifies the SSE contract the
// dashboard depends on: an immediate frame on connect, instant delivery of
// relay STATUS changes (node online/offline, last seen), and a one-second
// cadence so counters keep moving between changes.
func TestDashboardEventStreamPushesStatusChanges(t *testing.T) {
	c := testClient()
	srv := httptest.NewServer(c.dashboardHandler())
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/events", nil)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("content-type = %q, want text/event-stream", ct)
	}

	type frame struct{ event, data string }
	frames := make(chan frame, 16)
	go func() {
		defer close(frames)
		sc := bufio.NewScanner(resp.Body)
		sc.Buffer(make([]byte, 64*1024), 1<<20)
		var ev, data string
		for sc.Scan() {
			line := sc.Text()
			switch {
			case strings.HasPrefix(line, "event: "):
				ev = strings.TrimPrefix(line, "event: ")
			case strings.HasPrefix(line, "data: "):
				data = strings.TrimPrefix(line, "data: ")
			case line == "" && ev != "":
				frames <- frame{ev, data}
				ev, data = "", ""
			}
		}
	}()

	readFrame := func(within time.Duration) frame {
		select {
		case f, ok := <-frames:
			if !ok {
				t.Fatal("event stream closed unexpectedly")
			}
			return f
		case <-time.After(within):
			t.Fatalf("no event within %s", within)
			return frame{}
		}
	}

	// A subscriber must receive a frame immediately on connect.
	first := readFrame(2 * time.Second)
	if first.event != "status" {
		t.Fatalf("first event = %q, want status", first.event)
	}
	var snapshot map[string]any
	if err := json.Unmarshal([]byte(first.data), &snapshot); err != nil {
		t.Fatalf("frame is not JSON: %v", err)
	}
	if _, ok := snapshot["connected"]; !ok {
		t.Error("status frame missing connected")
	}

	// A relay STATUS update must stream within milliseconds of the change —
	// this is the "show instantly" path for node online/offline and
	// last-seen updates.
	c.setRelayStatus(&status.RelayStatus{
		Version:        "test",
		AgentConnected: true,
		Nodes: []status.NodeState{
			{ID: "node-1", State: "active"},
			{ID: "node-2", State: "offline"},
		},
	})
	kicked := readFrame(250 * time.Millisecond)
	var kickedPayload map[string]any
	if err := json.Unmarshal([]byte(kicked.data), &kickedPayload); err != nil {
		t.Fatalf("kicked frame is not JSON: %v", err)
	}
	relay, ok := kickedPayload["relay"].(map[string]any)
	if !ok || relay["agent_connected"] != true {
		t.Fatalf("kicked frame missing relay agent_connected=true: %v", kickedPayload["relay"])
	}
	if nodes, _ := relay["nodes"].([]any); len(nodes) != 2 {
		t.Fatalf("kicked frame nodes = %v, want 2", relay["nodes"])
	}

	// The cadence keeps the stream alive after the kick.
	if again := readFrame(2 * time.Second); again.event != "status" {
		t.Fatalf("cadence event = %q, want status", again.event)
	}

	// Every subscriber gets every kick; one slow subscriber must not starve
	// the others (buffered fan-out, non-blocking notification).
	second, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/events", nil)
	if err != nil {
		t.Fatalf("second request: %v", err)
	}
	resp2, err := http.DefaultClient.Do(second)
	if err != nil {
		t.Fatalf("second connect: %v", err)
	}
	defer resp2.Body.Close()
	frames2 := make(chan frame, 16)
	go func() {
		defer close(frames2)
		sc := bufio.NewScanner(resp2.Body)
		sc.Buffer(make([]byte, 64*1024), 1<<20)
		var ev, data string
		for sc.Scan() {
			line := sc.Text()
			switch {
			case strings.HasPrefix(line, "event: "):
				ev = strings.TrimPrefix(line, "event: ")
			case strings.HasPrefix(line, "data: "):
				data = strings.TrimPrefix(line, "data: ")
			case line == "" && ev != "":
				frames2 <- frame{ev, data}
				ev, data = "", ""
			}
		}
	}()

	// Older frames may still be in flight; wait for the frame that carries
	// this specific update so stale cadence frames are skipped.
	waitForRelayVersion := func(ch chan frame, want string) {
		deadline := time.After(2 * time.Second)
		for {
			select {
			case f, ok := <-ch:
				if !ok {
					t.Fatal("event stream closed unexpectedly")
				}
				var p map[string]any
				if err := json.Unmarshal([]byte(f.data), &p); err != nil {
					t.Fatalf("frame is not JSON: %v", err)
				}
				if relay, _ := p["relay"].(map[string]any); relay != nil && relay["version"] == want {
					return
				}
			case <-deadline:
				t.Fatalf("no frame with relay version %q within 2s", want)
			}
		}
	}
	c.setRelayStatus(&status.RelayStatus{Version: "test2", AgentConnected: true})
	waitForRelayVersion(frames, "test2")
	waitForRelayVersion(frames2, "test2")
}
