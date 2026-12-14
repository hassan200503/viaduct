package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hassan200503/viaduct/internal/config"
)

func TestReportUnreachableSendsZrokSkipHeader(t *testing.T) {
	var hits atomic.Int32
	var gotHeader string
	var got struct {
		NodeID string `json:"node_id"`
		Token  string `json:"token"`
		Error  string `json:"error"`
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		gotHeader = r.Header.Get("skip_zrok_interstitial")
		if r.Method != http.MethodPost || r.URL.Path != "/node-ping" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		body, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(body, &got); err != nil {
			t.Errorf("decode report: %v", err)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	a := &Agent{
		cfg: &config.AgentConfig{
			NodeID:  "node-22",
			PingURL: srv.URL,
			Relay:   "127.0.0.1:17445",
		},
		token: bytes.Repeat([]byte{7}, 32),
	}
	dialErr := errors.New("dial tcp 127.0.0.1:17445: connectex: No connection could be made because the target machine actively refused it.")
	a.reportUnreachable(dialErr)

	if hits.Load() != 1 {
		t.Fatalf("ping hits = %d, want 1", hits.Load())
	}
	if gotHeader != "1" {
		t.Fatalf("skip_zrok_interstitial = %q, want 1", gotHeader)
	}
	if got.NodeID != "node-22" || got.Token == "" {
		t.Fatalf("report payload = %+v", got)
	}
	if !strings.Contains(got.Error, "zrok access leg") || !strings.Contains(got.Error, "refused") {
		t.Fatalf("error label = %q", got.Error)
	}

	a.reportUnreachable(dialErr)
	if hits.Load() != 1 {
		t.Fatalf("second report was not throttled: hits = %d", hits.Load())
	}
}

func TestReportUnreachableRetriesAfterInterstitial(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html>zrok interstitial</html>"))
	}))
	defer srv.Close()

	a := &Agent{
		cfg: &config.AgentConfig{
			NodeID:  "node-22",
			PingURL: srv.URL,
			Relay:   "127.0.0.1:17445",
		},
		token: bytes.Repeat([]byte{7}, 32),
	}
	a.reportUnreachable(errors.New("dial tcp 127.0.0.1:17445: i/o timeout"))
	if a.lastPing.Load() != 0 {
		t.Fatal("non-204 response must not arm the throttle (report did not land)")
	}
	a.reportUnreachable(errors.New("dial tcp 127.0.0.1:17445: i/o timeout"))
	if hits.Load() != 2 {
		t.Fatalf("second report after failed delivery = %d hits, want 2", hits.Load())
	}
}

func TestDescribeDialErrorKeepsRemoteErrors(t *testing.T) {
	a := &Agent{cfg: &config.AgentConfig{Relay: "relay.example.test:7443"}}
	raw := errors.New("dial tcp 1.2.3.4:7443: connect: connection refused")
	if got := a.describeDialError(raw); got != raw.Error() {
		t.Fatalf("remote dial error rewritten: %q", got)
	}
}
