package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hassan200503/viaduct/internal/auth"
	"github.com/hassan200503/viaduct/internal/config"
	"github.com/hassan200503/viaduct/internal/secure"
)

func TestRefreshNodeKeyPicksUpRotation(t *testing.T) {
	master := bytes.Repeat([]byte{0x33}, secure.KeyLen)
	oldKey, err := secure.DeriveNodeKey(master, "node-1")
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := secure.DeriveNodeKeyEpoch(master, "node-1", 2)
	if err != nil {
		t.Fatal(err)
	}
	token := bytes.Repeat([]byte{0x44}, auth.TokenLen)
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Path != "/node-key" || r.Method != http.MethodPost {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		var p struct {
			NodeID string `json:"node_id"`
			Token  string `json:"token"`
		}
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil || p.NodeID != "node-1" {
			http.Error(w, "bad payload", http.StatusBadRequest)
			return
		}
		if p.Token != auth.Encode(token) {
			http.Error(w, "not accepted", http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"key_id":  "node-1@2",
			"e2e_key": auth.Encode(newKey),
			"epoch":   2,
		})
	}))
	defer srv.Close()

	a := &Agent{
		cfg:    &config.AgentConfig{NodeID: "node-1", PingURL: srv.URL, KeyID: "node-1"},
		log:    slog.New(slog.NewTextHandler(io.Discard, nil)),
		token:  token,
		e2eKey: oldKey,
		keyID:  "node-1",
	}
	changed, err := a.refreshNodeKey(context.Background())
	if err != nil || !changed {
		t.Fatalf("first refresh = %v, %v; want changed, nil", changed, err)
	}
	keyID, key := a.nodeKey()
	if keyID != "node-1@2" || !bytes.Equal(key, newKey) {
		t.Fatal("agent did not switch to the rotated key")
	}
	changed, err = a.refreshNodeKey(context.Background())
	if err != nil || changed {
		t.Fatalf("second refresh = %v, %v; want unchanged, nil", changed, err)
	}
	if calls != 2 {
		t.Fatalf("endpoint calls = %d, want 2", calls)
	}

	// A server that returns another node's key or an HTTP error must not
	// change the agent key.
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery == "http" {
			http.Error(w, "not accepted", http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"key_id":  "node-2@2",
			"e2e_key": auth.Encode(newKey),
			"epoch":   2,
		})
	}))
	defer bad.Close()
	a.cfg.PingURL = bad.URL
	if _, err := a.refreshNodeKey(context.Background()); err == nil {
		t.Fatal("cross-node key response was accepted")
	}
	if id, _ := a.nodeKey(); id != "node-1@2" {
		t.Fatalf("failed refresh changed key id to %q", id)
	}
	a.cfg.PingURL = bad.URL + "?http"
	if _, err := a.refreshNodeKey(context.Background()); err == nil {
		t.Fatal("HTTP 403 did not return an error")
	}
}
