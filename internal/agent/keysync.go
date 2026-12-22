package agent

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/hassan200503/viaduct/internal/auth"
	"github.com/hassan200503/viaduct/internal/secure"
)

const keyCheckInterval = 5 * time.Minute

// nodeKey returns the node's current end-to-end key id and key material.
func (a *Agent) nodeKey() (string, []byte) {
	a.keyMu.RLock()
	defer a.keyMu.RUnlock()
	return a.keyID, append([]byte(nil), a.e2eKey...)
}

// setNodeKey replaces the node's end-to-end key id and key material.
func (a *Agent) setNodeKey(keyID string, key []byte) {
	a.keyMu.Lock()
	a.keyID = keyID
	a.e2eKey = append([]byte(nil), key...)
	a.keyMu.Unlock()
}

// keyLoop polls the relay for the node's current end-to-end key id. After an
// operator rotates a node key (viaduct enroll -rotate-node), the agent picks
// up the new id and reconnects so the relay advertises the new id to the
// client. Legacy agents and nodes without a public wizard URL skip this.
func (a *Agent) keyLoop(ctx context.Context) {
	if a.cfg.PingURL == "" || a.cfg.NodeID == "" {
		return
	}
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			changed, err := a.refreshNodeKey(ctx)
			if err != nil {
				a.log.Debug("node key refresh failed", "err", err)
			} else if changed {
				a.log.Info("node end-to-end key rotated; reconnecting")
				a.forceReconnect()
			}
			timer.Reset(keyCheckInterval)
		}
	}
}

// forceReconnect closes the current relay connection so the dial loop starts
// a fresh authenticated connection with the updated key id.
func (a *Agent) forceReconnect() {
	a.mu.Lock()
	t := a.tunnel
	a.mu.Unlock()
	if t != nil {
		t.stop()
	}
}

// refreshNodeKey fetches the current key id and derived key for this node from
// the relay and updates the agent state when they changed. It returns false
// with a nil error when the key is already current.
func (a *Agent) refreshNodeKey(ctx context.Context) (bool, error) {
	if a.cfg.PingURL == "" || a.cfg.NodeID == "" {
		return false, nil
	}
	body, err := json.Marshal(map[string]string{
		"node_id": a.cfg.NodeID,
		"token":   base64.RawURLEncoding.EncodeToString(a.token),
	})
	if err != nil {
		return false, err
	}
	reqCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost,
		strings.TrimRight(a.cfg.PingURL, "/")+"/node-key", bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("skip_zrok_interstitial", "1")
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		return false, fmt.Errorf("relay returned HTTP %d", resp.StatusCode)
	}
	var bundle struct {
		KeyID  string `json:"key_id"`
		E2EKey string `json:"e2e_key"`
		Epoch  int    `json:"epoch"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<10)).Decode(&bundle); err != nil {
		return false, fmt.Errorf("decode key response: %w", err)
	}
	nodeID, epoch, err := secure.ParseNodeKeyID(bundle.KeyID)
	if err != nil {
		return false, fmt.Errorf("relay returned an invalid key id: %w", err)
	}
	if nodeID != a.cfg.NodeID {
		return false, errors.New("relay returned a key id for another node")
	}
	if bundle.Epoch != 0 && bundle.Epoch != epoch {
		return false, errors.New("relay returned a mismatched key epoch")
	}
	key, err := auth.DecodeEnvelope(bundle.E2EKey, secure.KeyLen)
	if err != nil {
		return false, fmt.Errorf("relay returned an invalid key: %w", err)
	}
	curID, curKey := a.nodeKey()
	if curID == bundle.KeyID && bytes.Equal(curKey, key) {
		return false, nil
	}
	a.setNodeKey(bundle.KeyID, key)
	return true, nil
}
