package relay

import (
	"encoding/json"
	"io"
	"net/http"
)

// nodeRenewHandler issues a fresh short-lived node certificate. It is served
// on the health/wizard listener (public HTTPS in the wizard deployment). The
// node proves possession of its per-node enrollment token; the handler never
// returns wizard or end-to-end secrets.
func (s *Server) nodeRenewHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.enroll == nil {
		http.Error(w, "not accepted", http.StatusForbidden)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<10))
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	var p struct {
		NodeID string `json:"node_id"`
		Token  string `json:"token"`
	}
	if json.Unmarshal(body, &p) != nil || p.NodeID == "" || len(p.NodeID) > 64 || p.Token == "" {
		http.Error(w, "bad payload", http.StatusBadRequest)
		return
	}
	bundle, err := s.enroll.Renew(p.NodeID, p.Token)
	if err != nil {
		// Do not confirm whether the node exists or the token was wrong.
		http.Error(w, "not accepted", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if err := json.NewEncoder(w).Encode(bundle); err != nil {
		s.log.Debug("node renew encode failed", "node", p.NodeID, "err", err)
	}
}

// nodeKeyHandler returns the node's current end-to-end key id and derived
// key after a token check. The agent polls it to pick up an operator-driven
// key rotation. The master key is never returned.
func (s *Server) nodeKeyHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.enroll == nil {
		http.Error(w, "not accepted", http.StatusForbidden)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<10))
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	var p struct {
		NodeID string `json:"node_id"`
		Token  string `json:"token"`
	}
	if json.Unmarshal(body, &p) != nil || p.NodeID == "" || len(p.NodeID) > 64 || p.Token == "" {
		http.Error(w, "bad payload", http.StatusBadRequest)
		return
	}
	key, err := s.enroll.NodeKey(p.NodeID, p.Token)
	if err != nil {
		// Do not confirm whether the node exists or the token was wrong.
		http.Error(w, "not accepted", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if err := json.NewEncoder(w).Encode(key); err != nil {
		s.log.Debug("node key encode failed", "node", p.NodeID, "err", err)
	}
}
