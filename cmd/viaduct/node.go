// Node Wizard CLI: node-init writes an enrolled node's agent configuration
// from the /enroll payload; enroll mints, lists and revokes wizard links.
package main

import (
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/hassan200503/viaduct/internal/audit"
	"github.com/hassan200503/viaduct/internal/config"
	"github.com/hassan200503/viaduct/internal/enroll"
)

// nodePayload is the /enroll response.
type nodePayload struct {
	NodeID          string   `json:"node_id"`
	Relay           string   `json:"relay"`
	ServerName      string   `json:"server_name"`
	ZrokShare       string   `json:"zrok_share,omitempty"`
	Dial            string   `json:"dial,omitempty"`
	PingURL         string   `json:"ping_url,omitempty"`
	RelayCandidates []string `json:"relay_candidates,omitempty"`
	CA              string   `json:"ca"`
	Cert            string   `json:"cert"`
	Key             string   `json:"key"`
	Token           string   `json:"token"`
	E2EKey          string   `json:"e2e_key"`
	KeyID           string   `json:"key_id,omitempty"`
}

func runNodeInit(args []string) int {
	fs := flag.NewFlagSet("node-init", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	cfgPath := fs.String("config", "", "path to the node.json returned by /enroll (required)")
	dir := fs.String("dir", ".", "directory to write the node material into")
	stats := fs.String("stats", "127.0.0.1:18082", "agent stats listen address")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *cfgPath == "" {
		fmt.Fprintln(os.Stderr, "viaduct node-init: -config is required")
		return 2
	}
	data, err := os.ReadFile(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "viaduct node-init: %v\n", err)
		return 1
	}
	var np nodePayload
	if err := json.Unmarshal(data, &np); err != nil || np.NodeID == "" || np.Relay == "" {
		fmt.Fprintln(os.Stderr, "viaduct node-init: not a node enrollment payload")
		return 1
	}
	for _, pemName := range []string{np.CA, np.Cert, np.Key} {
		if !pemHasBlock(pemName) {
			fmt.Fprintln(os.Stderr, "viaduct node-init: enrollment payload has incomplete certificate material")
			return 1
		}
	}
	if err := os.MkdirAll(*dir, 0o700); err != nil {
		fmt.Fprintf(os.Stderr, "viaduct node-init: %v\n", err)
		return 1
	}
	caPath := filepath.Join(*dir, "ca.pem")
	certPath := filepath.Join(*dir, "agent.pem")
	keyPath := filepath.Join(*dir, "agent-key.pem")
	// Embed ABSOLUTE paths: the strict loader resolves relative TLS paths
	// against the config file's directory, which would double the node dir.
	caAbs, err := filepath.Abs(caPath)
	if err != nil {
		return failNodeInit(err)
	}
	certAbs, err := filepath.Abs(certPath)
	if err != nil {
		return failNodeInit(err)
	}
	keyAbs, err := filepath.Abs(keyPath)
	if err != nil {
		return failNodeInit(err)
	}
	dirAbs, err := filepath.Abs(*dir)
	if err != nil {
		return failNodeInit(err)
	}
	if err := writeSecret(caPath, []byte(np.CA)); err != nil {
		return failNodeInit(err)
	}
	if err := writeSecret(certPath, []byte(np.Cert)); err != nil {
		return failNodeInit(err)
	}
	if err := writeSecret(keyPath, []byte(np.Key)); err != nil {
		return failNodeInit(err)
	}
	// When a zrok access leg is configured, the agent dials the LOCAL zrok
	// access forwarder instead of the (unreachable) relay address.
	agentRelay := np.Relay
	if np.Dial != "" {
		agentRelay = np.Dial
	}
	candidates, err := json.Marshal(np.RelayCandidates)
	if err != nil {
		return failNodeInit(err)
	}
	if len(candidates) == 0 || string(candidates) == "null" {
		candidates = []byte("[]")
	}
	agentJSON := fmt.Sprintf(`{
  "role": "agent",
  "relay": %q,
  "server_name": %q,
  "node_id": %q,
  "tls": {"ca": %q, "cert": %q, "key": %q},
  "token": %q,
  "e2e_key": %q,
  "key_id": %q,
  "relay_candidates": %s,
  "stats_listen": %q,
  "ping_url": %q,
  "log_level": "info"
}`,
		agentRelay, np.ServerName, np.NodeID, caAbs, certAbs, keyAbs, np.Token, np.E2EKey, np.KeyID,
		candidates, *stats, np.PingURL)
	agentPath := filepath.Join(*dir, "agent.json")
	if err := writeSecret(agentPath, []byte(agentJSON)); err != nil {
		return failNodeInit(err)
	}
	// Verify through the real strict loader: a node must never come up on a
	// config the production binary would reject.
	if _, err := config.LoadAgent(agentPath); err != nil {
		fmt.Fprintf(os.Stderr, "viaduct node-init: generated config rejected: %v\n", err)
		return 1
	}
	if err := os.WriteFile(filepath.Join(*dir, "node-id.txt"), []byte(np.NodeID), 0o600); err != nil {
		return failNodeInit(err)
	}
	fmt.Printf("NODE %s configured in %s\n", np.NodeID, dirAbs)
	fmt.Println("next: ./viaduct agent -config agent.json")
	return 0
}

func pemHasBlock(s string) bool {
	b, _ := pem.Decode([]byte(s))
	return b != nil
}

func writeSecret(path string, data []byte) error {
	return os.WriteFile(path, data, 0o600)
}

func failNodeInit(err error) int {
	fmt.Fprintf(os.Stderr, "viaduct node-init: %v\n", err)
	return 1
}

func runEnroll(args []string) int {
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	cfgPath := fs.String("config", "", "path to relay.json with an enroll section (required)")
	n := fs.Int("n", 1, "number of wizard links to mint")
	shared := fs.Bool("shared", false, "mint shared multi-use links (one link, many devices)")
	uses := fs.Int("uses", 25, "devices per shared link (with -shared)")
	list := fs.Bool("list", false, "list tokens and nodes")
	revoke := fs.String("revoke", "", "revoke a token or node id")
	rotate := fs.String("rotate-node", "", "advance a node's end-to-end key epoch (old epoch stays accepted until the next rotation)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *cfgPath == "" {
		fmt.Fprintln(os.Stderr, "viaduct enroll: -config is required")
		return 2
	}
	cfg, err := config.LoadRelay(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "viaduct enroll: %v\n", err)
		return 1
	}
	if cfg.Enroll == nil {
		fmt.Fprintln(os.Stderr, "viaduct enroll: relay.json has no enroll section")
		return 1
	}
	var auditLog *audit.Logger
	if cfg.AuditLog != "" {
		auditLog, err = audit.Open(cfg.AuditLog)
		if err != nil {
			fmt.Fprintf(os.Stderr, "viaduct enroll: %v\n", err)
			return 1
		}
		defer auditLog.Close()
	}
	svc, err := enroll.New(enroll.EnrollOptions{
		Audit:      auditLog,
		BaseURL:    cfg.Enroll.BaseURL,
		RelayAddr:  cfg.Enroll.RelayAddr,
		ServerName: cfg.Enroll.ServerName,
		CACertPath: cfg.Enroll.CACert,
		CAKeyPath:  cfg.Enroll.CAKey,
		E2EKey:     cfg.Enroll.E2EKey,
		StateFile:  cfg.Enroll.StateFile,
		MaxNodes:   cfg.Enroll.MaxNodes,
		ZrokShare:  cfg.Enroll.ZrokShare,
		ZrokDial:   cfg.Enroll.ZrokDial,
		ZrokToken:  cfg.Enroll.ZrokToken,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "viaduct enroll: %v\n", err)
		return 1
	}
	switch {
	case *list:
		for _, e := range svc.List() {
			status := "unused"
			switch {
			case e.Revoked:
				status = "revoked"
			case e.MaxUses > 0:
				status = fmt.Sprintf("shared %d/%d devices", e.Uses, e.MaxUses)
			case e.NodeID != "":
				status = "used by " + e.NodeID
			}
			fmt.Printf("%s  %s  %s\n", e.Token, e.CreatedAt.Format("2006-01-02"), status)
		}
		return 0
	case *revoke != "":
		ok, err := svc.Revoke(*revoke)
		if err != nil {
			fmt.Fprintf(os.Stderr, "viaduct enroll: %v\n", err)
			return 1
		}
		if !ok {
			fmt.Println("no matching token or node")
			return 1
		}
		fmt.Println("revoked:", *revoke)
		return 0
	case *rotate != "":
		keyID, err := svc.RotateNode(*rotate)
		if err != nil {
			fmt.Fprintf(os.Stderr, "viaduct enroll: %v\n", err)
			return 1
		}
		fmt.Printf("rotated %s: current key id %s (previous epoch accepted until the next rotation)\n", *rotate, keyID)
		fmt.Println("The agent picks up the new key on its next /node-key poll (within 5 minutes) and reconnects.")
		return 0
	default:
		var tokens []string
		if *shared {
			tokens, err = svc.MintShared(*uses, *n)
		} else {
			tokens, err = svc.Mint(*n)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "viaduct enroll: %v\n", err)
			return 1
		}
		if *shared {
			fmt.Printf("Viaduct SHARED wizard links (%d) — each link enrolls up to %d devices, one node each:\n\n", len(tokens), *uses)
		} else {
			fmt.Printf("Viaduct node wizard links (%d) — each works once, on any device:\n\n", len(tokens))
		}
		for _, t := range tokens {
			fmt.Printf("  %s/wizard?t=%s\n", cfg.Enroll.BaseURL, t)
		}
		fmt.Println("\nNodes queue automatically and fail over. Revoke: viaduct enroll -revoke <token-or-node-id>")
		return 0
	}
}
