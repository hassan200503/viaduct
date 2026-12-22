// Package enroll implements the Node Wizard's enrollment service: single-use
// wizard tokens, per-node credentials (agent token + mTLS leaf certificate),
// and a persistent token/node store. The relay mounts the wizard HTTP routes
// on its health listener; the CLI mints wizard links with `viaduct enroll`.
package enroll

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/hassan200503/viaduct/internal/audit"
	"github.com/hassan200503/viaduct/internal/auth"
	"github.com/hassan200503/viaduct/internal/certgen"
	"github.com/hassan200503/viaduct/internal/secure"
)

// DefaultCertValidity is the lifetime of an enrolled node certificate when no
// shorter or longer value is configured. Nodes renew before this expires.
const DefaultCertValidity = 30 * 24 * time.Hour

// RetryWindow is how long a used token keeps returning the SAME node config.
// It makes the one-click install resilient: if the friend's phone loses
// connectivity mid-install, re-tapping the link within the window re-issues
// the identical credentials instead of failing. Var so tests can shrink it.
var RetryWindow = 10 * time.Minute

// ErrUnknownToken is returned for tokens that do not exist (or were revoked).
var ErrUnknownToken = errors.New("enroll: unknown token")

// ErrTokenUsed is returned when a token was consumed and its retry window
// has passed.
var ErrTokenUsed = errors.New("enroll: token already used")

// ErrTooManyNodes is returned when minting or enrolling beyond max_nodes.
var ErrTooManyNodes = errors.New("enroll: node limit reached")

// ErrExhausted is returned when a shared multi-use link has no enrollments
// left.
var ErrExhausted = errors.New("enroll: link exhausted")

// tokenState is one wizard token and, once used, the node it minted.
// Single-use tokens (MaxUses==0) bind exactly one node and keep re-issuing
// its config during the retry window. Shared tokens (MaxUses>0) mint a fresh
// node per enrollment until Uses reaches MaxUses — one link, many devices.
// Every node minted by a shared link is persisted in Nodes so the relay can
// authenticate it and the owner can revoke it individually.
type tokenState struct {
	Token     string      `json:"token"`
	CreatedAt time.Time   `json:"created_at"`
	UsedAt    *time.Time  `json:"used_at,omitempty"`
	Revoked   bool        `json:"revoked,omitempty"`
	Node      *NodeInfo   `json:"node,omitempty"`
	MaxUses   int         `json:"max_uses,omitempty"`
	Uses      int         `json:"uses,omitempty"`
	Nodes     []*NodeInfo `json:"nodes,omitempty"`
}

// NodeInfo is the persistent identity of an enrolled node.
type NodeInfo struct {
	ID        string    `json:"id"` // node-1, node-2, ...
	Token     string    `json:"token"`
	CreatedAt time.Time `json:"created_at"`
	// KeyEpoch is the node's end-to-end key rotation epoch. Zero and one
	// mean the original derivation; each rotation increments it.
	KeyEpoch int `json:"key_epoch,omitempty"`
}

func nodeKeyEpoch(n *NodeInfo) int {
	if n == nil || n.KeyEpoch < 1 {
		return 1
	}
	return n.KeyEpoch
}

func nodeKeyID(n *NodeInfo) string {
	return secure.NodeKeyID(n.ID, nodeKeyEpoch(n))
}

// KeyBundle carries a node's current end-to-end key id and derived key from
// the node-key endpoint. It never contains the master key.
type KeyBundle struct {
	KeyID  string `json:"key_id"`
	E2EKey string `json:"e2e_key"`
	Epoch  int    `json:"epoch"`
}

// NodeConfig is what /enroll returns to a node installer. It is the complete
// agent-side credential set: enough to dial the relay, authenticate, and
// speak the end-to-end protocol.
type NodeConfig struct {
	NodeID     string `json:"node_id"`
	Relay      string `json:"relay"`
	ServerName string `json:"server_name"`
	// ZrokShare names a zrok private share the node consumes with
	// `zrok2 access private <share>` (account-free) to reach the relay.
	// Dial is the local address the access forwards to (e.g.
	// 127.0.0.1:17445); when set, the agent dials Dial instead of Relay.
	ZrokShare string `json:"zrok_share,omitempty"`
	Dial      string `json:"dial,omitempty"`
	// PingURL is the public wizard base: when the data path is down the
	// agent reports diagnostics to <ping_url>/node-ping so the relay's
	// dashboard can tell a dark device from one that is trying and failing.
	PingURL string `json:"ping_url,omitempty"`
	// RelayCandidates are alternate relay addresses the agent tries when the
	// primary (zrok access) leg fails. The relay fills these with its private
	// LAN addresses at enrollment time, so a phone node on the same Wi-Fi can
	// keep the home PC online even when the public path is down.
	RelayCandidates []string `json:"relay_candidates,omitempty"`
	CA              string   `json:"ca"`
	Cert            string   `json:"cert"`
	Key             string   `json:"key"`
	Token           string   `json:"token"`
	E2EKey          string   `json:"e2e_key"`
	// KeyID marks a node that received its own derived end-to-end key.
	KeyID     string `json:"key_id,omitempty"`
	Heartbeat int    `json:"heartbeat_seconds,omitempty"`
}

type store struct {
	Tokens   []tokenState `json:"tokens"`
	NextNode int          `json:"next_node"`
}

// Service is the enrollment engine. Safe for concurrent use.
type Service struct {
	mu    sync.Mutex
	cfg   EnrollOptions
	state store
	ca    *certgen.CA
	// lastLoad tracks the state file's mtime at last read/write so the
	// service picks up tokens minted by a separate CLI process.
	lastLoad time.Time
	haveStat bool
}

// EnrollOptions carries everything the service needs from the relay config.
type EnrollOptions struct {
	BaseURL    string
	RelayAddr  string
	ZrokShare  string
	ZrokDial   string
	ZrokToken  string
	ServerName string
	CACertPath string
	CAKeyPath  string
	E2EKey     string
	StateFile  string
	MaxNodes   int
	// Audit is the optional security audit logger. Nil discards events.
	Audit *audit.Logger
	// RelayCandidates are operator-supplied alternates for enrolled nodes;
	// private LAN addresses of the relay host are appended automatically.
	RelayCandidates []string
	Heartbeat       int
	// CertValidity is the lifetime of node leaf certificates. Zero uses
	// DefaultCertValidity.
	CertValidity time.Duration
}

// New loads (or creates) the persistent store and prepares the service.
// The CA is loaded lazily on first enrollment so a relay can start (and serve
// already-enrolled nodes) even while the CA key file is temporarily absent.
func New(opts EnrollOptions) (*Service, error) {
	if opts.MaxNodes <= 0 {
		opts.MaxNodes = 16
	}
	s := &Service{cfg: opts, state: store{NextNode: 1}}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Service) load() error {
	data, err := os.ReadFile(s.cfg.StateFile)
	if errors.Is(err, os.ErrNotExist) {
		s.lastLoad, s.haveStat = time.Time{}, false
		return nil // fresh store
	}
	if err != nil {
		return fmt.Errorf("enroll: read state: %w", err)
	}
	// Decode into a FRESH store and assign: json.Unmarshal merges into the
	// target, so fields absent from the file (omitempty drops emptied slices,
	// e.g. a node spliced by a revoke in another process) would otherwise
	// keep their stale in-process values and resurrect deleted nodes.
	var fresh store
	if err := json.Unmarshal(data, &fresh); err != nil {
		return fmt.Errorf("enroll: parse state %s: %w", s.cfg.StateFile, err)
	}
	if fresh.NextNode < 1 {
		fresh.NextNode = 1
	}
	s.state = fresh
	if st, err := os.Stat(s.cfg.StateFile); err == nil {
		s.lastLoad, s.haveStat = st.ModTime(), true
	}
	return nil
}

// reloadIfNeeded re-reads the store when another process (the enroll CLI)
// modified it. All public methods call this first.
func (s *Service) reloadIfNeeded() {
	st, err := os.Stat(s.cfg.StateFile)
	if err != nil {
		return
	}
	if !s.haveStat || st.ModTime().After(s.lastLoad) {
		_ = s.load()
	}
}

// Valid reports whether a wizard token exists and is not revoked, without
// consuming a use. The install-diagnostics endpoint uses it to accept
// reports only from devices that hold a real link.
func (s *Service) Valid(token string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reloadIfNeeded()
	for i := range s.state.Tokens {
		if s.state.Tokens[i].Token == token {
			return !s.state.Tokens[i].Revoked
		}
	}
	return false
}

func (s *Service) logAudit(ev audit.Event) {
	if s.cfg.Audit != nil {
		s.cfg.Audit.Log(ev)
	}
}

func (s *Service) save() error {
	if err := os.MkdirAll(filepath.Dir(s.cfg.StateFile), 0o700); err != nil {
		return fmt.Errorf("enroll: create state dir: %w", err)
	}
	data, err := json.MarshalIndent(&s.state, "", "  ")
	if err != nil {
		return fmt.Errorf("enroll: encode state: %w", err)
	}
	if err := certgen.WriteFile(s.cfg.StateFile, data, 0o600); err != nil {
		return fmt.Errorf("enroll: write state: %w", err)
	}
	if st, err := os.Stat(s.cfg.StateFile); err == nil {
		s.lastLoad, s.haveStat = st.ModTime(), true
	}
	return nil
}

func (s *Service) loadCA() error {
	if s.ca != nil {
		return nil
	}
	ca, err := certgen.LoadCA(s.cfg.CACertPath, s.cfg.CAKeyPath)
	if err != nil {
		return err
	}
	s.ca = ca
	return nil
}

func randomToken() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// Mint creates n fresh single-use wizard tokens and returns their URLs'
// token parts. Tokens persist immediately.
func (s *Service) Mint(n int) ([]string, error) {
	return s.mint(n, 0)
}

// MintShared creates n shared multi-use wizard links; each link enrolls up
// to maxUses distinct devices (each device becomes its own node with its own
// credentials) until the uses are exhausted or the link is revoked.
func (s *Service) MintShared(maxUses, n int) ([]string, error) {
	if maxUses < 1 {
		maxUses = 1
	}
	return s.mint(n, maxUses)
}

func (s *Service) mint(n, maxUses int) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reloadIfNeeded()
	for range n {
		tok, err := randomToken()
		if err != nil {
			return nil, fmt.Errorf("enroll: mint: %w", err)
		}
		s.state.Tokens = append(s.state.Tokens, tokenState{
			Token: tok, CreatedAt: time.Now().UTC(), MaxUses: maxUses,
		})
	}
	if err := s.save(); err != nil {
		return nil, err
	}
	out := make([]string, 0, n)
	for _, t := range s.state.Tokens[len(s.state.Tokens)-n:] {
		out = append(out, t.Token)
	}
	s.logAudit(audit.Event{
		Event: "enroll.minted", Outcome: "success",
		Detail: fmt.Sprintf("count=%d shared=%t max_uses=%d", n, maxUses > 0, maxUses),
	})
	return out, nil
}

// RotateNode advances a node's end-to-end key epoch. The node's derived key
// and key id change (for example node-2 becomes node-2@2). During the overlap
// window the relay accepts both the previous and the new key id, so a node
// that has not fetched its new key yet keeps working until it reconnects.
// The caller's node id is unchanged.
func (s *Service) RotateNode(nodeID string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reloadIfNeeded()
	node := s.findNodeLocked(nodeID)
	if node == nil {
		s.logAudit(audit.Event{Event: "enroll.node_rotated", Outcome: "denied", Node: nodeID, Detail: "unknown node"})
		return "", ErrUnknownToken
	}
	old := node.KeyEpoch
	node.KeyEpoch = nodeKeyEpoch(node) + 1
	if err := s.save(); err != nil {
		node.KeyEpoch = old
		return "", err
	}
	keyID := nodeKeyID(node)
	s.logAudit(audit.Event{Event: "enroll.node_rotated", Outcome: "success", Node: nodeID, Detail: "key_id=" + keyID})
	return keyID, nil
}

// NodeKey returns the node's current end-to-end key id and derived key after
// verifying the per-node token in constant time. It never returns the master.
func (s *Service) NodeKey(nodeID, token string) (*KeyBundle, error) {
	if nodeID == "" || token == "" {
		s.logAudit(audit.Event{Event: "enroll.key_denied", Outcome: "denied", Detail: "missing node or token"})
		return nil, ErrUnknownToken
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reloadIfNeeded()
	node := s.findNodeLocked(nodeID)
	if node == nil || subtle.ConstantTimeCompare([]byte(node.Token), []byte(token)) != 1 {
		s.logAudit(audit.Event{Event: "enroll.key_denied", Outcome: "denied", Node: nodeID, Detail: "unknown node or bad token"})
		return nil, ErrUnknownToken
	}
	master, err := auth.DecodeEnvelope(s.cfg.E2EKey, 32)
	if err != nil {
		return nil, fmt.Errorf("enroll: master e2e key: %w", err)
	}
	epoch := nodeKeyEpoch(node)
	key, err := secure.DeriveNodeKeyEpoch(master, node.ID, epoch)
	if err != nil {
		return nil, fmt.Errorf("enroll: node e2e key: %w", err)
	}
	return &KeyBundle{KeyID: nodeKeyID(node), E2EKey: auth.Encode(key), Epoch: epoch}, nil
}

// KeyIDAllowed reports whether keyID is valid for an enrolled, non-revoked
// node. Both the current epoch and the immediately previous epoch are allowed
// so a rotation has an overlap window. Unknown nodes and ids are rejected.
func (s *Service) KeyIDAllowed(nodeID, keyID string) bool {
	id, epoch, err := secure.ParseNodeKeyID(keyID)
	if err != nil || id != nodeID {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reloadIfNeeded()
	node := s.findNodeLocked(nodeID)
	if node == nil {
		return false
	}
	cur := nodeKeyEpoch(node)
	if epoch == cur {
		return true
	}
	return cur > 1 && epoch == cur-1
}

// Revoke makes a token unusable (by exact token or by node id). Revoking a
// shared link's token kills the link and every node it minted; revoking a
// node id from a shared link removes just that node and keeps the link alive.
func (s *Service) Revoke(idOrToken string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reloadIfNeeded()
	found := false
	for i := range s.state.Tokens {
		t := &s.state.Tokens[i]
		if t.Token == idOrToken {
			t.Revoked = true
			found = true
			continue
		}
		if t.Node != nil && t.Node.ID == idOrToken {
			t.Revoked = true
			found = true
			continue
		}
		// Shared link: cutting one node must not cut the link.
		for j := range t.Nodes {
			if t.Nodes[j].ID == idOrToken {
				t.Nodes = append(t.Nodes[:j], t.Nodes[j+1:]...)
				found = true
				break
			}
		}
	}
	if !found {
		s.logAudit(audit.Event{Event: "enroll.revoked", Outcome: "denied", Detail: "no matching token or node"})
		return false, nil
	}
	if err := s.save(); err != nil {
		return false, err
	}
	ev := audit.Event{Event: "enroll.revoked", Outcome: "success"}
	if strings.HasPrefix(idOrToken, "node-") {
		ev.Node = idOrToken
	} else {
		ev.Detail = "wizard token"
	}
	s.logAudit(ev)
	return true, nil
}

// Entry describes one token for listing.
type Entry struct {
	Token     string     `json:"token"`
	CreatedAt time.Time  `json:"created_at"`
	UsedAt    *time.Time `json:"used_at,omitempty"`
	Revoked   bool       `json:"revoked,omitempty"`
	NodeID    string     `json:"node_id,omitempty"`
	MaxUses   int        `json:"max_uses,omitempty"`
	Uses      int        `json:"uses,omitempty"`
}

// List returns every token with its state. A shared link emits one row for
// the link itself plus one row per enrolled device (Token empty on the
// device rows), so every enrolled device is individually visible to the
// dashboard's node registry and the public queue page.
func (s *Service) List() []Entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reloadIfNeeded()
	out := make([]Entry, 0, len(s.state.Tokens))
	for _, t := range s.state.Tokens {
		e := Entry{
			Token: t.Token, CreatedAt: t.CreatedAt,
			UsedAt: t.UsedAt, Revoked: t.Revoked,
			MaxUses: t.MaxUses, Uses: t.Uses,
		}
		// A revoked token's node is dead: keep the row (the CLI shows
		// "revoked") but drop the node id so no consumer treats the device
		// as an enrolled, offline node.
		if t.Node != nil && !t.Revoked {
			e.NodeID = t.Node.ID
		}
		out = append(out, e)
		if len(t.Nodes) > 0 && !t.Revoked {
			for _, n := range t.Nodes {
				created := n.CreatedAt
				out = append(out, Entry{
					CreatedAt: created, UsedAt: &created,
					NodeID: n.ID,
				})
			}
		}
	}
	return out
}

// ZrokInfo returns the private share token nodes consume and the local bind
// the access forwarder listens on. Empty share means the zrok leg is off.
func (s *Service) ZrokInfo() (share, dial, ztoken string) {
	return s.cfg.ZrokShare, s.cfg.ZrokDial, s.cfg.ZrokToken
}

// Enroll exchanges a wizard token for a node's complete credential set.
// Single-use tokens bind one node with an idempotent retry window (see
// RetryWindow); shared multi-use tokens mint a fresh node per call until
// their uses run out.
func (s *Service) Enroll(token string) (cfg *NodeConfig, err error) {
	defer func() {
		if err != nil {
			detail := "enrollment denied"
			switch {
			case errors.Is(err, ErrUnknownToken):
				detail = "unknown or revoked token"
			case errors.Is(err, ErrTokenUsed):
				detail = "token already used"
			case errors.Is(err, ErrExhausted):
				detail = "link exhausted"
			case errors.Is(err, ErrTooManyNodes):
				detail = "node limit reached"
			}
			s.logAudit(audit.Event{Event: "enroll.denied", Outcome: "denied", Detail: detail})
			return
		}
		if cfg != nil {
			s.logAudit(audit.Event{Event: "enroll.node_enrolled", Outcome: "success", Node: cfg.NodeID})
		}
	}()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reloadIfNeeded()
	idx := -1
	for i := range s.state.Tokens {
		if s.state.Tokens[i].Token == token {
			idx = i
			break
		}
	}
	if idx < 0 {
		return nil, ErrUnknownToken
	}
	t := &s.state.Tokens[idx]
	if t.Revoked {
		return nil, ErrUnknownToken
	}
	if t.MaxUses > 0 {
		// Shared link: every call enrolls one distinct device.
		if t.Uses >= t.MaxUses {
			return nil, ErrExhausted
		}
		if s.state.NextNode-1 >= s.cfg.MaxNodes {
			return nil, ErrTooManyNodes
		}
		node, err := s.createNodeLocked()
		if err != nil {
			return nil, err
		}
		t.Uses++
		t.Nodes = append(t.Nodes, node)
		if err := s.save(); err != nil {
			t.Uses--
			t.Nodes = t.Nodes[:len(t.Nodes)-1]
			return nil, err
		}
		return s.buildNodeConfig(node)
	}
	if t.Node != nil {
		if time.Since(*t.UsedAt) <= RetryWindow {
			cfg, err := s.buildNodeConfig(t.Node)
			if err != nil {
				return nil, err
			}
			return cfg, nil
		}
		return nil, ErrTokenUsed
	}
	// Capacity: the node counter is the real limit.
	if s.state.NextNode-1 >= s.cfg.MaxNodes {
		return nil, ErrTooManyNodes
	}
	node, err := s.createNodeLocked()
	if err != nil {
		return nil, err
	}
	t.UsedAt = &node.CreatedAt
	t.Node = node
	if err := s.save(); err != nil {
		t.UsedAt = nil
		t.Node = nil
		return nil, err
	}
	return s.buildNodeConfig(node)
}

// createNodeLocked allocates the next node identity and its certificate.
// Caller holds s.mu and has already checked MaxNodes capacity.
func (s *Service) createNodeLocked() (*NodeInfo, error) {
	if err := s.loadCA(); err != nil {
		return nil, fmt.Errorf("enroll: load CA: %w", err)
	}
	nodeToken, err := newNodeToken()
	if err != nil {
		return nil, fmt.Errorf("enroll: node token: %w", err)
	}
	node := &NodeInfo{
		ID:        fmt.Sprintf("node-%d", s.state.NextNode),
		Token:     nodeToken,
		CreatedAt: time.Now().UTC(),
	}
	s.state.NextNode++
	return node, nil
}

// LookupNodeTokenBytes resolves decoded node-token bytes (as held by the
// relay after auth.DecodeEnvelope) to its node id. Returns ok=false for
// unknown or revoked tokens.
func (s *Service) LookupNodeTokenBytes(token []byte) (string, bool) {
	return s.LookupNodeToken(base64.RawURLEncoding.EncodeToString(token))
}

// NodeToken is a node's identity paired with its decoded token bytes, used
// by the relay to determine which node a proof belongs to.
type NodeToken struct {
	NodeID string
	Token  []byte
}

// BaseURL returns the public wizard base URL recorded at construction
// time. The self-update manifest publishes it so already-deployed nodes
// can learn where to report reachability diagnostics.
func (s *Service) BaseURL() string {
	return s.cfg.BaseURL
}

// NodeTokens returns decoded per-node tokens for every enrolled, non-revoked
// node (single-use tokens and every node of shared links). Bounded by
// MaxNodes, so relay-side verification stays O(nodes).
func (s *Service) NodeTokens() []NodeToken {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reloadIfNeeded()
	out := make([]NodeToken, 0, len(s.state.Tokens))
	for i := range s.state.Tokens {
		t := &s.state.Tokens[i]
		if t.Revoked {
			continue
		}
		if t.Node != nil {
			if b, err := base64.RawURLEncoding.DecodeString(t.Node.Token); err == nil {
				out = append(out, NodeToken{NodeID: t.Node.ID, Token: b})
			}
		}
		for _, n := range t.Nodes {
			if b, err := base64.RawURLEncoding.DecodeString(n.Token); err == nil {
				out = append(out, NodeToken{NodeID: n.ID, Token: b})
			}
		}
	}
	return out
}

// LookupNodeToken resolves an agent token to its node id for relay-side
// authentication. Returns ok=false for unknown tokens.
func (s *Service) LookupNodeToken(tokenB64 string) (nodeID string, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reloadIfNeeded()
	for i := range s.state.Tokens {
		t := &s.state.Tokens[i]
		if t.Revoked {
			continue
		}
		if t.Node != nil && t.Node.Token == tokenB64 {
			return t.Node.ID, true
		}
		for _, n := range t.Nodes {
			if n.Token == tokenB64 {
				return n.ID, true
			}
		}
	}
	return "", false
}

// CertBundle is the certificate material returned by Renew. It carries no
// wizard or e2e secrets, only a fresh client certificate signed by the
// enrollment CA.
type CertBundle struct {
	Cert     string    `json:"cert"`
	Key      string    `json:"key"`
	CA       string    `json:"ca"`
	NotAfter time.Time `json:"not_after"`
}

// Renew issues a fresh short-lived leaf certificate for an existing enrolled
// node. The node authenticates with its per-node token, so a compromised
// node cannot renew another node's certificate. The node store is unchanged.
func (s *Service) Renew(nodeID, token string) (*CertBundle, error) {
	if nodeID == "" || token == "" {
		s.logAudit(audit.Event{Event: "enroll.renew_denied", Outcome: "denied", Detail: "missing node or token"})
		return nil, ErrUnknownToken
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reloadIfNeeded()
	node := s.findNodeLocked(nodeID)
	if node == nil || subtle.ConstantTimeCompare([]byte(node.Token), []byte(token)) != 1 {
		s.logAudit(audit.Event{Event: "enroll.renew_denied", Outcome: "denied", Node: nodeID, Detail: "unknown node or bad token"})
		return nil, ErrUnknownToken
	}
	bundle, err := s.issueCertLocked()
	if err != nil {
		s.logAudit(audit.Event{Event: "enroll.renew_denied", Outcome: "denied", Node: nodeID, Detail: "certificate issue failed"})
		return nil, err
	}
	s.logAudit(audit.Event{Event: "enroll.cert_renewed", Outcome: "success", Node: nodeID})
	return bundle, nil
}

// findNodeLocked resolves a node id to its enrolled record, ignoring revoked
// tokens and links. Caller holds s.mu.
func (s *Service) findNodeLocked(nodeID string) *NodeInfo {
	for i := range s.state.Tokens {
		t := &s.state.Tokens[i]
		if t.Revoked {
			continue
		}
		if t.Node != nil && t.Node.ID == nodeID {
			return t.Node
		}
		for _, n := range t.Nodes {
			if n.ID == nodeID {
				return n
			}
		}
	}
	return nil
}

func (s *Service) certValidity() time.Duration {
	if s.cfg.CertValidity > 0 {
		return s.cfg.CertValidity
	}
	return DefaultCertValidity
}

func (s *Service) issueCertLocked() (*CertBundle, error) {
	if err := s.loadCA(); err != nil {
		return nil, fmt.Errorf("enroll: load CA: %w", err)
	}
	leaf, err := s.ca.NewLeaf(certgen.LeafOptions{CommonName: "agent", Validity: s.certValidity()})
	if err != nil {
		return nil, fmt.Errorf("enroll: leaf cert: %w", err)
	}
	return &CertBundle{
		Cert:     string(leaf.CertPEM),
		Key:      string(leaf.KeyPEM),
		CA:       string(s.ca.TrustBundlePEM()),
		NotAfter: leaf.Cert.NotAfter,
	}, nil
}

// buildNodeConfig re-issues the node's credential set during the retry
// window. Node tokens are persisted; leaf private keys are never stored
// server-side, so a retry re-mints the leaf. That is safe: the relay accepts
// any CA-signed certificate with CN=agent, and the node token (which the
// relay DOES persist) is what authenticates the node.
func (s *Service) buildNodeConfig(node *NodeInfo) (*NodeConfig, error) {
	bundle, err := s.issueCertLocked()
	if err != nil {
		return nil, err
	}
	master, err := auth.DecodeEnvelope(s.cfg.E2EKey, 32)
	if err != nil {
		return nil, fmt.Errorf("enroll: master e2e key: %w", err)
	}
	epoch := nodeKeyEpoch(node)
	nodeKey, err := secure.DeriveNodeKeyEpoch(master, node.ID, epoch)
	if err != nil {
		return nil, fmt.Errorf("enroll: node e2e key: %w", err)
	}
	return &NodeConfig{
		NodeID:          node.ID,
		Relay:           s.cfg.RelayAddr,
		ZrokShare:       s.cfg.ZrokShare,
		Dial:            s.cfg.ZrokDial,
		ServerName:      s.cfg.ServerName,
		RelayCandidates: s.relayCandidates(),
		CA:              bundle.CA,
		Cert:            bundle.Cert,
		Key:             bundle.Key,
		Token:           node.Token,
		E2EKey:          auth.Encode(nodeKey),
		KeyID:           nodeKeyID(node),
		Heartbeat:       s.cfg.Heartbeat,
	}, nil
}

// relayCandidates returns the operator-supplied alternates followed by the
// relay host's private LAN addresses on the relay's data port. Nodes on the
// same network can then reach the relay even when the public path (zrok) is
// down. Addresses are advisory: unreachable candidates only cost one short
// dial attempt each.
func (s *Service) relayCandidates() []string {
	seen := make(map[string]bool)
	var out []string
	add := func(addr string) {
		addr = strings.TrimSpace(addr)
		if addr == "" || seen[addr] {
			return
		}
		seen[addr] = true
		out = append(out, addr)
	}
	for _, addr := range s.cfg.RelayCandidates {
		add(addr)
	}
	_, port, err := net.SplitHostPort(s.cfg.RelayAddr)
	if err != nil {
		return out
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return out
	}
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		// IPv4 only: a dead candidate costs one 6s dial on every reconnect,
		// and a typical dual-stack LAN already has a usable IPv4 address.
		if !ok || ipn.IP.To4() == nil || ipn.IP.IsLoopback() || !ipn.IP.IsPrivate() {
			continue
		}
		add(net.JoinHostPort(ipn.IP.String(), port))
		if len(out) >= 8 {
			break
		}
	}
	return out
}

func newNodeToken() (string, error) {
	b := make([]byte, auth.TokenLen)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
