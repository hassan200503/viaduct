package proto

import (
	"encoding/json"
	"fmt"
)

// Hello opens authentication. Nonce is base64url.
type Hello struct {
	Version int    `json:"version"`
	Role    string `json:"role"`
	Nonce   string `json:"nonce"`
	// NodeID identifies an enrolled node (wizard flow). Empty for legacy
	// single-agent deployments, which keep the newest-connection-wins rule.
	NodeID string `json:"node_id,omitempty"`
	// KeyID is the enrolled node's end-to-end key id for this connection,
	// for example "node-2" or "node-2@3" after a key rotation. Empty means
	// a legacy agent, and the relay falls back to the node id.
	KeyID string `json:"key_id,omitempty"`
	// NodeInfo is the peer's self-report (hostname, platform, addresses).
	// Optional; the relay surfaces it in status for operator dashboards.
	NodeInfo *NodeInfo `json:"node_info,omitempty"`
	// Features lists protocol capabilities the peer implements, for example
	// "policy-v1". Unknown feature names are ignored.
	Features []string `json:"features,omitempty"`
}

// HasFeature reports whether features contains name.
func HasFeature(features []string, name string) bool {
	for _, f := range features {
		if f == name {
			return true
		}
	}
	return false
}

// NodeInfo is a peer's self-reported platform description. It is advisory
// data for dashboards, never used for authorization.
type NodeInfo struct {
	Hostname string   `json:"hostname,omitempty"`
	OS       string   `json:"os,omitempty"`
	Arch     string   `json:"arch,omitempty"`
	Version  string   `json:"version,omitempty"`
	IPs      []string `json:"ips,omitempty"`
	// PublicIP is the node's internet-facing address as seen by an outside
	// observer (self-reported via an IP echo service). Advisory only: the
	// relay cannot observe it directly because node traffic arrives through
	// the zrok share, so the dashboard shows it for identification, not for
	// security decisions.
	PublicIP string `json:"public_ip,omitempty"`
}

// AuthChallenge carries the relay's fresh challenge (base64url).
type AuthChallenge struct {
	Challenge string `json:"challenge"`
}

// AuthResponse carries the HMAC proof (base64url).
type AuthResponse struct {
	Proof string `json:"proof"`
}

// AuthOK confirms authentication.
type AuthOK struct {
	Version          int `json:"version"`
	HeartbeatSeconds int `json:"heartbeat_seconds"`
	// Enrolled-node queue information. Empty/zero for legacy peers.
	NodeID        string `json:"node_id,omitempty"`
	Active        bool   `json:"active,omitempty"`
	QueuePosition int    `json:"queue_position,omitempty"` // 1-based; 0 when active
	QueueLen      int    `json:"queue_len,omitempty"`
	// PolicyEnforced tells the agent that the relay enforces egress policy
	// and will push a policy snapshot before pairing. Agents without the
	// "policy-v1" feature are rejected by an enforcing relay.
	PolicyEnforced bool `json:"policy_enforced,omitempty"`
}

// AuthErr rejects authentication with a stable machine-readable code.
type AuthErr struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// PeerReady tells both peers that pairing is active. Session setup is initiated
// by the client with SessionInit. NodeID carries the active node's key id
// ("node-2", or "node-2@3" after rotation) so the client can derive the matching
// end-to-end key; empty for legacy relays and anonymous agents. The field name
// stays for compatibility with older clients.
type PeerReady struct {
	Role   string `json:"role"`
	NodeID string `json:"node_id,omitempty"`
}

// PeerLost tells a peer that the opposite role disconnected.
type PeerLost struct {
	Role string `json:"role"`
}

// SessionInit is sent by the client, unencrypted but over the authenticated
// TLS tunnel. It carries only a random session identifier and session
// parameters. The relay overwrites Subjects with the subjects authenticated
// from the client token before it forwards the frame to the agent.
type SessionInit struct {
	Version   int    `json:"version"`
	SessionID string `json:"session_id"`
	// FlowControl advertises per-channel credit flow control for this
	// session. Older peers ignore the field and never acknowledge it.
	FlowControl bool `json:"flow_control,omitempty"`
	// ByteFlowControl advertises byte-based auto-tuned flow control for this
	// session. Only active when both SessionInit and SessionAck set it; older
	// peers keep frame-based credit flow control.
	ByteFlowControl bool `json:"byte_flow_control,omitempty"`
	// KeyID requests the per-node end-to-end key id (node id, optionally
	// node-id@epoch after rotation). Older agents ignore it and use the
	// shared key; new agents require it to match their configured key_id.
	KeyID string `json:"key_id,omitempty"`
	// Subjects lists the authenticated identities for this session. A client
	// never sets this for policy; the relay fills it from the verified token.
	Subjects []string `json:"subjects,omitempty"`
}

// SessionAck is sent by the agent once a SESSION_INIT has installed the new
// end-to-end session. The client switches keys only after this acknowledgment,
// which orders stale frames from the previous pairing before the new session.
type SessionAck struct {
	Version   int    `json:"version"`
	SessionID string `json:"session_id"`
	// FlowControl is true only when the agent also supports credit flow
	// control and the client offered it in SessionInit.
	FlowControl bool `json:"flow_control,omitempty"`
	// ByteFlowControl is true only when both peers support byte-based
	// auto-tuned flow control.
	ByteFlowControl bool `json:"byte_flow_control,omitempty"`
	// KeyID echoes the per-node key the agent accepted. Empty means the
	// agent uses the shared base key (legacy build).
	KeyID string `json:"key_id,omitempty"`
}

// WindowUpdate returns per-channel send credit to the peer. It is carried
// encrypted inside the end-to-end session on the channel it credits.
// Legacy frame-based sessions use Frames; byte-flow sessions use Bytes.
type WindowUpdate struct {
	Frames int `json:"frames,omitempty"`
	Bytes  int `json:"bytes,omitempty"`
}

// OpenRequest asks the agent to dial a TCP or UDP target.
type OpenRequest struct {
	Network string `json:"network"`
	Host    string `json:"host"`
	Port    int    `json:"port"`
	// InitialWindow advertises the client's starting receive window in bytes
	// when byte-based flow control is active. Ignored in legacy mode.
	InitialWindow int `json:"initial_window,omitempty"`
}

// OpenReply reports a dial result.
type OpenReply struct {
	Code    string `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
	// InitialWindow advertises the agent's starting receive window in bytes
	// when byte-based flow control is active. Ignored in legacy mode.
	InitialWindow int `json:"initial_window,omitempty"`
}

// Control is an operator request sent by the client over its authenticated
// link. Op "switch_node" moves the active node slot to the requested standby
// (NodeID) or, when NodeID is empty, to the most recently connected standby.
type Control struct {
	Op     string `json:"op"`
	NodeID string `json:"node_id,omitempty"`
}

// ControlReply reports a Control outcome. OK false carries a stable Code.
type ControlReply struct {
	Op           string `json:"op"`
	OK           bool   `json:"ok"`
	Code         string `json:"code,omitempty"`
	Message      string `json:"message,omitempty"`
	ActiveNodeID string `json:"active_node_id,omitempty"`
	QueueLen     int    `json:"queue_len"`
	ActiveBefore string `json:"active_before,omitempty"`
}

// PolicyChunk is one relay-to-agent chunk of the enforced egress policy.
// Chunks of one snapshot share Digest (hex SHA-256 of the assembled canonical
// policy JSON) and Seq (0-based and consecutive); Last marks the final chunk.
// Data carries the raw policy JSON bytes; JSON encodes them as base64 so byte
// splits never corrupt UTF-8.
type PolicyChunk struct {
	Digest string `json:"digest"`
	Seq    int    `json:"seq"`
	Last   bool   `json:"last,omitempty"`
	Data   []byte `json:"data"`
}

// PolicyDecision reports one enforced allow or deny result from the agent to
// the relay. The relay writes it to the hash-chained audit log and counts it.
// Subjects are the authenticated session subjects from SessionInit.
type PolicyDecision struct {
	Subjects []string `json:"subjects,omitempty"`
	Host     string   `json:"host,omitempty"`
	IP       string   `json:"ip,omitempty"`
	Port     int      `json:"port"`
	Protocol string   `json:"protocol"`
	Allow    bool     `json:"allow"`
	RuleID   string   `json:"rule_id,omitempty"`
	Reason   string   `json:"reason,omitempty"`
}

// Marshal encodes a control message as JSON.
func Marshal(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		// All message types are simple structs; this is unreachable in
		// practice and must not be silently ignored by callers.
		panic(fmt.Sprintf("proto: marshal control message: %v", err))
	}
	return b
}

// Unmarshal decodes a control message, rejecting trailing garbage.
func Unmarshal(payload []byte, v any) error {
	if err := json.Unmarshal(payload, v); err != nil {
		return fmt.Errorf("proto: decode control message: %w", err)
	}
	return nil
}
