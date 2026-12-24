// Package status defines the JSON status exchanged between roles and shown in
// the dashboard.
package status

import (
	"runtime"
	"time"
)

// RuntimeStats is a small, cheap process health snapshot.
type RuntimeStats struct {
	Goroutines int    `json:"goroutines"`
	HeapBytes  uint64 `json:"heap_bytes"`
	SysBytes   uint64 `json:"sys_bytes"`
}

// ReadRuntime returns the current process runtime statistics.
func ReadRuntime() RuntimeStats {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return RuntimeStats{
		Goroutines: runtime.NumGoroutine(),
		HeapBytes:  m.HeapAlloc,
		SysBytes:   m.Sys,
	}
}

// AgentStats is sent by the agent to the relay (and merged into STATUS).
type AgentStats struct {
	Connected      bool         `json:"connected"`
	SessionActive  bool         `json:"session_active"`
	ActiveChannels int          `json:"active_channels"`
	BytesIn        uint64       `json:"bytes_in"`
	BytesOut       uint64       `json:"bytes_out"`
	UptimeSeconds  int64        `json:"uptime_seconds"`
	Version        string       `json:"version"`
	Runtime        RuntimeStats `json:"runtime"`
	// EgressOK is the result of the agent's most recent direct-internet
	// probe (dialing a public target without the tunnel). Nil means the
	// agent does not probe (legacy build): the relay then never fails over
	// on egress alone.
	EgressOK        *bool      `json:"egress_ok,omitempty"`
	EgressCheckedAt *time.Time `json:"egress_checked_at,omitempty"`
	EgressError     string     `json:"egress_error,omitempty"`
	// PolicyEnforced is true when the relay requires egress policy for this
	// connection. PolicyDigest and PolicyRules describe the snapshot the agent
	// currently holds; the relay compares the digest to detect stale agents.
	PolicyEnforced bool      `json:"policy_enforced,omitempty"`
	PolicyDigest   string    `json:"policy_digest,omitempty"`
	PolicyRules    int       `json:"policy_rules,omitempty"`
	PolicyAllows   uint64    `json:"policy_allows,omitempty"`
	PolicyDenies   uint64    `json:"policy_denies,omitempty"`
	At             time.Time `json:"at"`
}

// PolicyStatus summarises data-plane egress policy enforcement on the relay.
// A nil value in RelayStatus means no policy is configured.
type PolicyStatus struct {
	// Enforced is true when agents must evaluate the policy for each open.
	Enforced bool `json:"enforced"`
	// Digest and Rules describe the active policy held by the relay.
	Digest string `json:"digest,omitempty"`
	Rules  int    `json:"rules"`
	// AgentDigest is the snapshot digest reported by the active agent, and
	// Synced is true when it matches Digest and the agent enforces policy.
	AgentDigest string `json:"agent_digest,omitempty"`
	Synced      bool   `json:"synced"`
	// Allows and Denies count decisions reported by the active agent since
	// the relay started.
	Allows uint64 `json:"allows"`
	Denies uint64 `json:"denies"`
}

// NodeState describes one enrolled node in the relay's queue.
type NodeState struct {
	ID            string     `json:"id"`
	State         string     `json:"state"` // "active", "standby" or "offline"
	Since         *time.Time `json:"since,omitempty"`
	QueuePosition int        `json:"queue_position,omitempty"`
	// LastSeen is when this node last disconnected from the relay (nil when
	// the relay has never seen it connected). Dashboard-only diagnostics: it
	// tells an operator whether an offline device dropped recently or long
	// ago.
	LastSeen *time.Time `json:"last_seen,omitempty"`
	// Self-reported platform info (advisory, dashboard-only).
	Hostname string   `json:"hostname,omitempty"`
	OS       string   `json:"os,omitempty"`
	Arch     string   `json:"arch,omitempty"`
	Version  string   `json:"version,omitempty"`
	IPs      []string `json:"ips,omitempty"`
	// PublicIP is the node's self-reported internet-facing address and
	// Location its coarse geolocation ("City, Country") resolved relay-side
	// from that address. Both are dashboard-only identification aids: the
	// relay never sees node source addresses directly (traffic arrives via
	// the zrok share), so an empty value simply renders as "-".
	PublicIP string `json:"public_ip,omitempty"`
	Location string `json:"location,omitempty"`
	// LastAttempt/LastError carry the node's most recent reachability
	// report from the public node-ping path: when an enrolled device cannot
	// reach the data path, it says so here, letting the dashboard
	// distinguish a dark device from one that is trying and failing.
	LastAttempt *time.Time `json:"last_attempt,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
	// EgressOK/EgressCheckedAt/EgressError mirror the active or last-known
	// self-report from this node: whether its own internet works even while
	// the data path is degraded. LastStats is when the relay last heard any
	// stats from it (freshness is also used by automatic failover).
	EgressOK        *bool      `json:"egress_ok,omitempty"`
	EgressCheckedAt *time.Time `json:"egress_checked_at,omitempty"`
	EgressError     string     `json:"egress_error,omitempty"`
	LastStats       *time.Time `json:"last_stats,omitempty"`
}

// RelayStatus is the relay's view of the world. It is safe to expose on the
// relay's loopback health listener and is also sent to the client.
type RelayStatus struct {
	Version            string      `json:"version"`
	UptimeSeconds      int64       `json:"uptime_seconds"`
	AgentConnected     bool        `json:"agent_connected"`
	ClientConnected    bool        `json:"client_connected"`
	Paired             bool        `json:"paired"`
	AgentSince         *time.Time  `json:"agent_since,omitempty"`
	ClientSince        *time.Time  `json:"client_since,omitempty"`
	BytesAgentToClient uint64      `json:"bytes_agent_to_client"`
	BytesClientToAgent uint64      `json:"bytes_client_to_agent"`
	Agent              *AgentStats `json:"agent,omitempty"`
	Nodes              []NodeState `json:"nodes,omitempty"`
	// WizardBaseURL is the public base URL of the Node Wizard (from the
	// relay's enroll configuration), so the dashboard can always show the
	// current one-click link. Empty when enrollment is not configured.
	WizardBaseURL string        `json:"wizard_base_url,omitempty"`
	Policy        *PolicyStatus `json:"policy,omitempty"`
	GeneratedAt   time.Time     `json:"generated_at"`
}
