package status

import (
	"encoding/json"
	"testing"
	"time"
)

func TestReadRuntime(t *testing.T) {
	rt := ReadRuntime()
	if rt.Goroutines < 1 {
		t.Errorf("goroutines = %d", rt.Goroutines)
	}
	if rt.SysBytes == 0 {
		t.Error("sys bytes should be non-zero")
	}
}

func TestRelayStatusJSONContract(t *testing.T) {
	now := time.Date(2026, 12, 9, 4, 0, 0, 0, time.UTC)
	rs := RelayStatus{
		Version:            "0.1.0",
		UptimeSeconds:      42,
		AgentConnected:     true,
		ClientConnected:    true,
		Paired:             true,
		AgentSince:         &now,
		BytesAgentToClient: 10,
		BytesClientToAgent: 20,
		Agent: &AgentStats{
			Connected:     true,
			SessionActive: true,
			BytesIn:       10,
			BytesOut:      20,
			At:            now,
		},
		GeneratedAt: now,
	}
	raw, err := json.Marshal(rs)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{
		"version", "uptime_seconds", "agent_connected", "client_connected",
		"paired", "agent_since", "bytes_agent_to_client",
		"bytes_client_to_agent", "agent", "generated_at",
	} {
		if _, ok := m[key]; !ok {
			t.Errorf("marshalled status missing key %q", key)
		}
	}
	if _, ok := m["client_since"]; ok {
		t.Error("client_since should be omitted when nil")
	}
	agent, _ := m["agent"].(map[string]any)
	if agent["active_channels"] == nil {
		t.Error("agent.active_channels should always be present")
	}

	var back RelayStatus
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if !back.Paired || back.AgentSince == nil || !back.AgentSince.Equal(now) {
		t.Fatalf("round trip mismatch: %+v", back)
	}
}
