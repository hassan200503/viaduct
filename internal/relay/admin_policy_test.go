package relay

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/hassan200503/viaduct/internal/audit"
	"github.com/hassan200503/viaduct/internal/policy"
)

func TestLoadOrInitPolicyCreatesEmptyAndKeepsExisting(t *testing.T) {
	dir := t.TempDir()
	auditLog, err := audit.Open(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer auditLog.Close()
	path := filepath.Join(dir, "nested", "policy.json")

	// A missing policy file is created as an empty deny-by-default policy.
	eng, err := loadOrInitPolicy(path, auditLog)
	if err != nil {
		t.Fatalf("init missing policy: %v", err)
	}
	if snap := eng.Snapshot(); snap.Version != policy.Version || len(snap.Rules) != 0 {
		t.Fatalf("initial snapshot = %+v", snap)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("policy file was not created: %v", err)
	}
	if dec := eng.Evaluate(policy.Request{Subject: "user:a", Host: "example.com", Port: 443, Protocol: "tcp"}); dec.Allow {
		t.Fatalf("empty policy allowed traffic: %+v", dec)
	}

	// An existing policy is loaded as-is.
	disabled := false
	set := &policy.Set{Version: policy.Version, Rules: []policy.Rule{{
		ID: "r1", Enabled: &disabled, Effect: policy.Allow,
		Subjects:     []string{"user:a"},
		Destinations: []policy.Destination{{Hosts: []string{"example.com"}}},
	}}}
	if err := policy.SaveFile(path, set); err != nil {
		t.Fatal(err)
	}
	eng, err = loadOrInitPolicy(path, auditLog)
	if err != nil {
		t.Fatalf("load existing policy: %v", err)
	}
	if snap := eng.Snapshot(); len(snap.Rules) != 1 || snap.Rules[0].ID != "r1" {
		t.Fatalf("loaded snapshot = %+v", snap)
	}

	// An invalid existing file is an error, not silently overwritten.
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrInitPolicy(path, auditLog); err == nil {
		t.Fatal("invalid policy file was accepted")
	}
}
