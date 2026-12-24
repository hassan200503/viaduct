package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/hassan200503/viaduct/internal/policy"
	"github.com/hassan200503/viaduct/internal/proto"
)

func testPolicyAgent() *Agent {
	return &Agent{log: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

func compileTestPolicy(t *testing.T, set policy.Set) ([]byte, string, *policy.Engine) {
	t.Helper()
	engine, err := policy.New(&set, nil)
	if err != nil {
		t.Fatalf("policy.New: %v", err)
	}
	raw, digest := engine.Raw()
	if len(raw) == 0 || len(digest) != 64 {
		t.Fatalf("compiled policy raw=%d digest=%q", len(raw), digest)
	}
	return raw, digest, engine
}

func TestApplyPolicyChunkAssemblesAndCompiles(t *testing.T) {
	set := policy.Set{Version: policy.Version, Rules: []policy.Rule{{
		ID: "allow-alice", Effect: policy.Allow,
		Subjects:     []string{"user:alice@example.com"},
		Destinations: []policy.Destination{{Hosts: []string{"example.com"}, Ports: []string{"443"}, Protocols: []string{"tcp"}}},
	}}}
	raw, digest, _ := compileTestPolicy(t, set)
	if len(raw) < 4 {
		t.Fatalf("policy too short to split: %d", len(raw))
	}

	a := testPolicyAgent()
	// Without enforcement chunks are ignored and nothing is stored.
	if err := a.applyPolicyChunk(proto.PolicyChunk{Digest: digest, Seq: 0, Last: true, Data: raw}); err != nil {
		t.Fatalf("ignored chunk: %v", err)
	}
	if enforced, engine, d := a.currentPolicy(); enforced || engine != nil || d != "" {
		t.Fatalf("policy set without enforcement: enforced=%v engine=%v digest=%q", enforced, engine, d)
	}

	a.setPolicyMode(true)
	split := len(raw) / 2
	if err := a.applyPolicyChunk(proto.PolicyChunk{Digest: digest, Seq: 0, Last: false, Data: raw[:split]}); err != nil {
		t.Fatalf("chunk 0: %v", err)
	}
	if enforced, engine, d := a.currentPolicy(); !enforced || engine != nil || d != "" {
		t.Fatalf("engine visible before final chunk: enforced=%v engine=%v digest=%q", enforced, engine, d)
	}
	if err := a.applyPolicyChunk(proto.PolicyChunk{Digest: digest, Seq: 1, Last: true, Data: raw[split:]}); err != nil {
		t.Fatalf("chunk 1: %v", err)
	}
	enforced, engine, gotDigest := a.currentPolicy()
	if !enforced || engine == nil || gotDigest != digest {
		t.Fatalf("policy not applied: enforced=%v engine=%v digest=%q want %q", enforced, engine, gotDigest, digest)
	}
	dec := engine.Check(policy.Request{
		Subjects: []string{"user:alice@example.com"}, Host: "example.com", IP: "203.0.113.10", Port: 443, Protocol: "tcp",
	})
	if !dec.Allow || dec.RuleID != "allow-alice" {
		t.Fatalf("decision = %+v", dec)
	}
	st := a.snapshot()
	if !st.PolicyEnforced || st.PolicyDigest != digest || st.PolicyRules != 1 {
		t.Fatalf("snapshot policy fields = enforced:%v digest:%q rules:%d", st.PolicyEnforced, st.PolicyDigest, st.PolicyRules)
	}

	// A fresh relay connection clears the engine until the new snapshot lands.
	a.setPolicyMode(true)
	if _, engine, d := a.currentPolicy(); engine != nil || d != "" {
		t.Fatalf("setPolicyMode kept stale policy: engine=%v digest=%q", engine, d)
	}
}

func TestApplyPolicyChunkRejectsInvalidSnapshots(t *testing.T) {
	set := policy.Set{Version: policy.Version, Rules: []policy.Rule{{
		ID: "allow-alice", Effect: policy.Allow,
		Subjects:     []string{"user:alice@example.com"},
		Destinations: []policy.Destination{{Hosts: []string{"example.com"}, Ports: []string{"443"}, Protocols: []string{"tcp"}}},
	}}}
	raw, digest, _ := compileTestPolicy(t, set)
	a := testPolicyAgent()
	a.setPolicyMode(true)

	for _, bad := range []string{"", "abc", strings.Repeat("A", 64), strings.Repeat("g", 64)} {
		if err := a.applyPolicyChunk(proto.PolicyChunk{Digest: bad, Seq: 0, Last: true, Data: raw}); err == nil {
			t.Fatalf("digest %q accepted", bad)
		}
	}
	if err := a.applyPolicyChunk(proto.PolicyChunk{Digest: digest, Seq: 0, Last: true, Data: nil}); err == nil {
		t.Fatal("empty chunk accepted")
	}
	if err := a.applyPolicyChunk(proto.PolicyChunk{Digest: digest, Seq: 0, Last: true, Data: make([]byte, proto.MaxPolicyChunk+1)}); err == nil {
		t.Fatal("oversized chunk accepted")
	}
	if err := a.applyPolicyChunk(proto.PolicyChunk{Digest: digest, Seq: 1, Last: true, Data: raw}); err == nil {
		t.Fatal("chunk without sequence zero accepted")
	}
	if err := a.applyPolicyChunk(proto.PolicyChunk{Digest: digest, Seq: -1, Last: true, Data: raw}); err == nil {
		t.Fatal("negative sequence accepted")
	}

	if err := a.applyPolicyChunk(proto.PolicyChunk{Digest: digest, Seq: 0, Last: true, Data: raw}); err != nil {
		t.Fatalf("valid snapshot: %v", err)
	}

	// A tampered final chunk fails verification and leaves the old engine.
	tampered := append(append([]byte(nil), raw...), ' ')
	if err := a.applyPolicyChunk(proto.PolicyChunk{Digest: digest, Seq: 0, Last: true, Data: tampered}); err == nil || !strings.Contains(err.Error(), "mismatch") {
		t.Fatalf("tampered snapshot error = %v", err)
	}
	if _, engine, d := a.currentPolicy(); engine == nil || d != digest {
		t.Fatalf("old policy lost after tamper: engine=%v digest=%q", engine, d)
	}

	// A correctly digested but invalid policy is rejected without replacing
	// the good engine.
	bad := []byte(`{"version":1,"rules":[{"id":"bad","effect":"maybe","subjects":["user:a"],"destinations":[{"hosts":["example.com"]}]}]}`)
	sum := sha256.Sum256(bad)
	if err := a.applyPolicyChunk(proto.PolicyChunk{Digest: hex.EncodeToString(sum[:]), Seq: 0, Last: true, Data: bad}); err == nil {
		t.Fatal("invalid policy accepted")
	}
	if _, engine, d := a.currentPolicy(); engine == nil || d != digest {
		t.Fatalf("old policy lost after invalid snapshot: engine=%v digest=%q", engine, d)
	}

	// A bad second chunk aborts the assembly; a new sequence-zero chunk can
	// start over and succeed.
	split := len(raw) / 2
	if err := a.applyPolicyChunk(proto.PolicyChunk{Digest: digest, Seq: 0, Last: false, Data: raw[:split]}); err != nil {
		t.Fatalf("chunk 0: %v", err)
	}
	if err := a.applyPolicyChunk(proto.PolicyChunk{Digest: digest, Seq: 2, Last: true, Data: raw[split:]}); err == nil {
		t.Fatal("out-of-order chunk accepted")
	}
	if err := a.applyPolicyChunk(proto.PolicyChunk{Digest: digest, Seq: 1, Last: true, Data: raw[split:]}); err == nil {
		t.Fatal("chunk accepted after aborted assembly")
	}
	if err := a.applyPolicyChunk(proto.PolicyChunk{Digest: digest, Seq: 0, Last: false, Data: raw[:split]}); err != nil {
		t.Fatalf("restart chunk 0: %v", err)
	}
	if err := a.applyPolicyChunk(proto.PolicyChunk{Digest: digest, Seq: 1, Last: true, Data: raw[split:]}); err != nil {
		t.Fatalf("restart chunk 1: %v", err)
	}
}

func TestEvaluateCandidates(t *testing.T) {
	set := policy.Set{Version: policy.Version, Rules: []policy.Rule{
		{
			ID: "allow-alice", Effect: policy.Allow,
			Subjects:     []string{"user:alice@example.com"},
			Destinations: []policy.Destination{{Hosts: []string{"example.com"}, Ports: []string{"443"}, Protocols: []string{"tcp"}}},
		},
		{
			ID: "allow-alice-dual", Effect: policy.Allow,
			Subjects:     []string{"user:alice@example.com"},
			Destinations: []policy.Destination{{Hosts: []string{"dual.example.com"}, Ports: []string{"443"}, Protocols: []string{"tcp"}}},
		},
		{
			ID: "deny-admin", Effect: policy.Deny,
			Subjects:     []string{"user:alice@example.com"},
			Destinations: []policy.Destination{{Hosts: []string{"admin.example.com"}}},
		},
		{
			ID: "deny-ip", Effect: policy.Deny,
			Subjects:     []string{"user:alice@example.com"},
			Destinations: []policy.Destination{{CIDRs: []string{"203.0.113.66/32"}}},
		},
		{
			ID: "allow-bob", Effect: policy.Allow,
			Subjects:     []string{"user:bob@example.com"},
			Destinations: []policy.Destination{{Hosts: []string{"example.com"}, Protocols: []string{"tcp"}}},
		},
	}}
	_, _, engine := compileTestPolicy(t, set)
	cand := func(ip string) dialCandidate { return dialCandidate{dialIP: ip, policyIP: ip} }
	alice := []string{"user:alice@example.com"}

	dec, chosen, ip := evaluateCandidates(alice, "example.com", 443, "tcp", []dialCandidate{cand("203.0.113.10")}, engine)
	if !dec.Allow || dec.RuleID != "allow-alice" || chosen.dialIP != "203.0.113.10" || ip != "203.0.113.10" {
		t.Fatalf("allow = %+v chosen=%+v ip=%q", dec, chosen, ip)
	}

	dec, _, ip = evaluateCandidates(alice, "admin.example.com", 443, "tcp", []dialCandidate{cand("203.0.113.20")}, engine)
	if dec.Allow || dec.RuleID != "deny-admin" || ip != "203.0.113.20" {
		t.Fatalf("explicit deny = %+v ip=%q", dec, ip)
	}

	// An explicit deny on any resolved address blocks the whole open, even
	// when another address would have been allowed.
	dec, _, ip = evaluateCandidates(alice, "example.com", 443, "tcp", []dialCandidate{cand("203.0.113.10"), cand("203.0.113.66")}, engine)
	if dec.Allow || dec.RuleID != "deny-ip" || ip != "203.0.113.66" {
		t.Fatalf("mixed candidates = %+v ip=%q", dec, ip)
	}

	// With several allowed addresses the first candidate is dialed.
	dec, chosen, ip = evaluateCandidates(alice, "dual.example.com", 443, "tcp", []dialCandidate{cand("203.0.113.10"), cand("203.0.113.11")}, engine)
	if !dec.Allow || dec.RuleID != "allow-alice-dual" || chosen.dialIP != "203.0.113.10" || ip != "203.0.113.10" {
		t.Fatalf("first allowed = %+v chosen=%+v ip=%q", dec, chosen, ip)
	}

	dec, _, _ = evaluateCandidates([]string{"user:bob@example.com"}, "example.com", 443, "tcp", []dialCandidate{cand("203.0.113.66")}, engine)
	if !dec.Allow || dec.RuleID != "allow-bob" {
		t.Fatalf("bob = %+v", dec)
	}

	dec, _, ip = evaluateCandidates([]string{"user:carol@example.com"}, "example.com", 443, "tcp", []dialCandidate{cand("203.0.113.10")}, engine)
	if dec.Allow || dec.RuleID != "" || ip != "203.0.113.10" || dec.Reason == "" {
		t.Fatalf("default deny = %+v ip=%q", dec, ip)
	}

	dec, _, _ = evaluateCandidates(nil, "example.com", 443, "tcp", []dialCandidate{cand("203.0.113.10")}, engine)
	if dec.Allow {
		t.Fatalf("empty subjects allowed: %+v", dec)
	}
}

func TestResolveTargetLiterals(t *testing.T) {
	cases := []struct {
		host, dialIP, policyIP string
	}{
		{"203.0.113.7", "203.0.113.7", "203.0.113.7"},
		{"::ffff:203.0.113.7", "203.0.113.7", "203.0.113.7"},
		{"2001:db8::1", "2001:db8::1", "2001:db8::1"},
		{"fe80::1%eth0", "fe80::1%eth0", "fe80::1"},
	}
	for _, tc := range cases {
		got, err := resolveTarget(tc.host, nil)
		if err != nil {
			t.Fatalf("resolveTarget(%q): %v", tc.host, err)
		}
		if len(got) != 1 || got[0].dialIP != tc.dialIP || got[0].policyIP != tc.policyIP {
			t.Fatalf("resolveTarget(%q) = %+v, want dial %q policy %q", tc.host, got, tc.dialIP, tc.policyIP)
		}
	}
}
