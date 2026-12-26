package policy

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/hassan200503/viaduct/internal/audit"
)

func allowRule(id string, subjects []string, dest Destination) Rule {
	return Rule{ID: id, Effect: Allow, Subjects: subjects, Destinations: []Destination{dest}}
}

func TestDefaultDenyAndAllowMatch(t *testing.T) {
	set := &Set{Version: Version, Rules: []Rule{
		allowRule("partner-api", []string{"user:*@example.com", "group:engineering"}, Destination{
			Hosts:     []string{"api.partner.example", "*.data.example"},
			Ports:     []string{"443"},
			Protocols: []string{"tcp"},
		}),
		allowRule("db", []string{"workload:github:acme/api:ref:refs/heads/main"}, Destination{
			Hosts: []string{"db.internal.example"},
			Ports: []string{"5432"},
		}),
	}}
	e, err := New(set, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	cases := []struct {
		name string
		req  Request
		want bool
		rule string
	}{
		{"exact host allow", Request{Subject: "user:alice@example.com", Host: "api.partner.example", Port: 443, Protocol: "tcp"}, true, "partner-api"},
		{"wildcard subdomain", Request{Subject: "group:engineering", Host: "eu.data.example", Port: 443, Protocol: "tcp"}, true, "partner-api"},
		{"wildcard deeper", Request{Subject: "group:engineering", Host: "a.b.data.example", Port: 443, Protocol: "tcp"}, true, "partner-api"},
		{"wildcard apex not matched", Request{Subject: "group:engineering", Host: "data.example", Port: 443, Protocol: "tcp"}, false, ""},
		{"other subject denied", Request{Subject: "user:bob@other.example", Host: "api.partner.example", Port: 443, Protocol: "tcp"}, false, ""},
		{"other port denied", Request{Subject: "user:alice@example.com", Host: "api.partner.example", Port: 80, Protocol: "tcp"}, false, ""},
		{"udp denied by protocol", Request{Subject: "user:alice@example.com", Host: "api.partner.example", Port: 443, Protocol: "udp"}, false, ""},
		{"workload identity allow", Request{Subject: "workload:github:acme/api:ref:refs/heads/main", Host: "DB.INTERNAL.EXAMPLE.", Port: 5432, Protocol: "tcp"}, true, "db"},
		{"workload other branch denied", Request{Subject: "workload:github:acme/api:ref:refs/heads/feature", Host: "db.internal.example", Port: 5432, Protocol: "tcp"}, false, ""},
		{"host case and trailing dot", Request{Subject: "user:alice@example.com", Host: "API.PARTNER.EXAMPLE.", Port: 443, Protocol: "tcp"}, true, "partner-api"},
		{"invalid port fails closed", Request{Subject: "user:alice@example.com", Host: "api.partner.example", Port: 0, Protocol: "tcp"}, false, ""},
		{"invalid protocol fails closed", Request{Subject: "user:alice@example.com", Host: "api.partner.example", Port: 443, Protocol: "icmp"}, false, ""},
		{"empty subject fails closed", Request{Host: "api.partner.example", Port: 443, Protocol: "tcp"}, false, ""},
	}
	for _, tc := range cases {
		got := e.Evaluate(tc.req)
		if got.Allow != tc.want || got.RuleID != tc.rule {
			t.Errorf("%s: got %+v, want allow=%v rule=%q", tc.name, got, tc.want, tc.rule)
		}
	}
}

func TestExplicitDenyWins(t *testing.T) {
	off := false
	set := &Set{Version: Version, AllowSensitiveDestinations: true, Rules: []Rule{
		{ID: "allow-all-internet", Effect: Allow, Subjects: []string{"*"}, Destinations: []Destination{{Hosts: []string{"*"}}}},
		{ID: "deny-metadata", Effect: Deny, Subjects: []string{"*"}, Destinations: []Destination{
			{CIDRs: []string{"169.254.169.254/32"}},
		}},
		{ID: "disabled-deny", Enabled: &off, Effect: Deny, Subjects: []string{"*"}, Destinations: []Destination{{Hosts: []string{"*"}}}},
	}}
	e, err := New(set, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// Explicit deny beats an allow rule that also matches.
	d := e.Evaluate(Request{Subject: "user:alice@example.com", Host: "169.254.169.254", Port: 80, Protocol: "tcp"})
	if d.Allow || d.RuleID != "deny-metadata" {
		t.Fatalf("metadata request = %+v, want deny by deny-metadata", d)
	}
	// CIDR matches a resolved IP when the host is a name.
	d = e.Evaluate(Request{Subject: "user:alice@example.com", Host: "metadata.example", IP: "169.254.169.254", Port: 80, Protocol: "tcp"})
	if d.Allow || d.RuleID != "deny-metadata" {
		t.Fatalf("resolved metadata IP = %+v, want deny", d)
	}
	// Disabled deny is ignored.
	d = e.Evaluate(Request{Subject: "user:alice@example.com", Host: "api.example.com", Port: 443, Protocol: "tcp"})
	if !d.Allow || d.RuleID != "allow-all-internet" {
		t.Fatalf("normal request = %+v, want allow", d)
	}
}

func TestCIDRAndPortRanges(t *testing.T) {
	set := &Set{
		Version:                    Version,
		AllowSensitiveDestinations: true,
		Rules: []Rule{
			allowRule("private-http", []string{"agent:*"}, Destination{
				CIDRs: []string{"10.0.0.0/8"},
				Ports: []string{"8000-8100", "443"},
			}),
		},
	}
	e, err := New(set, nil)
	if err != nil {
		t.Fatal(err)
	}
	if d := e.Evaluate(Request{Subject: "agent:bot-1", Host: "svc", IP: "10.2.3.4", Port: 8050, Protocol: "tcp"}); !d.Allow {
		t.Fatalf("in-range request denied: %+v", d)
	}
	if d := e.Evaluate(Request{Subject: "agent:bot-1", Host: "svc", IP: "10.2.3.4", Port: 9999, Protocol: "tcp"}); d.Allow {
		t.Fatalf("out-of-range port allowed: %+v", d)
	}
	if d := e.Evaluate(Request{Subject: "agent:bot-1", Host: "svc", IP: "192.168.1.10", Port: 80, Protocol: "tcp"}); d.Allow {
		t.Fatalf("outside CIDR allowed: %+v", d)
	}
	// Destinations stay separate: a rule destination's port must not combine
	// with another destination's host.
	set2 := &Set{Version: Version, Rules: []Rule{{
		ID: "split", Effect: Allow, Subjects: []string{"*"},
		Destinations: []Destination{
			{Hosts: []string{"a.example"}, Ports: []string{"443"}},
			{Hosts: []string{"b.example"}, Ports: []string{"80"}},
		},
	}}}
	e2, err := New(set2, nil)
	if err != nil {
		t.Fatal(err)
	}
	if d := e2.Evaluate(Request{Subject: "user:x", Host: "b.example", Port: 443, Protocol: "tcp"}); d.Allow {
		t.Fatalf("ports from two destinations combined: %+v", d)
	}
}

func TestEveryDecisionIsAudited(t *testing.T) {
	dir := t.TempDir()
	auditPath := filepath.Join(dir, "audit.jsonl")
	al, err := audit.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(&Set{Version: Version, Rules: []Rule{
		allowRule("api", []string{"user:alice@example.com"}, Destination{Hosts: []string{"api.partner.example"}, Ports: []string{"443"}}),
	}}, al)
	if err != nil {
		t.Fatal(err)
	}
	e.Evaluate(Request{Subject: "user:alice@example.com", Host: "api.partner.example", Port: 443, Protocol: "tcp"})
	e.Evaluate(Request{Subject: "user:mallory@example.com", Host: "evil.example", Port: 443, Protocol: "tcp"})
	e.Evaluate(Request{Subject: "user:alice@example.com", Host: "api.partner.example", Port: 0, Protocol: "tcp"})
	_ = al.Close()

	f, err := os.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var events []audit.Event
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var ev audit.Event
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			t.Fatalf("bad audit line: %v", err)
		}
		events = append(events, ev)
	}
	if len(events) != 3 {
		t.Fatalf("audit events = %d, want 3", len(events))
	}
	want := []struct{ outcome, actor, detailPart string }{
		{"allow", "user:alice@example.com", "api.partner.example:443"},
		{"deny", "user:mallory@example.com", "default-deny"},
		{"deny", "user:alice@example.com", "api.partner.example:0"},
	}
	for i, w := range want {
		ev := events[i]
		if ev.Event != "policy.decision" || ev.Outcome != w.outcome || ev.Actor != w.actor || !strings.Contains(ev.Detail, w.detailPart) {
			t.Errorf("event %d = %+v, want outcome=%s actor=%s detail contains %q", i, ev, w.outcome, w.actor, w.detailPart)
		}
	}
	// The audit log written by the policy engine must verify as a chain.
	if _, err := audit.Verify(auditPath); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
}

func TestValidationRejectsBadPolicies(t *testing.T) {
	ok := allowRule("ok", []string{"*"}, Destination{Hosts: []string{"api.example"}})
	bad := []struct {
		name string
		set  *Set
	}{
		{"nil", nil},
		{"version", &Set{Version: 2, Rules: []Rule{ok}}},
		{"duplicate id", &Set{Version: Version, Rules: []Rule{ok, ok}}},
		{"bad effect", &Set{Version: Version, Rules: []Rule{{ID: "x", Effect: "permit", Subjects: []string{"*"}, Destinations: []Destination{{Hosts: []string{"a.example"}}}}}}},
		{"no subjects", &Set{Version: Version, Rules: []Rule{{ID: "x", Effect: Allow, Destinations: []Destination{{Hosts: []string{"a.example"}}}}}}},
		{"no destinations", &Set{Version: Version, Rules: []Rule{{ID: "x", Effect: Allow, Subjects: []string{"*"}}}}},
		{"empty destination", &Set{Version: Version, Rules: []Rule{{ID: "x", Effect: Allow, Subjects: []string{"*"}, Destinations: []Destination{{Ports: []string{"443"}}}}}}},
		{"bad host wildcard", &Set{Version: Version, Rules: []Rule{{ID: "x", Effect: Allow, Subjects: []string{"*"}, Destinations: []Destination{{Hosts: []string{"api.*.example"}}}}}}},
		{"bad cidr", &Set{Version: Version, Rules: []Rule{{ID: "x", Effect: Allow, Subjects: []string{"*"}, Destinations: []Destination{{CIDRs: []string{"10.0.0.1"}}}}}}},
		{"bad port", &Set{Version: Version, Rules: []Rule{{ID: "x", Effect: Allow, Subjects: []string{"*"}, Destinations: []Destination{{Hosts: []string{"a.example"}, Ports: []string{"70000"}}}}}}},
		{"reversed port range", &Set{Version: Version, Rules: []Rule{{ID: "x", Effect: Allow, Subjects: []string{"*"}, Destinations: []Destination{{Hosts: []string{"a.example"}, Ports: []string{"443-80"}}}}}}},
		{"bad protocol", &Set{Version: Version, Rules: []Rule{{ID: "x", Effect: Allow, Subjects: []string{"*"}, Destinations: []Destination{{Hosts: []string{"a.example"}, Protocols: []string{"http"}}}}}}},
	}
	for _, tc := range bad {
		if _, err := New(tc.set, nil); err == nil {
			t.Errorf("%s: invalid policy accepted", tc.name)
		}
	}
}

func TestSaveAndLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policies.json")
	set := &Set{Version: Version, Rules: []Rule{
		allowRule("api", []string{"group:engineering"}, Destination{Hosts: []string{"*.example.com"}, Ports: []string{"443"}}),
	}}
	if err := SaveFile(path, set); err != nil {
		t.Fatalf("SaveFile: %v", err)
	}
	e, err := LoadFile(path, nil)
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	got := e.Snapshot()
	if len(got.Rules) != 1 || got.Rules[0].ID != "api" {
		t.Fatalf("snapshot = %+v", got)
	}
	if d := e.Evaluate(Request{Subject: "group:engineering", Host: "x.example.com", Port: 443, Protocol: "tcp"}); !d.Allow {
		t.Fatalf("loaded policy did not allow: %+v", d)
	}
	// Unknown fields are rejected, not silently ignored.
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"version":1,"rules":[],"allow_all":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(bad, nil); err == nil {
		t.Fatal("unknown field was accepted")
	}
}

func TestReplaceUpdatesPolicy(t *testing.T) {
	e, err := New(&Set{Version: Version}, nil)
	if err != nil {
		t.Fatal(err)
	}
	req := Request{Subject: "user:alice@example.com", Host: "api.example.com", Port: 443, Protocol: "tcp"}
	if e.Evaluate(req).Allow {
		t.Fatal("empty policy allowed a request")
	}
	err = e.Replace(&Set{Version: Version, Rules: []Rule{
		allowRule("api", []string{"user:alice@example.com"}, Destination{Hosts: []string{"api.example.com"}, Ports: []string{"443"}}),
	}})
	if err != nil {
		t.Fatal(err)
	}
	if !e.Evaluate(req).Allow {
		t.Fatal("replaced policy did not apply")
	}
	if err := e.Replace(&Set{Version: 99}); err == nil {
		t.Fatal("invalid replace accepted")
	}
	if !e.Evaluate(req).Allow {
		t.Fatal("failed replace changed the active policy")
	}
}

func TestMultiSubjectRequestMatchesAnySubject(t *testing.T) {
	e, err := New(&Set{Version: Version, Rules: []Rule{
		allowRule("eng-egress", []string{"group:engineering"}, Destination{Hosts: []string{"api.example.com"}, Ports: []string{"443"}}),
		{ID: "deny-blocked", Effect: Deny, Subjects: []string{"user:blocked@example.com"}, Destinations: []Destination{{Hosts: []string{"api.example.com"}}}},
	}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	req := Request{Subject: "user:alice@example.com", Subjects: []string{"group:engineering"}, Host: "api.example.com", Port: 443, Protocol: "tcp"}
	if d := e.Check(req); !d.Allow || d.RuleID != "eng-egress" {
		t.Fatalf("group subject did not match: %+v", d)
	}
	req.Subjects = append(req.Subjects, "user:blocked@example.com")
	if d := e.Check(req); d.Allow || d.RuleID != "deny-blocked" {
		t.Fatalf("deny subject did not win: %+v", d)
	}
	tooMany := make([]string, MaxSubjects+1)
	for i := range tooMany {
		tooMany[i] = "group:g" + strconv.Itoa(i)
	}
	if d := e.Check(Request{Subjects: tooMany, Host: "api.example.com", Port: 443, Protocol: "tcp"}); d.Allow {
		t.Fatalf("oversized subject list allowed: %+v", d)
	}
}

func TestCheckDoesNotAuditAndDigestTracksReplace(t *testing.T) {
	dir := t.TempDir()
	auditPath := filepath.Join(dir, "audit.jsonl")
	al, err := audit.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	defer al.Close()
	e, err := New(&Set{Version: Version, Rules: []Rule{
		allowRule("api", []string{"user:alice@example.com"}, Destination{Hosts: []string{"api.example.com"}, Ports: []string{"443"}}),
	}}, al)
	if err != nil {
		t.Fatal(err)
	}
	if d := e.Check(Request{Subject: "user:alice@example.com", Host: "api.example.com", Port: 443, Protocol: "tcp"}); !d.Allow {
		t.Fatalf("check denied: %+v", d)
	}
	raw, digest := e.Raw()
	if len(raw) == 0 || len(digest) != 64 || e.RuleCount() != 1 {
		t.Fatalf("raw/digest/rules = %d/%q/%d", len(raw), digest, e.RuleCount())
	}
	set, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse(Raw): %v", err)
	}
	e2, err := New(set, nil)
	if err != nil {
		t.Fatal(err)
	}
	if e2.Digest() != digest {
		t.Fatalf("digest round trip = %q, want %q", e2.Digest(), digest)
	}
	if err := e.Replace(&Set{Version: Version, Rules: []Rule{}}); err != nil {
		t.Fatal(err)
	}
	if e.Digest() == digest || e.RuleCount() != 0 {
		t.Fatalf("digest did not change after Replace: %q rules=%d", e.Digest(), e.RuleCount())
	}
	// Check must not write audit events.
	data, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) != 0 {
		t.Fatalf("Check wrote audit events: %s", data)
	}
	// A nil engine fails closed and has no digest.
	var nilEngine *Engine
	if d := nilEngine.Check(Request{Subject: "user:a", Host: "x.example", Port: 443, Protocol: "tcp"}); d.Allow {
		t.Fatal("nil engine allowed")
	}
	if nilEngine.Digest() != "" || nilEngine.RuleCount() != 0 {
		t.Fatal("nil engine reported a policy")
	}
}

func TestDecisionEventMatchesEngineAuditFormat(t *testing.T) {
	ev := DecisionEvent(Request{
		Subjects: []string{"user:alice@example.com", "group:engineering"},
		Host:     "API.EXAMPLE.COM.", Port: 443, Protocol: "TCP",
	}, Decision{Allow: true, RuleID: "api", Reason: "matched allow rule api"})
	if ev.Event != "policy.decision" || ev.Outcome != "allow" {
		t.Fatalf("event = %+v", ev)
	}
	if ev.Actor != "user:alice@example.com,group:engineering" {
		t.Fatalf("actor = %q", ev.Actor)
	}
	if ev.Detail != "tcp api.example.com:443 rule=api" {
		t.Fatalf("detail = %q", ev.Detail)
	}
	deny := DecisionEvent(Request{Subject: "user:bob@example.com", Host: "evil.example", Port: 80, Protocol: "tcp"},
		Decision{Allow: false, Reason: "default deny: no matching allow rule"})
	if deny.Outcome != "deny" || !strings.Contains(deny.Detail, "default-deny") {
		t.Fatalf("deny event = %+v", deny)
	}
}

func TestCleanSubjects(t *testing.T) {
	got, err := CleanSubjects([]string{"user:a", "", "user:a", "group:ops"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "user:a" || got[1] != "group:ops" {
		t.Fatalf("CleanSubjects = %v", got)
	}
	if _, err := CleanSubjects([]string{"bad\nsubject"}); err == nil {
		t.Fatal("control character accepted")
	}
}

func TestSensitiveDestinationsBlockedByDefault(t *testing.T) {
	allowAll := &Set{
		Version: Version,
		Rules: []Rule{
			{ID: "allow-all", Effect: Allow, Subjects: []string{"*"}, Destinations: []Destination{{Hosts: []string{"*"}}}},
		},
	}
	e, err := New(allowAll, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	blocked := []struct {
		name string
		host string
		ip   string
	}{
		{"ipv4 loopback", "127.0.0.1", ""},
		{"ipv4 loopback range", "127.255.0.1", ""},
		{"ipv6 loopback", "::1", ""},
		{"localhost", "localhost", ""},
		{"sub localhost", "app.localhost", ""},
		{"unspecified v4", "0.0.0.0", ""},
		{"unspecified v6", "::", ""},
		{"aws imds v4", "169.254.169.254", ""},
		{"aws imds v6", "fd00:ec2::254", ""},
		{"gcp metadata host", "metadata.google.internal", ""},
		{"link local v4", "169.254.1.10", ""},
		{"link local v6", "fe80::1", ""},
		{"rfc1918 10", "10.0.0.1", ""},
		{"rfc1918 172", "172.16.5.4", ""},
		{"rfc1918 192", "192.168.1.1", ""},
		{"ipv6 ula", "fd12:3456::1", ""},
		{"cgnat", "100.64.0.1", ""},
		{"multicast v4", "224.0.0.1", ""},
		{"multicast v6", "ff02::1", ""},
		{"ipv4-mapped loopback", "::ffff:127.0.0.1", ""},
		{"ipv4-mapped metadata", "::ffff:169.254.169.254", ""},
		{"ipv4-mapped private", "::ffff:10.0.0.1", ""},
		{"dns rebind to metadata", "evil.example", "169.254.169.254"},
		{"dns rebind to loopback", "evil.example", "127.0.0.1"},
		{"dns rebind to mapped loopback", "evil.example", "::ffff:127.0.0.1"},
	}
	for _, tc := range blocked {
		d := e.Check(Request{Subject: "user:alice", Host: tc.host, IP: tc.ip, Port: 443, Protocol: "tcp"})
		if d.Allow || d.RuleID != BuiltinDenySensitiveRuleID {
			t.Errorf("%s: got %+v, want deny by %s", tc.name, d, BuiltinDenySensitiveRuleID)
		}
	}

	// Public destination still allowed by rule.
	if d := e.Check(Request{Subject: "user:alice", Host: "api.example.com", IP: "93.184.216.34", Port: 443, Protocol: "tcp"}); !d.Allow {
		t.Fatalf("public destination blocked: %+v", d)
	}

	// Explicit opt-in disables the built-in guard so operator rules decide.
	allowAll.AllowSensitiveDestinations = true
	optIn, err := New(allowAll, nil)
	if err != nil {
		t.Fatal(err)
	}
	if d := optIn.Check(Request{Subject: "user:alice", Host: "127.0.0.1", Port: 8080, Protocol: "tcp"}); !d.Allow {
		t.Fatalf("opt-in loopback denied: %+v", d)
	}
}
