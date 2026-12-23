// Package policy implements deny-by-default egress policy evaluation.
//
// A policy set is a list of allow and deny rules. Each rule binds subject
// patterns (users, groups, workloads, agents) to destinations (hosts, wildcard
// domains, CIDRs, ports, protocols). Explicit deny rules always win. If no
// rule matches, the request is denied. Every evaluation is written to the
// audit log when a logger is configured.
package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/hassan200503/viaduct/internal/audit"
)

const (
	// Version is the only policy document version accepted by this build.
	Version = 1
	// MaxRules bounds the compiled policy size.
	MaxRules = 10000
)

// Effect is allow or deny.
type Effect string

const (
	Allow Effect = "allow"
	Deny  Effect = "deny"
)

// Destination matches target hosts, addresses, ports and protocols.
type Destination struct {
	// Hosts contains exact hostnames or IP literals, leading "*." wildcard
	// domains (for example "*.example.com", which matches subdomains but not
	// the apex), or "*" for any host.
	Hosts []string `json:"hosts,omitempty"`
	// CIDRs matches the resolved destination address (or a literal IP host).
	CIDRs []string `json:"cidrs,omitempty"`
	// Ports contains single ports ("443") or inclusive ranges ("8000-8100").
	// Empty means any port.
	Ports []string `json:"ports,omitempty"`
	// Protocols contains "tcp" and/or "udp". Empty means both.
	Protocols []string `json:"protocols,omitempty"`
}

// Rule grants or denies access for matching subjects and destinations.
type Rule struct {
	ID           string        `json:"id"`
	Description  string        `json:"description,omitempty"`
	Enabled      *bool         `json:"enabled,omitempty"`
	Effect       Effect        `json:"effect"`
	Subjects     []string      `json:"subjects"`
	Destinations []Destination `json:"destinations"`
}

func (r Rule) enabled() bool { return r.Enabled == nil || *r.Enabled }

// Set is the persisted policy document.
type Set struct {
	Version int    `json:"version"`
	Rules   []Rule `json:"rules"`
}

// Request is one proposed outbound connection.
type Request struct {
	// Subject identifies the caller, for example "user:alice@example.com",
	// "group:engineering", "workload:github:acme/api:ref:refs/heads/main" or
	// "agent:support-bot".
	Subject string
	// Host is the requested hostname or IP literal.
	Host string
	// IP is the optional resolved destination address.
	IP string
	// Port is the destination TCP or UDP port.
	Port int
	// Protocol is "tcp" or "udp".
	Protocol string
}

// Decision is the result of one policy evaluation.
type Decision struct {
	Allow  bool   `json:"allow"`
	RuleID string `json:"rule_id,omitempty"`
	Reason string `json:"reason"`
}

type portRange struct{ lo, hi int }

type hostPattern struct {
	any   bool
	exact string
	subOf string // matches "<something>.<subOf>", not the apex
}

type compiledDest struct {
	hosts     []hostPattern
	prefixes  []netip.Prefix
	ports     []portRange
	protocols map[string]bool
}

type compiledRule struct {
	rule     Rule
	subjects []*regexp.Regexp
	dests    []compiledDest
}

// Engine evaluates requests against one policy set. It is safe for
// concurrent use. A nil Engine denies everything.
type Engine struct {
	mu    sync.RWMutex
	set   Set
	rules []compiledRule
	audit *audit.Logger
}

// New validates and compiles a policy set.
func New(set *Set, auditLog *audit.Logger) (*Engine, error) {
	rules, clean, err := compile(set)
	if err != nil {
		return nil, err
	}
	return &Engine{set: clean, rules: rules, audit: auditLog}, nil
}

// LoadFile reads, validates and compiles a policy JSON file.
func LoadFile(path string, auditLog *audit.Logger) (*Engine, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("policy: open %s: %w", path, err)
	}
	defer f.Close()
	var set Set
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&set); err != nil {
		return nil, fmt.Errorf("policy: decode %s: %w", path, err)
	}
	if err := ensureEOF(dec); err != nil {
		return nil, fmt.Errorf("policy: decode %s: %w", path, err)
	}
	return New(&set, auditLog)
}

func ensureEOF(dec *json.Decoder) error {
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("unexpected data after the policy document")
		}
		return err
	}
	return nil
}

// SaveFile validates set and writes it atomically with mode 0600.
func SaveFile(path string, set *Set) error {
	_, clean, err := compile(set)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(clean, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("policy: create directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".policy-*.tmp")
	if err != nil {
		return fmt.Errorf("policy: create temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		cleanup()
		return fmt.Errorf("policy: replace %s: %w", path, err)
	}
	return nil
}

// Snapshot returns a deep copy of the current policy set.
func (e *Engine) Snapshot() Set {
	if e == nil {
		return Set{Version: Version}
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	b, _ := json.Marshal(e.set)
	var out Set
	_ = json.Unmarshal(b, &out)
	return out
}

// Replace validates and swaps in a new policy set.
func (e *Engine) Replace(set *Set) error {
	if e == nil {
		return errors.New("policy: nil engine")
	}
	rules, clean, err := compile(set)
	if err != nil {
		return err
	}
	e.mu.Lock()
	e.set = clean
	e.rules = rules
	e.mu.Unlock()
	return nil
}

// Evaluate checks one request, writes the decision to the audit log and
// returns it. Invalid requests fail closed (deny).
func (e *Engine) Evaluate(req Request) Decision {
	normalized, err := normalizeRequest(req)
	if err != nil {
		d := Decision{Allow: false, Reason: "invalid request: " + err.Error()}
		e.log(req, d)
		return d
	}

	var rules []compiledRule
	if e != nil {
		e.mu.RLock()
		rules = e.rules
		e.mu.RUnlock()
	}
	allowRule := ""
	for i := range rules {
		cr := &rules[i]
		if !cr.rule.enabled() {
			continue
		}
		if !cr.matches(normalized) {
			continue
		}
		if cr.rule.Effect == Deny {
			d := Decision{Allow: false, RuleID: cr.rule.ID, Reason: "matched deny rule " + cr.rule.ID}
			e.log(normalized, d)
			return d
		}
		if allowRule == "" {
			allowRule = cr.rule.ID
		}
	}
	if allowRule != "" {
		d := Decision{Allow: true, RuleID: allowRule, Reason: "matched allow rule " + allowRule}
		e.log(normalized, d)
		return d
	}
	d := Decision{Allow: false, Reason: "default deny: no matching allow rule"}
	e.log(normalized, d)
	return d
}

func (e *Engine) log(req Request, d Decision) {
	if e == nil || e.audit == nil {
		return
	}
	target := req.Host
	if target == "" {
		target = req.IP
	}
	if target == "" {
		target = "-"
	}
	proto := req.Protocol
	if proto == "" {
		proto = "-"
	}
	outcome := "deny"
	if d.Allow {
		outcome = "allow"
	}
	detail := fmt.Sprintf("%s %s:%d", proto, target, req.Port)
	if d.RuleID != "" {
		detail += " rule=" + d.RuleID
	} else if !d.Allow {
		detail += " default-deny"
	}
	e.audit.Log(audit.Event{
		Event:   "policy.decision",
		Outcome: outcome,
		Actor:   req.Subject,
		Detail:  detail,
	})
}

func (cr *compiledRule) matches(req Request) bool {
	subjectOK := false
	for _, re := range cr.subjects {
		if re.MatchString(req.Subject) {
			subjectOK = true
			break
		}
	}
	if !subjectOK {
		return false
	}
	for i := range cr.dests {
		if cr.dests[i].matches(req) {
			return true
		}
	}
	return false
}

func (d *compiledDest) matches(req Request) bool {
	if len(d.protocols) > 0 && !d.protocols[req.Protocol] {
		return false
	}
	if len(d.ports) > 0 {
		ok := false
		for _, p := range d.ports {
			if req.Port >= p.lo && req.Port <= p.hi {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	hostOK := false
	for _, h := range d.hosts {
		switch {
		case h.any:
			hostOK = true
		case h.exact != "" && h.exact == req.Host:
			hostOK = true
		case h.subOf != "" && strings.HasSuffix(req.Host, "."+h.subOf):
			hostOK = true
		}
		if hostOK {
			break
		}
	}
	if hostOK {
		return true
	}
	if addr, ok := req.addr(); ok {
		for _, p := range d.prefixes {
			if p.Contains(addr) {
				return true
			}
		}
	}
	return false
}

// addr returns the destination address from IP or an IP-literal Host.
func (r Request) addr() (netip.Addr, bool) {
	if r.IP != "" {
		if a, err := netip.ParseAddr(r.IP); err == nil {
			return a.Unmap(), true
		}
	}
	if a, err := netip.ParseAddr(r.Host); err == nil {
		return a.Unmap(), true
	}
	return netip.Addr{}, false
}

func normalizeRequest(req Request) (Request, error) {
	if req.Subject == "" {
		return req, errors.New("subject is required")
	}
	if len(req.Subject) > 256 || hasControl(req.Subject) {
		return req, errors.New("subject is invalid")
	}
	if req.Port < 1 || req.Port > 65535 {
		return req, errors.New("port must be 1-65535")
	}
	proto := strings.ToLower(strings.TrimSpace(req.Protocol))
	if proto != "tcp" && proto != "udp" {
		return req, errors.New("protocol must be tcp or udp")
	}
	req.Protocol = proto
	host := normalizeHost(req.Host)
	if host == "" && req.IP == "" {
		return req, errors.New("host or ip is required")
	}
	if req.IP != "" {
		a, err := netip.ParseAddr(strings.TrimSpace(req.IP))
		if err != nil {
			return req, errors.New("ip is invalid")
		}
		req.IP = a.Unmap().String()
	}
	if host == "" && req.IP != "" {
		host = req.IP
	}
	if len(host) > 253 || hasControl(host) {
		return req, errors.New("host is invalid")
	}
	req.Host = host
	return req, nil
}

func normalizeHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if h == "" {
		return ""
	}
	if a, err := netip.ParseAddr(h); err == nil {
		return a.Unmap().String()
	}
	return strings.TrimSuffix(h, ".")
}

func compile(set *Set) ([]compiledRule, Set, error) {
	if set == nil {
		return nil, Set{}, errors.New("policy: nil policy set")
	}
	if set.Version != Version {
		return nil, Set{}, fmt.Errorf("policy: unsupported version %d (want %d)", set.Version, Version)
	}
	if len(set.Rules) > MaxRules {
		return nil, Set{}, fmt.Errorf("policy: too many rules (max %d)", MaxRules)
	}
	seen := make(map[string]bool, len(set.Rules))
	out := make([]compiledRule, 0, len(set.Rules))
	for i := range set.Rules {
		r := set.Rules[i]
		if err := validateRule(&r); err != nil {
			return nil, Set{}, fmt.Errorf("policy: rule %d: %w", i+1, err)
		}
		if seen[r.ID] {
			return nil, Set{}, fmt.Errorf("policy: duplicate rule id %q", r.ID)
		}
		seen[r.ID] = true
		cr, err := compileRule(r)
		if err != nil {
			return nil, Set{}, fmt.Errorf("policy: rule %q: %w", r.ID, err)
		}
		out = append(out, cr)
	}
	clean := Set{Version: set.Version, Rules: append([]Rule(nil), set.Rules...)}
	return out, clean, nil
}

func validateRule(r *Rule) error {
	if r.ID == "" || len(r.ID) > 64 || !validID(r.ID) {
		return errors.New("id must be 1-64 characters of letters, digits, dot, dash or underscore")
	}
	if len(r.Description) > 256 || hasControl(r.Description) {
		return errors.New("description is invalid")
	}
	if r.Effect != Allow && r.Effect != Deny {
		return fmt.Errorf("effect must be %q or %q", Allow, Deny)
	}
	if len(r.Subjects) == 0 || len(r.Subjects) > 256 {
		return errors.New("at least 1 and at most 256 subjects are required")
	}
	for _, s := range r.Subjects {
		if s == "" || len(s) > 256 || hasControl(s) {
			return errors.New("subject pattern is invalid")
		}
	}
	if len(r.Destinations) == 0 || len(r.Destinations) > 256 {
		return errors.New("at least 1 and at most 256 destinations are required")
	}
	for _, d := range r.Destinations {
		if len(d.Hosts) == 0 && len(d.CIDRs) == 0 {
			return errors.New("destination needs at least one host or cidr")
		}
		for _, h := range d.Hosts {
			if err := validateHostPattern(h); err != nil {
				return err
			}
		}
		for _, c := range d.CIDRs {
			if _, err := netip.ParsePrefix(strings.TrimSpace(c)); err != nil {
				return fmt.Errorf("cidr %q is invalid", c)
			}
		}
		for _, p := range d.Ports {
			if _, err := parsePortRange(p); err != nil {
				return err
			}
		}
		for _, p := range d.Protocols {
			switch strings.ToLower(strings.TrimSpace(p)) {
			case "tcp", "udp":
			default:
				return fmt.Errorf("protocol %q is invalid", p)
			}
		}
	}
	return nil
}

func validID(id string) bool {
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			r == '.' || r == '_' || r == '-' {
			continue
		}
		return false
	}
	return true
}

func hasControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func compileRule(r Rule) (compiledRule, error) {
	cr := compiledRule{rule: r}
	for _, s := range r.Subjects {
		re, err := compileSubjectPattern(s)
		if err != nil {
			return cr, err
		}
		cr.subjects = append(cr.subjects, re)
	}
	for _, d := range r.Destinations {
		cd := compiledDest{}
		for _, h := range d.Hosts {
			hp, err := compileHostPattern(h)
			if err != nil {
				return cr, err
			}
			cd.hosts = append(cd.hosts, hp)
		}
		for _, c := range d.CIDRs {
			p, err := netip.ParsePrefix(strings.TrimSpace(c))
			if err != nil {
				return cr, err
			}
			cd.prefixes = append(cd.prefixes, p)
		}
		for _, p := range d.Ports {
			pr, err := parsePortRange(p)
			if err != nil {
				return cr, err
			}
			cd.ports = append(cd.ports, pr)
		}
		for _, p := range d.Protocols {
			if cd.protocols == nil {
				cd.protocols = make(map[string]bool)
			}
			cd.protocols[strings.ToLower(strings.TrimSpace(p))] = true
		}
		cr.dests = append(cr.dests, cd)
	}
	return cr, nil
}

func compileSubjectPattern(pattern string) (*regexp.Regexp, error) {
	if pattern == "*" {
		return regexp.Compile(".*")
	}
	q := regexp.QuoteMeta(pattern)
	q = strings.ReplaceAll(q, `\*`, `.*`)
	return regexp.Compile("^" + q + "$")
}

func compileHostPattern(h string) (hostPattern, error) {
	h = normalizeHost(h)
	if h == "" {
		return hostPattern{}, errors.New("host pattern is empty")
	}
	if strings.ContainsAny(h, " \t") {
		return hostPattern{}, fmt.Errorf("host %q is invalid", h)
	}
	if h == "*" {
		return hostPattern{any: true}, nil
	}
	if strings.HasPrefix(h, "*.") {
		domain := h[2:]
		if !validDomain(domain) {
			return hostPattern{}, fmt.Errorf("wildcard host %q is invalid", h)
		}
		return hostPattern{subOf: domain}, nil
	}
	if strings.Contains(h, "*") {
		return hostPattern{}, fmt.Errorf("host %q has an unsupported wildcard; use *.domain", h)
	}
	if validDomain(h) {
		return hostPattern{exact: h}, nil
	}
	if a, err := netip.ParseAddr(h); err == nil {
		return hostPattern{exact: a.Unmap().String()}, nil
	}
	return hostPattern{}, fmt.Errorf("host %q is invalid", h)
}

func validateHostPattern(h string) error {
	_, err := compileHostPattern(h)
	return err
}

func validDomain(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	labels := strings.Split(h, ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 {
			return false
		}
		if l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, r := range l {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
				continue
			}
			return false
		}
	}
	return true
}

func parsePortRange(s string) (portRange, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return portRange{}, errors.New("port is empty")
	}
	parts := strings.Split(s, "-")
	if len(parts) > 2 {
		return portRange{}, fmt.Errorf("port range %q is invalid", s)
	}
	lo, err := strconv.Atoi(parts[0])
	if err != nil || lo < 1 || lo > 65535 {
		return portRange{}, fmt.Errorf("port %q is invalid", s)
	}
	hi := lo
	if len(parts) == 2 {
		hi, err = strconv.Atoi(parts[1])
		if err != nil || hi < 1 || hi > 65535 || hi < lo {
			return portRange{}, fmt.Errorf("port range %q is invalid", s)
		}
	}
	return portRange{lo: lo, hi: hi}, nil
}
