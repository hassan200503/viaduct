package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/hassan200503/viaduct/internal/policy"
	"github.com/hassan200503/viaduct/internal/proto"
)

const (
	dnsLookupTimeout    = 5 * time.Second
	maxPolicyCandidates = 16
)

// dialCandidate is one resolved address for a target. dialIP keeps an IPv6
// zone for the socket; policyIP is the normalized address given to policy.
type dialCandidate struct {
	dialIP   string
	policyIP string
}

// setPolicyMode resets policy state for a new relay connection. Enabling
// enforcement always starts without an engine so the agent fails closed until
// the relay pushes the current snapshot.
func (a *Agent) setPolicyMode(enforced bool) {
	a.policyMu.Lock()
	defer a.policyMu.Unlock()
	a.policyEnforced = enforced
	a.policyEngine = nil
	a.policyDigest = ""
	a.resetPolicyPendingLocked()
	if enforced {
		a.log.Info("relay requires egress policy; waiting for snapshot")
	}
}

// currentPolicy returns the enforcement mode, the compiled engine (nil until a
// snapshot has been applied) and its digest.
func (a *Agent) currentPolicy() (enforced bool, engine *policy.Engine, digest string) {
	a.policyMu.RLock()
	defer a.policyMu.RUnlock()
	return a.policyEnforced, a.policyEngine, a.policyDigest
}

func (a *Agent) resetPolicyPendingLocked() {
	a.policyPendingDigest = ""
	a.policyPendingSeq = 0
	a.policyPending = nil
}

func validPolicyDigest(d string) bool {
	if len(d) != 64 {
		return false
	}
	for i := 0; i < len(d); i++ {
		c := d[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// applyPolicyChunk assembles one POLICY snapshot across chunks, verifies its
// SHA-256 digest, compiles it, and swaps the engine atomically. Any error
// leaves the previous engine untouched; the tunnel handler closes the
// connection so the relay resends a complete snapshot.
func (a *Agent) applyPolicyChunk(chunk proto.PolicyChunk) error {
	if !validPolicyDigest(chunk.Digest) {
		return errors.New("invalid policy digest")
	}
	if len(chunk.Data) == 0 || len(chunk.Data) > proto.MaxPolicyChunk {
		return errors.New("invalid policy chunk size")
	}
	if chunk.Seq < 0 {
		return errors.New("invalid policy chunk sequence")
	}
	a.policyMu.Lock()
	defer a.policyMu.Unlock()
	if !a.policyEnforced {
		// Relays that do not enforce policy do not send snapshots; ignore
		// stragglers rather than tearing down a working tunnel.
		return nil
	}
	if chunk.Seq == 0 {
		// A new snapshot always starts at sequence zero.
		a.policyPendingDigest = chunk.Digest
		a.policyPendingSeq = 0
		a.policyPending = nil
	} else if a.policyPendingDigest != chunk.Digest || a.policyPendingSeq != chunk.Seq || len(a.policyPending) == 0 {
		a.resetPolicyPendingLocked()
		return fmt.Errorf("unexpected policy chunk %d", chunk.Seq)
	}
	if len(a.policyPending)+len(chunk.Data) > proto.MaxPolicySize {
		a.resetPolicyPendingLocked()
		return errors.New("policy snapshot is too large")
	}
	a.policyPending = append(a.policyPending, chunk.Data...)
	if !chunk.Last {
		a.policyPendingSeq++
		return nil
	}
	data := append([]byte(nil), a.policyPending...)
	digest := chunk.Digest
	a.resetPolicyPendingLocked()
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != digest {
		return errors.New("policy digest mismatch")
	}
	set, err := policy.Parse(data)
	if err != nil {
		return err
	}
	engine, err := policy.New(set, nil)
	if err != nil {
		return err
	}
	a.policyEngine = engine
	a.policyDigest = digest
	a.log.Info("egress policy applied", "digest", digest, "rules", engine.RuleCount(), "bytes", len(data))
	return nil
}

// resolveTarget turns a requested host into dial candidates. IP literals
// bypass DNS. Hostnames are resolved once, IPv4 candidates first, deduplicated
// and capped; the same candidate list is evaluated and dialed so the policy
// decision and the socket cannot disagree about the destination address.
func resolveTarget(host string, resolver *net.Resolver) ([]dialCandidate, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		a = a.Unmap()
		return []dialCandidate{{dialIP: a.String(), policyIP: a.WithZone("").String()}}, nil
	}
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	ctx, cancel := context.WithTimeout(context.Background(), dnsLookupTimeout)
	defer cancel()
	addrs, err := resolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	var v4, v6 []dialCandidate
	seen := make(map[string]bool, len(addrs))
	for _, a := range addrs {
		if !a.IsValid() {
			continue
		}
		a = a.Unmap()
		dialIP := a.String()
		if seen[dialIP] {
			continue
		}
		seen[dialIP] = true
		cand := dialCandidate{dialIP: dialIP, policyIP: a.WithZone("").String()}
		if a.Is4() {
			v4 = append(v4, cand)
		} else {
			v6 = append(v6, cand)
		}
	}
	out := append(v4, v6...)
	if len(out) == 0 {
		return nil, fmt.Errorf("lookup %s: no addresses", host)
	}
	if len(out) > maxPolicyCandidates {
		out = out[:maxPolicyCandidates]
	}
	return out, nil
}

// evaluateCandidates applies the policy to every resolved address. An explicit
// deny on any candidate blocks the whole open; otherwise the first allowed
// candidate is dialed. When no candidate is allowed, the default-deny verdict
// from the first candidate is returned.
func evaluateCandidates(subjects []string, host string, port int, network string, cands []dialCandidate, engine *policy.Engine) (policy.Decision, dialCandidate, string) {
	var firstAllow *policy.Decision
	allowCand := dialCandidate{}
	allowIP := ""
	var defaultDeny *policy.Decision
	denyIP := ""
	for _, cand := range cands {
		d := engine.Check(policy.Request{
			Subjects: subjects,
			Host:     host,
			IP:       cand.policyIP,
			Port:     port,
			Protocol: network,
		})
		if !d.Allow && d.RuleID != "" {
			// An explicit deny on any resolved address blocks the whole open.
			return d, cand, cand.policyIP
		}
		if d.Allow {
			if firstAllow == nil {
				dd := d
				firstAllow = &dd
				allowCand = cand
				allowIP = cand.policyIP
			}
			continue
		}
		if defaultDeny == nil {
			dd := d
			defaultDeny = &dd
			denyIP = cand.policyIP
		}
	}
	if firstAllow != nil {
		return *firstAllow, allowCand, allowIP
	}
	if defaultDeny == nil {
		d := engine.Check(policy.Request{Subjects: subjects, Host: host, Port: port, Protocol: network})
		return d, dialCandidate{}, ""
	}
	return *defaultDeny, dialCandidate{}, denyIP
}
