package client

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

const (
	// directDialTimeout bounds the fallback dial. The direct path exists to
	// keep the client online when the node path cannot open a stream, not to
	// wait as long as the tunnel would.
	directDialTimeout = 10 * time.Second
)

// Vars so tests can shrink the wait; production values are the defaults.
var (
	// tunnelWait bounds how long a new connection waits for a reconnecting
	// tunnel before falling back to the direct path. It covers the first two
	// reconnect backoff steps (~1s, ~2s), so a momentary relay flap does not
	// silently bypass the nodes.
	tunnelWait = 4 * time.Second
	retryDelay = 200 * time.Millisecond
	// tunnelFailureCooldown keeps new connections on the direct path for a
	// short time after a tunnel open stalls, so one bad node cannot make
	// every browser request wait for the tunnel timeout. Normal health
	// checks re-enable the tunnel automatically once it works again.
	tunnelFailureCooldown = 8 * time.Second
	// relayStatusFreshWindow is how long a relay STATUS snapshot remains
	// usable for path decisions. The relay pushes one every 2 seconds.
	relayStatusFreshWindow = 10 * time.Second
	// nodeEgressFreshWindow is how old an agent's egress verdict may be and
	// still prove the node has no internet.
	nodeEgressFreshWindow = 15 * time.Second
)

var (
	errNodeUnavailable      = errors.New("egress node is not connected")
	errNodeNoInternet       = errors.New("egress node has no internet")
	errTunnelCooldown       = errors.New("tunnel failed recently")
	errEgressPolicyEnforced = errors.New("egress policy is enforced; direct fallback is disabled")
)

// proxyStream is one established connection to a target, through the tunnel
// or directly. Exactly one of ch/direct is set.
type proxyStream struct {
	t      *tunnel
	ch     *channel
	direct net.Conn
	c      *Client
	once   sync.Once
}

// openStream applies the client connect policy. Tunnel-first is the default:
// it waits briefly for a reconnecting tunnel and only then falls back. A
// tunnel open that fails (agent offline, target unreachable through the node)
// also falls back, so a node-side outage cannot take the client offline while
// its own internet still works.
func (c *Client) openStream(local net.Conn, host string, port int) (*proxyStream, error) {
	var lastErr error = errNotReady
	if c.cfg.TunnelEnabled() && c.shouldTryTunnel() {
		deadline := time.Now().Add(tunnelWait)
		for {
			if c.cfg.DirectEnabled() && !c.policyEnforcedNow() {
				if c.tunnelCooldownActive() {
					lastErr = errTunnelCooldown
					break
				}
				if c.connected.Load() && !c.sessionActive.Load() && c.relaySaysNoTunnel() {
					lastErr = errNodeUnavailable
					break
				}
				if c.activeNodeEgressDown() {
					lastErr = errNodeNoInternet
					break
				}
			}
			t := c.currentTunnel()
			if t != nil {
				ch, err := t.open(local, host, port)
				if err == nil {
					c.tunnelDownUntil.Store(0)
					c.setTrafficPath("tunnel", "")
					return &proxyStream{t: t, ch: ch, c: c}, nil
				}
				if reason, denied := policyDenied(err); denied {
					// The agent evaluated the egress policy and refused this
					// destination. Falling back to the PC's direct path would
					// bypass the policy, so the denial is final.
					if reason == "" {
						reason = "not allowed by policy"
					}
					target := net.JoinHostPort(host, strconv.Itoa(port))
					c.events.Add("warn", "Egress policy denied %s: %s", target, reason)
					c.log.Info("egress policy denied", "host", host, "port", port, "reason", reason)
					return nil, err
				}
				lastErr = err
				if c.cfg.DirectEnabled() && !c.policyEnforcedNow() && tripTunnelBreaker(err) {
					c.tunnelDownUntil.Store(time.Now().Add(tunnelFailureCooldown).UnixNano())
				}
				if !retryableTunnelError(err) {
					break
				}
			}
			if time.Now().After(deadline) {
				break
			}
			time.Sleep(retryDelay)
		}
	}
	if !c.cfg.DirectEnabled() {
		return nil, lastErr
	}
	if c.policyEnforcedNow() {
		// The relay reports an active egress policy, so the direct path would
		// bypass it. Stay on the tunnel (or fail) while that status is fresh.
		if lastErr != nil && !errors.Is(lastErr, errNotReady) {
			return nil, fmt.Errorf("%w: %v", errEgressPolicyEnforced, lastErr)
		}
		return nil, errEgressPolicyEnforced
	}
	d := &net.Dialer{Timeout: directDialTimeout, KeepAlive: 15 * time.Second}
	remote, err := d.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		if lastErr != nil && !errors.Is(err, lastErr) {
			return nil, fmt.Errorf("%w; direct: %v", lastErr, err)
		}
		return nil, err
	}
	c.fallbackConns.Add(1)
	c.fallbackActive.Add(1)
	reason := fallbackReason(lastErr)
	c.setTrafficPath("pc_direct", reason)
	c.log.Debug("direct fallback", "host", host, "port", port, "reason", reason)
	return &proxyStream{direct: remote, c: c}, nil
}

// shouldTryTunnel applies the fast-path rules that keep the client online
// when the egress node is gone or has no internet. Strict mode (direct
// disabled) never skips the tunnel.
func (c *Client) shouldTryTunnel() bool {
	if c.policyEnforcedNow() {
		// No direct path is available while policy is enforced, so the
		// direct fast paths below must not skip the tunnel.
		return true
	}
	if c.cfg.DirectEnabled() {
		if c.tunnelCooldownActive() {
			return false
		}
		if !c.connected.Load() && !c.sessionActive.Load() {
			return false
		}
		if c.activeNodeEgressDown() {
			return false
		}
	}
	return true
}

func (c *Client) tunnelCooldownActive() bool {
	until := c.tunnelDownUntil.Load()
	return until > 0 && time.Now().UnixNano() < until
}

// relaySaysNoTunnel uses the relay's fresh status to skip the reconnect wait
// when the active egress node is disconnected or not paired.
func (c *Client) relaySaysNoTunnel() bool {
	st, at := c.relaySnapshotAt()
	if st == nil || at.IsZero() || time.Since(at) > relayStatusFreshWindow {
		return false
	}
	return !st.AgentConnected || !st.Paired
}

// activeNodeEgressDown reports a fresh relay status where the active egress
// node says its own internet probes fail. The node can still hold the relay
// TCP connection while its uplink is down; without this check every new
// connection would wait for a dial timeout before falling back.
func (c *Client) activeNodeEgressDown() bool {
	st, at := c.relaySnapshotAt()
	if st == nil || at.IsZero() || time.Since(at) > relayStatusFreshWindow {
		return false
	}
	if st.Agent == nil || st.Agent.EgressOK == nil || *st.Agent.EgressOK {
		return false
	}
	if st.Agent.EgressCheckedAt != nil && !st.Agent.EgressCheckedAt.IsZero() && !st.GeneratedAt.IsZero() {
		if st.GeneratedAt.Sub(*st.Agent.EgressCheckedAt) > nodeEgressFreshWindow {
			return false
		}
	}
	return true
}

// policyEnforcedNow reports whether the relay's fresh status says egress
// policy is enforced. While true the client must not use the direct path,
// because that would bypass the agent's policy decision. A missing or stale
// snapshot (relay unreachable) keeps the online-first direct fallback.
func (c *Client) policyEnforcedNow() bool {
	st, at := c.relaySnapshotAt()
	if st == nil || at.IsZero() || time.Since(at) > relayStatusFreshWindow {
		return false
	}
	return st.Policy != nil && st.Policy.Enforced
}

func tripTunnelBreaker(err error) bool {
	return errors.Is(err, errOpenTimeout) || errors.Is(err, errTunnelClosed) || errors.Is(err, errNotReady)
}

// policyDenied reports whether err is the agent's egress policy denial and
// returns the reason from the policy decision.
func policyDenied(err error) (string, bool) {
	var oe *openError
	if errors.As(err, &oe) && oe.code == "policy_denied" {
		return oe.msg, true
	}
	return "", false
}

func fallbackReason(err error) string {
	switch {
	case errors.Is(err, errNodeNoInternet):
		return "egress node has no internet"
	case errors.Is(err, errNodeUnavailable):
		return "egress node is not connected"
	case errors.Is(err, errTunnelCooldown):
		return "tunnel failed recently"
	case errors.Is(err, errNotReady):
		return "tunnel is not ready"
	case errors.Is(err, errOpenTimeout):
		return "tunnel open timed out"
	case errors.Is(err, errTunnelClosed):
		return "tunnel closed"
	case err != nil:
		return shortErr(err)
	default:
		return "node path unavailable"
	}
}

// setTrafficPath records and announces user-visible path transitions so a
// silent privacy change (egress tunnel to direct) is always visible in the
// dashboard and event log.
func (c *Client) setTrafficPath(path, reason string) {
	c.pathMu.Lock()
	old := c.activePath
	changed := old != path || (path == "pc_direct" && c.pathReason != reason)
	if changed {
		c.activePath = path
		c.pathReason = reason
	}
	c.pathMu.Unlock()
	if !changed {
		return
	}
	if path == "tunnel" {
		c.events.Add("info", "Traffic path: egress node tunnel")
		c.log.Info("traffic path", "path", path, "from", old)
		return
	}
	c.events.Add("warn", "Egress node unavailable (%s); using direct internet", reason)
	c.log.Warn("traffic path", "path", path, "reason", reason, "from", old)
}

func (c *Client) trafficPath() (string, string) {
	c.pathMu.Lock()
	defer c.pathMu.Unlock()
	path := c.activePath
	if path == "" {
		path = "idle"
	}
	return path, c.pathReason
}

func retryableTunnelError(err error) bool {
	return errors.Is(err, errNotReady) || errors.Is(err, errTunnelClosed)
}

// pump relays bytes between the local client connection and the stream. For
// a tunnel stream it drives the existing tunnel pump; a direct stream is
// copied in both directions with half-close support.
func (s *proxyStream) pump(local net.Conn, br *bufio.Reader, prefix []byte) {
	if s.ch != nil {
		go s.t.pumpLocalFrom(s.ch, br, prefix)
		return
	}
	go s.pumpDirect(local, br, prefix)
}

func (s *proxyStream) pumpDirect(local net.Conn, br *bufio.Reader, prefix []byte) {
	defer s.close()
	if len(prefix) > 0 {
		if err := writeFull(s.direct, prefix); err != nil {
			return
		}
		s.c.bytesUp.Add(uint64(len(prefix)))
	}
	done := make(chan struct{})
	go func() {
		n, _ := io.Copy(s.direct, br)
		if n > 0 {
			s.c.bytesUp.Add(uint64(n))
		}
		closeWrite(s.direct)
		close(done)
	}()
	n, _ := io.Copy(local, s.direct)
	if n > 0 {
		s.c.bytesDown.Add(uint64(n))
	}
	closeWrite(local)
	<-done
}

func closeWrite(conn net.Conn) {
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.CloseWrite()
	}
}

// close releases the stream. For a tunnel stream the channel owns the local
// connection; for a direct stream this method owns both sockets.
func (s *proxyStream) close() {
	s.once.Do(func() {
		if s.ch != nil {
			s.ch.close()
			return
		}
		if s.direct != nil {
			_ = s.direct.Close()
			s.c.fallbackActive.Add(-1)
		}
	})
}
