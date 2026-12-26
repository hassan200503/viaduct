// Package link implements the authenticated TLS connection used by the agent
// and client roles. It performs the token challenge-response and exposes frame
// reads and writes with deadlines.
package link

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/hassan200503/viaduct/internal/auth"
	"github.com/hassan200503/viaduct/internal/proto"
	"github.com/hassan200503/viaduct/internal/version"
)

const (
	dialTimeout      = 10 * time.Second
	authTimeout      = 10 * time.Second
	writeTimeout     = 30 * time.Second
	defaultHeartbeat = 20 * time.Second
	minHeartbeat     = 5 * time.Second
	maxHeartbeat     = 60 * time.Second
)

// AuthInfo is the relay's response to a successful authentication.
type AuthInfo struct {
	Heartbeat time.Duration
	// OK is the raw AuthOK message (includes node queue info when the peer
	// is an enrolled node).
	OK proto.AuthOK
}

// Conn is an authenticated, framed TLS connection to the relay.
type Conn struct {
	conn      *tls.Conn
	role      string
	sendMu    sync.Mutex
	heartbeat time.Duration
}

// Dial connects to the relay, verifies its certificate with tlsCfg, and
// authenticates with the supplied role token.
func Dial(ctx context.Context, tlsCfg *tls.Config, addr, role string, token []byte) (*Conn, AuthInfo, error) {
	return DialNode(ctx, tlsCfg, addr, role, token, "")
}

// DialNode is Dial with an enrolled-node identity. A non-empty nodeID makes
// the relay treat the connection as a wizard node (queued, failover-capable)
// rather than a legacy single agent.
func DialNode(ctx context.Context, tlsCfg *tls.Config, addr, role string, token []byte, nodeID string) (*Conn, AuthInfo, error) {
	return DialNodeKey(ctx, tlsCfg, addr, role, token, nodeID, "")
}

// DialNodeKey is DialNode with the node's end-to-end key id (for example
// "node-2" or "node-2@3" after rotation). The relay echoes the presented key
// id to the client in PEER_READY so the client derives the matching key.
func DialNodeKey(ctx context.Context, tlsCfg *tls.Config, addr, role string, token []byte, nodeID, keyID string) (*Conn, AuthInfo, error) {
	if len(token) != auth.TokenLen {
		return nil, AuthInfo{}, fmt.Errorf("link: token must be %d bytes", auth.TokenLen)
	}
	if role != "agent" && role != "client" {
		return nil, AuthInfo{}, fmt.Errorf("link: invalid role %q", role)
	}
	dialer := &net.Dialer{Timeout: dialTimeout, KeepAlive: 15 * time.Second}
	raw, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, AuthInfo{}, fmt.Errorf("link: dial relay: %w", err)
	}
	tc := tls.Client(raw, tlsCfg)
	hctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	if err := tc.HandshakeContext(hctx); err != nil {
		raw.Close()
		return nil, AuthInfo{}, fmt.Errorf("link: TLS handshake: %w", err)
	}
	if err := tc.SetDeadline(time.Now().Add(authTimeout)); err != nil {
		tc.Close()
		return nil, AuthInfo{}, err
	}
	info, err := authenticate(tc, role, token, nodeID, keyID)
	if err != nil {
		tc.Close()
		return nil, AuthInfo{}, err
	}
	if err := tc.SetDeadline(time.Time{}); err != nil {
		tc.Close()
		return nil, AuthInfo{}, err
	}
	return &Conn{conn: tc, role: role, heartbeat: info.Heartbeat}, info, nil
}

func authenticate(tc *tls.Conn, role string, token []byte, nodeID, keyID string) (AuthInfo, error) {
	nonce, err := auth.NewNonce()
	if err != nil {
		return AuthInfo{}, err
	}
	features := []string{proto.FeaturePolicyV1}
	hello := proto.Hello{
		Version: int(proto.Version), Role: role, Nonce: auth.Encode(nonce),
		NodeID: nodeID, KeyID: keyID, NodeInfo: selfInfo(), Features: features,
	}
	if err := proto.WriteFrame(tc, proto.Frame{
		Version: proto.Version, Type: proto.THello, Payload: proto.Marshal(hello),
	}); err != nil {
		return AuthInfo{}, fmt.Errorf("link: send hello: %w", err)
	}

	f, err := proto.ReadFrame(tc)
	if err != nil {
		return AuthInfo{}, fmt.Errorf("link: read auth challenge: %w", err)
	}
	if f.Type == proto.TAuthErr {
		return AuthInfo{}, authErrorFromFrame(f)
	}
	if f.Type != proto.TAuthChallenge || f.Channel != proto.ChannelControl {
		return AuthInfo{}, errors.New("link: relay did not send an auth challenge")
	}
	if len(f.Payload) > proto.MaxControlLen {
		return AuthInfo{}, errors.New("link: auth challenge too large")
	}
	var ch proto.AuthChallenge
	if err := proto.Unmarshal(f.Payload, &ch); err != nil {
		return AuthInfo{}, err
	}
	challenge, err := auth.DecodeEnvelope(ch.Challenge, auth.ChallengeLen)
	if err != nil {
		return AuthInfo{}, fmt.Errorf("link: bad auth challenge: %w", err)
	}

	proof := auth.Proof(token, role, challenge, nonce)
	resp := proto.AuthResponse{Proof: auth.Encode(proof)}
	if err := proto.WriteFrame(tc, proto.Frame{
		Version: proto.Version, Type: proto.TAuthResponse, Payload: proto.Marshal(resp),
	}); err != nil {
		return AuthInfo{}, fmt.Errorf("link: send auth response: %w", err)
	}

	f, err = proto.ReadFrame(tc)
	if err != nil {
		return AuthInfo{}, fmt.Errorf("link: read auth result: %w", err)
	}
	if len(f.Payload) > proto.MaxControlLen {
		return AuthInfo{}, errors.New("link: auth result too large")
	}
	switch f.Type {
	case proto.TAuthOK:
		var ok proto.AuthOK
		if err := proto.Unmarshal(f.Payload, &ok); err != nil {
			return AuthInfo{}, err
		}
		if ok.Version != int(proto.Version) {
			return AuthInfo{}, fmt.Errorf("link: relay protocol version %d", ok.Version)
		}
		hb := time.Duration(ok.HeartbeatSeconds) * time.Second
		if hb < minHeartbeat || hb > maxHeartbeat {
			hb = defaultHeartbeat
		}
		return AuthInfo{Heartbeat: hb, OK: ok}, nil
	case proto.TAuthErr:
		return AuthInfo{}, authErrorFromFrame(f)
	default:
		return AuthInfo{}, errors.New("link: unexpected auth reply")
	}
}

func authErrorFromFrame(f proto.Frame) error {
	if len(f.Payload) > proto.MaxControlLen {
		return errors.New("link: relay rejected authentication")
	}
	var ae proto.AuthErr
	if err := proto.Unmarshal(f.Payload, &ae); err != nil {
		return errors.New("link: relay rejected authentication")
	}
	if ae.Code == "" {
		ae.Code = "unknown"
	}
	return fmt.Errorf("link: relay rejected authentication (%s)", ae.Code)
}

// Heartbeat is the interval the relay advertised.
func (c *Conn) Heartbeat() time.Duration { return c.heartbeat }

// RemoteAddr returns the relay address.
func (c *Conn) RemoteAddr() string { return c.conn.RemoteAddr().String() }

// Read reads one frame, bounding the wait to three heartbeats.
func (c *Conn) Read() (proto.Frame, error) {
	if err := c.conn.SetReadDeadline(time.Now().Add(3 * c.heartbeat)); err != nil {
		return proto.Frame{}, err
	}
	return proto.ReadFrame(c.conn)
}

// Send writes one frame. It is safe for concurrent use.
func (c *Conn) Send(f proto.Frame) error {
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	if err := c.conn.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil {
		return err
	}
	return proto.WriteFrame(c.conn, f)
}

// SendJSON writes a control frame with a JSON payload.
func (c *Conn) SendJSON(typ proto.Type, channel uint32, v any) error {
	return c.Send(proto.Frame{
		Version: proto.Version, Type: typ, Channel: channel, Payload: proto.Marshal(v),
	})
}

// Close closes the underlying TLS connection.
func (c *Conn) Close() error { return c.conn.Close() }

// selfInfo builds the peer's advisory self-report carried in Hello. Failure
// to collect any field is fine: the info is dashboard-only, never load-bearing.
func selfInfo() *proto.NodeInfo {
	ni := &proto.NodeInfo{
		OS:       runtime.GOOS,
		Arch:     runtime.GOARCH,
		Version:  version.Version,
		PublicIP: publicIP(),
	}
	if h, err := os.Hostname(); err == nil {
		ni.Hostname = h
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok || ipn.IP.IsLoopback() || ipn.IP.IsLinkLocalUnicast() {
				continue
			}
			ni.IPs = append(ni.IPs, ipn.IP.String())
			if len(ni.IPs) >= 6 {
				break
			}
		}
	}
	return ni
}

// DefaultPublicIPLookupURL is the IP echo service used when the operator opts
// in to the advisory public-IP lookup.
const DefaultPublicIPLookupURL = "https://api.ipify.org"

// publicIPOptions is opt-in: by default Viaduct makes no third-party request
// to discover this machine's public address.
var publicIPOptions struct {
	mu      sync.Mutex
	enabled bool
	url     string
}

// SetPublicIPLookup enables or disables the opt-in public IP echo lookup used
// for the dashboard's advisory node address. An empty url uses the default
// service. Changing the setting clears the cached address.
func SetPublicIPLookup(enabled bool, url string) {
	publicIPOptions.mu.Lock()
	defer publicIPOptions.mu.Unlock()
	if publicIPOptions.enabled != enabled || publicIPOptions.url != url {
		pubIPCache.mu.Lock()
		pubIPCache.ip, pubIPCache.at = "", time.Time{}
		pubIPCache.mu.Unlock()
	}
	publicIPOptions.enabled = enabled
	publicIPOptions.url = url
}

// pubIPCache remembers the last successfully observed public address so a
// reconnecting node does not hammer the echo service during network flaps.
var pubIPCache struct {
	mu sync.Mutex
	ip string
	at time.Time
}

// publicIP best-effort fetches this machine's internet-facing address from an
// IP echo service. Every failure is non-fatal: the field is advisory and the
// relay renders an empty address as "-", so a node behind a blocked egress
// still registers with everything else it knows about itself. A stale value
// from a previous successful fetch is preferred over an empty one. The lookup
// is off unless the operator opts in, and then uses the configured URL.
func publicIP() string {
	publicIPOptions.mu.Lock()
	enabled, target := publicIPOptions.enabled, publicIPOptions.url
	publicIPOptions.mu.Unlock()
	if !enabled {
		return ""
	}
	if target == "" {
		target = DefaultPublicIPLookupURL
	}
	pubIPCache.mu.Lock()
	defer pubIPCache.mu.Unlock()
	if pubIPCache.ip != "" && time.Since(pubIPCache.at) < time.Hour {
		return pubIPCache.ip
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(target)
	if err != nil {
		return pubIPCache.ip
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64))
	if err != nil {
		return pubIPCache.ip
	}
	ip := strings.TrimSpace(string(body))
	if net.ParseIP(ip) == nil {
		return pubIPCache.ip
	}
	pubIPCache.ip, pubIPCache.at = ip, time.Now()
	return ip
}
