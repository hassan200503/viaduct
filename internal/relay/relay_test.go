package relay

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hassan200503/viaduct/internal/auth"
	"github.com/hassan200503/viaduct/internal/certgen"
	"github.com/hassan200503/viaduct/internal/config"
	"github.com/hassan200503/viaduct/internal/enroll"
	"github.com/hassan200503/viaduct/internal/link"
	"github.com/hassan200503/viaduct/internal/proto"
	"github.com/hassan200503/viaduct/internal/status"
)

func discardLogger() *slog.Logger {
	if os.Getenv("VIADUCT_TEST_LOGS") != "" {
		return slog.New(slog.NewTextHandler(os.Stderr, nil))
	}
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// --- helpers -----------------------------------------------------------------

// waitListening blocks until addr accepts a TCP connection. Run binds its
// listeners in a background goroutine, so a test that dials right after
// start can otherwise hit "connection refused" before the bind happens.
func waitListening(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			conn.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("listener %s never accepted a connection: %v", addr, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("freePort: %v", err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

type fixture struct {
	srv        *Server
	relayAddr  string
	healthURL  string
	clientTok  []byte
	cancel     context.CancelFunc
	done       chan error
	stopOnce   sync.Once
	dir        string
	svc        *enroll.Service
	clientCert struct{ ca, cert, key string }
	agentCert  struct{ ca, cert, key string }
}

// stop shuts the relay down and waits for its final flush (including
// presence diagnostics) to complete. Safe to call more than once and from
// test cleanup.
func (f *fixture) stop() {
	f.stopOnce.Do(func() {
		f.cancel()
		select {
		case <-f.done:
		case <-time.After(5 * time.Second):
		}
	})
}

// startRelay builds a full relay (mTLS + enrollment + wizard) on ephemeral
// ports and runs it in the background.
func startRelay(t *testing.T, withEnroll bool) *fixture {
	t.Helper()
	return startRelayAt(t, t.TempDir(), withEnroll)
}

// startRelayWith is startRelay plus a hook to adjust the config before the
// relay starts (health timings, policy).
func startRelayWith(t *testing.T, withEnroll bool, mutate func(*config.RelayConfig)) *fixture {
	t.Helper()
	return startRelayWithAt(t, t.TempDir(), withEnroll, mutate)
}

// startRelayAt is startRelay with a caller-owned state directory, so a test
// can restart the relay on the same state (tokens.json, presence.json).
func startRelayAt(t *testing.T, dir string, withEnroll bool) *fixture {
	t.Helper()
	return startRelayWithAt(t, dir, withEnroll, nil)
}

func startRelayWithAt(t *testing.T, dir string, withEnroll bool, mutate func(*config.RelayConfig)) *fixture {
	t.Helper()
	ca, err := certgen.NewCA("viaduct-test")
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	caCert := write("ca.pem", ca.CertPEM)
	caKey := write("ca-key.pem", ca.KeyPEM)
	relayLeaf, err := ca.NewLeaf(certgen.LeafOptions{
		CommonName: "viaduct-relay", Server: true,
		DNSNames: []string{"localhost"}, IPs: []net.IP{net.ParseIP("127.0.0.1")},
	})
	if err != nil {
		t.Fatalf("relay leaf: %v", err)
	}
	relayCert := write("relay.pem", relayLeaf.CertPEM)
	relayKey := write("relay-key.pem", relayLeaf.KeyPEM)

	agentShared := make([]byte, 32)
	clientShared := make([]byte, 32)
	for i := range agentShared {
		agentShared[i] = byte('a')
		clientShared[i] = byte('c')
	}

	dataPort, healthPort := freePort(t), freePort(t)
	cfg := &config.RelayConfig{
		Role:         "relay",
		Listen:       fmt.Sprintf("127.0.0.1:%d", dataPort),
		HealthListen: fmt.Sprintf("127.0.0.1:%d", healthPort),
		TLS:          config.TLSFiles{CA: caCert, Cert: relayCert, Key: relayKey},
		AgentToken:   auth.Encode(agentShared),
		ClientToken:  auth.Encode(clientShared),
		LogLevel:     "error",
	}
	if withEnroll {
		cfg.Enroll = &config.EnrollConfig{
			BaseURL:    "https://wiz.example.test",
			RelayAddr:  fmt.Sprintf("127.0.0.1:%d", dataPort),
			ServerName: "localhost",
			CACert:     caCert,
			CAKey:      caKey,
			E2EKey:     auth.Encode(make([]byte, 32)),
			StateFile:  filepath.Join(dir, "tokens.json"),
			MaxNodes:   16,
			BinDir:     filepath.Join(dir, "bin"),
		}
	}
	if mutate != nil {
		mutate(cfg)
	}
	logger := discardLogger()
	srv, err := New(cfg, logger)
	if err != nil {
		t.Fatalf("relay.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Run(ctx) }()
	waitListening(t, cfg.Listen)
	waitListening(t, cfg.HealthListen)

	f := &fixture{
		srv:       srv,
		relayAddr: cfg.Listen,
		healthURL: fmt.Sprintf("http://127.0.0.1:%d", healthPort),
		clientTok: clientShared,
		cancel:    cancel,
		done:      done,
		dir:       dir,
	}
	if withEnroll {
		f.svc = srv.enroll
	}

	// Client-side TLS material (CN=client) and a legacy agent leaf (CN=agent).
	clientLeaf, err := ca.NewLeaf(certgen.LeafOptions{CommonName: "client"})
	if err != nil {
		t.Fatalf("client leaf: %v", err)
	}
	f.clientCert.ca = write("client-ca.pem", ca.CertPEM)
	f.clientCert.cert = write("client.pem", clientLeaf.CertPEM)
	f.clientCert.key = write("client-key.pem", clientLeaf.KeyPEM)
	agentLeaf, err := ca.NewLeaf(certgen.LeafOptions{CommonName: "agent"})
	if err != nil {
		t.Fatalf("agent leaf: %v", err)
	}
	f.agentCert.ca = write("agent-ca.pem", ca.CertPEM)
	f.agentCert.cert = write("agent.pem", agentLeaf.CertPEM)
	f.agentCert.key = write("agent-key.pem", agentLeaf.KeyPEM)

	t.Cleanup(func() { f.stop() })
	return f
}

// dialAgent connects an enrolled node, retrying until the listener is up.
// Like a real node's heartbeat, the connection is proven alive with a
// PING/PONG round trip before it is returned; a socket that dies instantly
// (observed rarely on Windows loopback under rapid reruns) is retried.
func dialAgent(t *testing.T, f *fixture, cfg *enroll.NodeConfig, files tlsFiles) *link.Conn {
	t.Helper()
	tlsCfg, err := certgen.ClientTLSConfig(files.cert, files.key, files.ca, "localhost")
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		lnk, _, err := link.DialNode(context.Background(), tlsCfg, f.relayAddr, "agent", nodeTokenBytes(t, cfg), cfg.NodeID)
		if err == nil {
			if pingAlive(t, lnk) {
				return lnk
			}
			lnk.Close()
		}
		if time.Now().After(deadline) {
			t.Fatalf("agent dial: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// pingAlive proves a link works with one PING/PONG exchange.
func pingAlive(t *testing.T, lnk *link.Conn) bool {
	t.Helper()
	if err := lnk.Send(proto.Frame{Version: proto.Version, Type: proto.TPing, Channel: proto.ChannelControl}); err != nil {
		return false
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		if time.Now().After(deadline) {
			return false
		}
		frm, err := lnk.Read()
		if err != nil {
			return false
		}
		if frm.Type == proto.TPong {
			return true
		}
	}
}

// nodeKeeper mimics a production node: it dials the relay and redials forever
// (backoff 100 ms) until stopped, so a Windows-loopback socket flap in the
// test process self-heals exactly as it would for a real device.
type nodeKeeper struct {
	cfg     *enroll.NodeConfig
	files   tlsFiles
	f       *fixture
	stop    chan struct{}
	current atomic.Pointer[link.Conn]
}

func startNodeKeeper(t *testing.T, f *fixture, cfg *enroll.NodeConfig, files tlsFiles) *nodeKeeper {
	k := &nodeKeeper{cfg: cfg, files: files, f: f, stop: make(chan struct{})}
	go k.loop(t)
	// Wait for the node to be registered as CONNECTED (an enrolled-but-
	// offline node also appears in the registry, so the state must differ
	// from "offline" here).
	f.pollStatus(t, func(s status.RelayStatus) bool {
		for _, n := range s.Nodes {
			if n.ID == cfg.NodeID && n.State != "offline" {
				return true
			}
		}
		return false
	})
	return k
}

func (k *nodeKeeper) loop(t *testing.T) {
	for {
		select {
		case <-k.stop:
			return
		default:
		}
		lnk := dialAgent(t, k.f, k.cfg, k.files)
		k.current.Store(lnk)
		for {
			if _, err := lnk.Read(); err != nil {
				break
			}
		}
		select {
		case <-k.stop:
			return
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func (k *nodeKeeper) close() {
	close(k.stop)
	if c := k.current.Load(); c != nil {
		c.Close()
	}
}

func nodeTokenBytes(t *testing.T, cfg *enroll.NodeConfig) []byte {
	t.Helper()
	b, err := auth.DecodeEnvelope(cfg.Token, auth.TokenLen)
	if err != nil {
		t.Fatalf("node token: %v", err)
	}
	return b
}

type tlsFiles struct{ ca, cert, key string }

func (f *fixture) enrollNode(t *testing.T, token string) (*enroll.NodeConfig, tlsFiles) {
	t.Helper()
	cfg, err := f.svc.Enroll(token)
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	write := func(name, data string) string {
		p := filepath.Join(f.dir, name)
		if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	files := tlsFiles{
		ca:   write(cfg.NodeID+"-ca.pem", cfg.CA),
		cert: write(cfg.NodeID+"-cert.pem", cfg.Cert),
		key:  write(cfg.NodeID+"-key.pem", cfg.Key),
	}
	return cfg, files
}

// status fetches the relay's /status.
func (f *fixture) status(t *testing.T) status.RelayStatus {
	t.Helper()
	resp, err := http.Get(f.healthURL + "/status")
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	defer resp.Body.Close()
	var st status.RelayStatus
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	return st
}

// pollStatus waits until cond is true.
func (f *fixture) pollStatus(t *testing.T, cond func(status.RelayStatus) bool) status.RelayStatus {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		st := f.status(t)
		if cond(st) {
			return st
		}
		if time.Now().After(deadline) {
			t.Fatalf("status condition not met; last: paired=%v nodes=%+v",
				st.Paired, st.Nodes)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func dialClient(t *testing.T, f *fixture) *link.Conn {
	t.Helper()
	tlsCfg, err := certgen.ClientTLSConfig(f.clientCert.cert, f.clientCert.key, f.clientCert.ca, "localhost")
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		lnk, _, err := link.Dial(context.Background(), tlsCfg, f.relayAddr, "client", f.clientTok)
		if err == nil {
			return lnk
		}
		if time.Now().After(deadline) {
			t.Fatalf("client dial: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// --- tests -------------------------------------------------------------------

func TestNodeQueueAndFailover(t *testing.T) {
	f := startRelay(t, true)

	tokens, err := f.svc.Mint(2)
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	cfg1, files1 := f.enrollNode(t, tokens[0])
	cfg2, files2 := f.enrollNode(t, tokens[1])

	// Node 1 arrives first: it must become ACTIVE. Node 2 is already
	// enrolled but has never connected: it stays visible as offline.
	agent1 := dialAgent(t, f, cfg1, files1)
	st := f.pollStatus(t, func(s status.RelayStatus) bool {
		return s.Nodes[0].ID == "node-1" && s.Nodes[0].State == "active" &&
			isOffline(s, "node-2")
	})
	if !st.AgentConnected {
		t.Fatal("active node must count as agent_connected")
	}

	// Node 2 arrives while node 1 is active: it must QUEUE, not evict.
	agent2 := dialAgent(t, f, cfg2, files2)
	f.pollStatus(t, func(s status.RelayStatus) bool {
		return len(s.Nodes) == 2 &&
			s.Nodes[0].ID == "node-1" && s.Nodes[0].State == "active" &&
			s.Nodes[1].ID == "node-2" && s.Nodes[1].State == "standby" &&
			s.Nodes[1].QueuePosition == 1
	})

	// The active node goes offline: node 2 must be promoted automatically,
	// and node 1 stays visible as offline.
	_ = agent1.Close()
	f.pollStatus(t, func(s status.RelayStatus) bool {
		return s.Nodes[0].ID == "node-2" && s.Nodes[0].State == "active" &&
			isOffline(s, "node-1")
	})

	// A client arriving after failover pairs with the PROMOTED node.
	client := dialClient(t, f)
	defer client.Close()
	st = f.pollStatus(t, func(s status.RelayStatus) bool {
		return s.Paired && s.ClientConnected
	})
	if !st.AgentConnected {
		t.Fatal("after pairing, agent_connected must be true")
	}

	// The promoted node going offline leaves the relay with no active node;
	// both enrolled devices stay visible in the registry as offline.
	_ = agent2.Close()
	f.pollStatus(t, func(s status.RelayStatus) bool {
		return !s.Paired && len(s.Nodes) == 2 &&
			isOffline(s, "node-1") && isOffline(s, "node-2")
	})
}

func TestLegacyAnonymousAgentStillReplaces(t *testing.T) {
	f := startRelay(t, true)

	// An enrolled node is active.
	tokens, _ := f.svc.Mint(1)
	cfg1, files1 := f.enrollNode(t, tokens[0])
	agent1 := dialAgent(t, f, cfg1, files1)
	defer agent1.Close()
	f.pollStatus(t, func(s status.RelayStatus) bool {
		return len(s.Nodes) == 1 && s.Nodes[0].State == "active"
	})

	// A legacy anonymous agent (shared token, no NodeID, CN=agent cert) must
	// still take the slot: single-agent deployments behave exactly as before
	// the wizard existed.
	shared := bytes.Repeat([]byte{'a'}, 32)
	tlsCfg, err := certgen.ClientTLSConfig(f.agentCert.cert, f.agentCert.key, f.agentCert.ca, "localhost")
	if err != nil {
		t.Fatal(err)
	}
	legacy, _, err := link.Dial(context.Background(), tlsCfg, f.relayAddr, "agent", shared)
	if err != nil {
		t.Fatalf("legacy dial: %v", err)
	}
	defer legacy.Close()
	// The legacy agent replaced the enrolled active node; no node is queued,
	// and the replaced node's enrollment stays visible as offline.
	f.pollStatus(t, func(s status.RelayStatus) bool {
		return s.AgentConnected && len(s.Nodes) == 1 && isOffline(s, "node-1")
	})
}

func TestClientWithNodeIDRejected(t *testing.T) {
	f := startRelay(t, false)
	tlsCfg, err := certgen.ClientTLSConfig(f.clientCert.cert, f.clientCert.key, f.clientCert.ca, "localhost")
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = link.DialNode(context.Background(), tlsCfg, f.relayAddr, "client", f.clientTok, "node-1")
	if err == nil {
		t.Fatal("client with node id must be rejected")
	}
}

// TestFailoverReestablishesPairingWithLiveClient pins the live-client failover
// contract: when the active node dies, the promoted standby and the connected
// client are re-paired immediately (PEER_READY both ways) — the tunnel must
// NOT wait for the client to re-dial its relay link.
func TestFailoverReestablishesPairingWithLiveClient(t *testing.T) {
	f := startRelay(t, true)

	tokens, err := f.svc.Mint(2)
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	cfg1, files1 := f.enrollNode(t, tokens[0])
	cfg2, files2 := f.enrollNode(t, tokens[1])

	agent1 := dialAgent(t, f, cfg1, files1)
	f.pollStatus(t, func(s status.RelayStatus) bool {
		return s.Nodes[0].ID == "node-1" && s.Nodes[0].State == "active" &&
			isOffline(s, "node-2")
	})
	// Node 2 waits in the standby queue while the client is already paired
	// to node 1 — the exact live-client configuration the dashboard runs in.
	agent2 := dialAgent(t, f, cfg2, files2)
	defer agent2.Close()
	f.pollStatus(t, func(s status.RelayStatus) bool {
		return len(s.Nodes) == 2 && s.Nodes[1].State == "standby"
	})
	client := dialClient(t, f)
	defer client.Close()
	f.pollStatus(t, func(s status.RelayStatus) bool { return s.Paired })

	// Client must see PEER_READY arrive again after the failover.
	ready := make(chan struct{}, 4)
	go func() {
		for i := 0; i < 32; i++ {
			frm, err := client.Read()
			if err != nil {
				return
			}
			if frm.Type == proto.TPeerReady {
				ready <- struct{}{}
				return
			}
		}
	}()

	_ = agent1.Close()
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("client did not receive PEER_READY after automatic failover")
	}
	f.pollStatus(t, func(s status.RelayStatus) bool {
		return s.Paired && len(s.Nodes) == 2 && s.Nodes[0].ID == "node-2" &&
			s.Nodes[0].State == "active" && isOffline(s, "node-1")
	})
}

// TestForceSwitchMostRecent pins the dashboard switch semantics: CONTROL
// switch_node with an empty target promotes the MOST RECENTLY connected
// standby, closes the old active node, and re-pairs the live client.
func TestForceSwitchMostRecent(t *testing.T) {
	f := startRelay(t, true)

	tokens, err := f.svc.Mint(3)
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	keepers := make([]*nodeKeeper, 3)
	for i := 0; i < 3; i++ {
		cfg, files := f.enrollNode(t, tokens[i])
		keepers[i] = startNodeKeeper(t, f, cfg, files)
	}
	// node-1 dialed first: it must be the active head of the registry.
	f.pollStatus(t, func(s status.RelayStatus) bool {
		return len(s.Nodes) == 3 && s.Nodes[0].ID == "node-1" && s.Nodes[0].State == "active" &&
			hasStandby(s, "node-2", 1) && hasStandby(s, "node-3", 2)
	})

	client := dialClient(t, f)
	defer client.Close()
	f.pollStatus(t, func(s status.RelayStatus) bool { return s.Paired })

	// Operator switch: empty target = most recent standby (node-3).
	reply := controlSwitch(t, client, "")
	if !reply.OK || reply.ActiveNodeID != "node-3" {
		t.Fatalf("switch reply: ok=%v active=%q code=%q msg=%q",
			reply.OK, reply.ActiveNodeID, reply.Code, reply.Message)
	}
	// The demoted node's connection is CLOSED by the switch; its keeper
	// redials and re-queues it, while the client stays paired to node-3.
	f.pollStatus(t, func(s status.RelayStatus) bool {
		return s.Paired && isActive(s, "node-3") && hasStandby(s, "node-2", 1)
	})

	// A named target works too: switch back to node-2 by id.
	reply = controlSwitch(t, client, "node-2")
	if !reply.OK || reply.ActiveNodeID != "node-2" {
		t.Fatalf("named switch reply: ok=%v active=%q code=%q msg=%q",
			reply.OK, reply.ActiveNodeID, reply.Code, reply.Message)
	}
	f.pollStatus(t, func(s status.RelayStatus) bool {
		return s.Paired && isActive(s, "node-2")
	})

	// Unknown node id -> error reply, state unchanged.
	reply = controlSwitch(t, client, "node-99")
	if reply.OK || reply.Code != "unknown_node" {
		t.Fatalf("unknown node: ok=%v code=%q", reply.OK, reply.Code)
	}

	st := f.status(t)
	if !st.AgentConnected || !isActive(st, "node-2") {
		t.Fatalf("unexpected final registry: %+v", st.Nodes)
	}
	for _, k := range keepers {
		k.close()
	}
}

func isActive(s status.RelayStatus, id string) bool {
	return len(s.Nodes) > 0 && s.Nodes[0].ID == id && s.Nodes[0].State == "active"
}

func isOffline(s status.RelayStatus, id string) bool {
	for _, n := range s.Nodes {
		if n.ID == id && n.State == "offline" {
			return true
		}
	}
	return false
}

// TestEnrolledNodesVisibleWhenOffline pins the dashboard-visibility contract:
// every enrolled device appears in the relay's node registry with an honest
// state — "offline" while disconnected, its live state once connected, and
// gone once revoked. Friends' devices must be visible (and their state
// readable) even when they are not currently running the node.
func TestEnrolledNodesVisibleWhenOffline(t *testing.T) {
	f := startRelay(t, true)

	tokens, err := f.svc.Mint(2)
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	cfg1, files1 := f.enrollNode(t, tokens[0])
	_, _ = f.enrollNode(t, tokens[1]) // enrolled, never connected

	// Enrolled but never connected: both devices must be listed as offline.
	f.pollStatus(t, func(s status.RelayStatus) bool {
		return len(s.Nodes) == 2 && isOffline(s, "node-1") && isOffline(s, "node-2")
	})

	// A connected node keeps exactly one live row — no duplicate offline row.
	agent1 := dialAgent(t, f, cfg1, files1)
	defer agent1.Close()
	f.pollStatus(t, func(s status.RelayStatus) bool {
		return len(s.Nodes) == 2 && s.Nodes[0].ID == "node-1" &&
			s.Nodes[0].State == "active" && isOffline(s, "node-2")
	})

	// Revoking an offline device removes it from the registry.
	ok, err := f.svc.Revoke("node-2")
	if err != nil || !ok {
		t.Fatalf("Revoke: ok=%v err=%v", ok, err)
	}
	f.pollStatus(t, func(s status.RelayStatus) bool {
		return len(s.Nodes) == 1 && s.Nodes[0].State == "active" && !isOffline(s, "node-2")
	})
}

func hasStandby(s status.RelayStatus, id string, pos int) bool {
	for _, n := range s.Nodes {
		if n.ID == id && n.State == "standby" && n.QueuePosition == pos {
			return true
		}
	}
	return false
}

// controlSwitch sends a CONTROL switch_node request and reads the reply,
// skipping interim PEER_READY/STATUS frames.
func controlSwitch(t *testing.T, conn *link.Conn, nodeID string) proto.ControlReply {
	t.Helper()
	if err := conn.Send(proto.Frame{
		Version: proto.Version, Type: proto.TControl, Channel: proto.ChannelControl,
		Payload: proto.Marshal(proto.Control{Op: "switch_node", NodeID: nodeID}),
	}); err != nil {
		t.Fatalf("send CONTROL: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if time.Now().After(deadline) {
			t.Fatal("no CONTROL reply within 5s")
		}
		frm, err := conn.Read()
		if err != nil {
			t.Fatalf("read CONTROL reply: %v", err)
		}
		if frm.Type != proto.TControl {
			continue // PEER_READY / STATUS etc.
		}
		var reply proto.ControlReply
		if err := proto.Unmarshal(frm.Payload, &reply); err != nil {
			t.Fatalf("decode CONTROL reply: %v", err)
		}
		return reply
	}
}

// TestNodePingAnnotatesOfflineRow: an enrolled node that never connects but
// POSTs a reachability report must show up in /status with last_attempt and
// last_error set; bad tokens and rapid duplicates are rejected.
func TestNodePingAnnotatesOfflineRow(t *testing.T) {
	f := startRelay(t, true)

	tokens, err := f.svc.Mint(1)
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	cfg, _ := f.enrollNode(t, tokens[0])
	nodeID := cfg.NodeID
	nodeTok := cfg.Token // tokens are base64 RawURL strings on the wire

	// Bad token: rejected, nothing recorded.
	if f.srv.recordNodePing(nodeID, "wrong-token", "dial timeout") {
		t.Fatal("bad token accepted")
	}
	// Valid report: accepted.
	if !f.srv.recordNodePing(nodeID, nodeTok, "dial tcp 127.0.0.1:7443: i/o timeout") {
		t.Fatal("valid report rejected")
	}
	// Immediate duplicate: rate-limited.
	if f.srv.recordNodePing(nodeID, nodeTok, "again") {
		t.Fatal("duplicate report accepted within window")
	}
	// A different enrolled node is independent.
	tokens2, err := f.svc.Mint(1)
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	cfg2, _ := f.enrollNode(t, tokens2[0])
	if !f.srv.recordNodePing(cfg2.NodeID, cfg2.Token, "x") {
		t.Fatal("node-2's ping with node-2 token rejected")
	}

	f.pollStatus(t, func(s status.RelayStatus) bool {
		for _, n := range s.Nodes {
			if n.ID == nodeID {
				return n.State == "offline" && n.LastAttempt != nil && n.LastError != ""
			}
		}
		return false
	})
}

// TestPresenceSurvivesRelayRestart pins the diagnostics-persistence contract:
// an enrolled device that was seen online and later reported its reachability
// failure must keep its last_seen, last_attempt and last_error after the relay
// process is replaced. Without persistence every restart reset the whole
// enrolled fleet to "never seen".
func TestPresenceSurvivesRelayRestart(t *testing.T) {
	dir := t.TempDir()
	f := startRelayAt(t, dir, true)

	tokens, err := f.svc.Mint(1)
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	cfg, files := f.enrollNode(t, tokens[0])
	agent1 := dialAgent(t, f, cfg, files)
	f.pollStatus(t, func(s status.RelayStatus) bool { return isActive(s, cfg.NodeID) })
	_ = agent1.Close()
	f.pollStatus(t, func(s status.RelayStatus) bool {
		for _, n := range s.Nodes {
			if n.ID == cfg.NodeID {
				return n.State == "offline" && n.LastSeen != nil
			}
		}
		return false
	})
	if !f.srv.recordNodePing(cfg.NodeID, cfg.Token, "dial tcp 127.0.0.1:17445: connect: connection refused") {
		t.Fatal("valid reachability report rejected")
	}
	f.stop()

	data, err := os.ReadFile(filepath.Join(dir, "presence.json"))
	if err != nil {
		t.Fatalf("presence.json not written: %v", err)
	}
	if !bytes.Contains(data, []byte(cfg.NodeID)) || !bytes.Contains(data, []byte("last_attempt")) {
		t.Fatalf("presence.json missing node diagnostics: %s", data)
	}

	f2 := startRelayAt(t, dir, true)
	st := f2.pollStatus(t, func(s status.RelayStatus) bool {
		for _, n := range s.Nodes {
			if n.ID == cfg.NodeID {
				return n.State == "offline" && n.LastSeen != nil && n.LastAttempt != nil && n.LastError != ""
			}
		}
		return false
	})
	for _, n := range st.Nodes {
		if n.ID != cfg.NodeID {
			continue
		}
		if !strings.Contains(n.LastError, "refused") {
			t.Fatalf("restored last_error = %q", n.LastError)
		}
	}
}

// TestRevokedOnlineNodeEvicted pins the revocation contract for connected
// nodes: after the enroll registry marks a node revoked, the relay closes its
// live connection and removes its row without waiting for the device to
// reconnect or the relay to restart.
func TestRevokedOnlineNodeEvicted(t *testing.T) {
	f := startRelay(t, true)

	tokens, err := f.svc.Mint(1)
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	cfg, files := f.enrollNode(t, tokens[0])
	agent1 := dialAgent(t, f, cfg, files)
	defer agent1.Close()
	f.pollStatus(t, func(s status.RelayStatus) bool { return isActive(s, cfg.NodeID) })

	ok, err := f.svc.Revoke(cfg.NodeID)
	if err != nil || !ok {
		t.Fatalf("Revoke: ok=%v err=%v", ok, err)
	}
	f.pollStatus(t, func(s status.RelayStatus) bool {
		return !s.AgentConnected && len(s.Nodes) == 0
	})
}

// TestOfflineNodesSortedNumerically pins the dashboard row order for offline
// devices: enrollment order is not stable when shared links mint nodes in
// batches, so the registry sorts offline rows by natural node number
// (node-2 before node-10, never node-12 first).
func TestOfflineNodesSortedNumerically(t *testing.T) {
	f := startRelay(t, true)

	const total = 12
	tokens, err := f.svc.Mint(total)
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	// Enroll in reverse token order so the registry's token order yields
	// node ids out of natural order (node-12 first, node-1 last).
	for i := total - 1; i >= 0; i-- {
		f.enrollNode(t, tokens[i])
	}
	st := f.pollStatus(t, func(s status.RelayStatus) bool { return len(s.Nodes) == total })
	for i, n := range st.Nodes {
		want := fmt.Sprintf("node-%d", i+1)
		if n.ID != want || n.State != "offline" {
			t.Fatalf("node[%d] = %s (%s), want %s offline", i, n.ID, n.State, want)
		}
	}
}

// TestSuccessfulConnectClearsReachabilityError pins the recovery transition:
// once a device reaches the relay, its old "device tried ... refused" note
// must disappear, so a later disconnect shows an honest last-seen instead of
// an out-of-date failure.
func TestSuccessfulConnectClearsReachabilityError(t *testing.T) {
	f := startRelay(t, true)

	tokens, err := f.svc.Mint(1)
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	cfg, files := f.enrollNode(t, tokens[0])
	if !f.srv.recordNodePing(cfg.NodeID, cfg.Token, "dial tcp 127.0.0.1:17445: connect: connection refused") {
		t.Fatal("valid reachability report rejected")
	}
	agent1 := dialAgent(t, f, cfg, files)
	f.pollStatus(t, func(s status.RelayStatus) bool { return isActive(s, cfg.NodeID) })
	_ = agent1.Close()
	f.pollStatus(t, func(s status.RelayStatus) bool {
		for _, n := range s.Nodes {
			if n.ID == cfg.NodeID {
				return n.State == "offline" && n.LastSeen != nil && n.LastAttempt == nil && n.LastError == ""
			}
		}
		return false
	})
}
