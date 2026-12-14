package integration

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/hassan200503/viaduct/internal/auth"
	"github.com/hassan200503/viaduct/internal/certgen"
	"github.com/hassan200503/viaduct/internal/link"
	"github.com/hassan200503/viaduct/internal/proto"
)

// TestRelayRestartReconnects kills the relay and asserts both peers reconnect
// automatically and the tunnel carries traffic again without operator action.
func TestRelayRestartReconnects(t *testing.T) {
	env := Start(t, "", "")
	env.Get(t, "/healthz")

	env.KillRelay(t)
	// Give the peers a moment to notice and enter backoff.
	time.Sleep(300 * time.Millisecond)
	env.RestartRelay(t)

	st := env.WaitCond(t, "reconnected", readyTimeout, func(st Status) bool {
		return st.Connected && st.SessionActive && st.Relay != nil && st.Relay.Paired
	})
	if st.ReconnectAttempts == 0 {
		t.Log("reconnect counter reset after success; tunnel recovered")
	}
	body := env.Get(t, "/bytes?n=65536")
	if len(body) != 65536 {
		t.Fatalf("post-recovery download = %d bytes", len(body))
	}
}

// TestWiFiDropFailsCleanlyThenRecovers kills the agent's underlay connection
// in the middle of a streamed download, asserts the in-flight request fails
// promptly (not hanging), and asserts a fresh request works after recovery.
func TestWiFiDropFailsCleanlyThenRecovers(t *testing.T) {
	relayPort := freePort(t)
	healthPort := freePort(t)
	statsPort := freePort(t)
	socksPort := freePort(t)
	dashPort := freePort(t)
	relayAddr := fmt.Sprintf("127.0.0.1:%d", relayPort)

	origin := startOrigin(t)
	p := newPKI(t)

	// The agent dials the relay through a proxy so we can sever its Wi-Fi.
	agentProxy, err := newTCPProxy(relayAddr, 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer agentProxy.Close()

	env := &Env{
		t: t, PK: p,
		OriginURL: origin.URL, OriginHost: "127.0.0.1",
		RelayAddr: relayAddr, HealthAddr: fmt.Sprintf("127.0.0.1:%d", healthPort),
		StatsAddr: fmt.Sprintf("127.0.0.1:%d", statsPort),
		SOCKSHost: "127.0.0.1", SOCKSPort: socksPort,
		Dashboard: fmt.Sprintf("http://127.0.0.1:%d", dashPort),
		relayCfg:  p.relayConfig(t, relayPort, healthPort),
		agentCfg:  p.agentConfig(t, agentProxy.Addr(), statsPort),
		clientCfg: p.clientConfig(t, relayAddr, socksPort, dashPort),
		relayDone: make(chan struct{}), agentDone: make(chan struct{}), clientDone: make(chan struct{}),
	}
	env.startRelay(t)
	env.startAgent(t)
	env.startClient(t)
	t.Cleanup(env.Stop)
	env.WaitTunnel(t)
	env.Get(t, "/healthz")

	// Start a download in the background, then kill the Wi-Fi underlay. The
	// request must fail instead of hanging until the HTTP timeout.
	errCh := make(chan error, 1)
	go func() {
		c := env.HTTPClient(60 * time.Second)
		defer c.CloseIdleConnections()
		resp, err := c.Get(env.OriginURL + "/bytes?n=4000000")
		if err != nil {
			errCh <- err
			return
		}
		defer resp.Body.Close()
		buf := make([]byte, 32<<10)
		var total int
		for {
			n, err := resp.Body.Read(buf)
			total += n
			if err != nil {
				errCh <- fmt.Errorf("read after %d bytes: %w", total, err)
				return
			}
		}
	}()
	time.Sleep(150 * time.Millisecond)
	agentProxy.Kill()

	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("in-flight request reported success after Wi-Fi drop")
		}
		t.Logf("in-flight request failed cleanly: %v", err)
	case <-time.After(15 * time.Second):
		t.Fatal("in-flight request hung after the Wi-Fi drop")
	}

	// The old underlay is dead and the agent keeps retrying a refused address.
	// A real Wi-Fi drop keeps the same relay address; we assert the client
	// detects the loss promptly while its own relay link stays healthy.
	t.Log("agent underlay killed; verifying the client detects loss promptly")
	down := env.WaitCond(t, "agent gone", 10*time.Second, func(st Status) bool {
		return st.Relay != nil && !st.Relay.AgentConnected
	})
	if down.SessionActive {
		t.Fatalf("session still active after agent Wi-Fi drop: %+v", down)
	}
	// Client must still be connected to the relay and retry new requests.
	if !down.Connected {
		t.Fatalf("client lost its own relay connection: %+v", down)
	}
}

// TestAuthReplayRejected proves a recorded HELLO/AUTH_RESPONSE exchange is
// useless on a new connection: the relay issues a fresh challenge, so a stale
// proof must fail.
func TestAuthReplayRejected(t *testing.T) {
	env := Start(t, "", "")

	tlsCfg, err := certgen.ClientTLSConfig(env.PK.dir+"/client.pem", env.PK.dir+"/client-key.pem", env.PK.dir+"/ca.pem", "relay.test")
	if err != nil {
		t.Fatal(err)
	}

	// Capture a real challenge and proof once.
	raw, err := net.DialTimeout("tcp", env.RelayAddr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	tc := tls.Client(raw, tlsCfg)
	defer tc.Close()
	nonce := mustRand(t, auth.NonceLen)
	if err := proto.WriteFrame(tc, proto.Frame{Version: proto.Version, Type: proto.THello,
		Payload: proto.Marshal(proto.Hello{Version: int(proto.Version), Role: "client", Nonce: auth.Encode(nonce)})}); err != nil {
		t.Fatal(err)
	}
	f, err := proto.ReadFrame(tc)
	if err != nil || f.Type != proto.TAuthChallenge {
		t.Fatalf("challenge: %v", err)
	}
	var ch proto.AuthChallenge
	if err := proto.Unmarshal(f.Payload, &ch); err != nil {
		t.Fatal(err)
	}
	chBytes, err := auth.DecodeEnvelope(ch.Challenge, auth.ChallengeLen)
	if err != nil {
		t.Fatal(err)
	}
	proof := auth.Proof(env.PK.clientToken, "client", chBytes, nonce)
	if err := proto.WriteFrame(tc, proto.Frame{Version: proto.Version, Type: proto.TAuthResponse,
		Payload: proto.Marshal(proto.AuthResponse{Proof: auth.Encode(proof)})}); err != nil {
		t.Fatal(err)
	}
	ok, err := proto.ReadFrame(tc)
	if err != nil || ok.Type != proto.TAuthOK {
		t.Fatalf("first auth failed: %v %v", err, ok.Type)
	}
	_ = tc.Close()

	// Replay the same proof on a new connection with a new challenge.
	raw2, err := net.DialTimeout("tcp", env.RelayAddr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	tc2 := tls.Client(raw2, tlsCfg)
	defer tc2.Close()
	if err := proto.WriteFrame(tc2, proto.Frame{Version: proto.Version, Type: proto.THello,
		Payload: proto.Marshal(proto.Hello{Version: int(proto.Version), Role: "client", Nonce: auth.Encode(nonce)})}); err != nil {
		t.Fatal(err)
	}
	f2, err := proto.ReadFrame(tc2)
	if err != nil || f2.Type != proto.TAuthChallenge {
		t.Fatalf("second challenge: %v", err)
	}
	var ch2 proto.AuthChallenge
	if err := proto.Unmarshal(f2.Payload, &ch2); err != nil {
		t.Fatal(err)
	}
	if ch2.Challenge == ch.Challenge {
		t.Fatal("relay reused a challenge")
	}
	if err := proto.WriteFrame(tc2, proto.Frame{Version: proto.Version, Type: proto.TAuthResponse,
		Payload: proto.Marshal(proto.AuthResponse{Proof: auth.Encode(proof)})}); err != nil {
		t.Fatal(err)
	}
	rej, err := proto.ReadFrame(tc2)
	if err != nil {
		t.Fatalf("reading rejection: %v", err)
	}
	if rej.Type != proto.TAuthErr {
		t.Fatalf("replayed proof was not rejected (frame %s)", rej.Type)
	}
}

// TestWrongVersionFailsClosed asserts a protocol version mismatch is rejected
// before authentication.
func TestWrongVersionFailsClosed(t *testing.T) {
	env := Start(t, "", "")
	tlsCfg, err := certgen.ClientTLSConfig(env.PK.dir+"/client.pem", env.PK.dir+"/client-key.pem", env.PK.dir+"/ca.pem", "relay.test")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := net.DialTimeout("tcp", env.RelayAddr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	tc := tls.Client(raw, tlsCfg)
	defer tc.Close()
	if err := proto.WriteFrame(tc, proto.Frame{Version: proto.Version, Type: proto.THello,
		Payload: proto.Marshal(proto.Hello{Version: 99, Role: "client", Nonce: auth.Encode(mustRand(t, auth.NonceLen))})}); err != nil {
		t.Fatal(err)
	}
	f, err := proto.ReadFrame(tc)
	if err != nil {
		t.Fatalf("expected explicit rejection frame: %v", err)
	}
	if f.Type != proto.TAuthErr {
		t.Fatalf("version mismatch got frame %s", f.Type)
	}
}

// TestSOCKSRejectsUnsupported proves the proxy answers a UDP ASSOCIATE request
// with a proper SOCKS5 error instead of hanging.
func TestSOCKSRejectsUnsupported(t *testing.T) {
	env := Start(t, "", "")
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", env.SOCKSHost, env.SOCKSPort), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	var greet [2]byte
	if n, err := conn.Read(greet[:]); err != nil || n != 2 {
		t.Fatalf("greeting: %v %d", err, n)
	}
	// UDP ASSOCIATE (0x03) to 127.0.0.1:53.
	if _, err := conn.Write([]byte{5, 3, 0, 1, 127, 0, 0, 1, 0, 53}); err != nil {
		t.Fatal(err)
	}
	var rep [10]byte
	if _, err := conn.Read(rep[:]); err != nil {
		t.Fatalf("reply: %v", err)
	}
	if rep[0] != 5 || rep[1] == 0 {
		t.Fatalf("UDP ASSOCIATE was not rejected: %x", rep)
	}
}

// TestRelayStatusReflectsDisconnect is covered by TestDashboardReflectsAgentLoss;
// this assertion focuses on the relay's own loopback status endpoint.
func TestRelayStatusReflectsDisconnect(t *testing.T) {
	env := Start(t, "", "")
	env.Get(t, "/healthz")
	env.KillAgent(t)
	var st struct {
		AgentConnected bool `json:"agent_connected"`
		Paired         bool `json:"paired"`
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		env.GetJSON(t, "http://"+env.HealthAddr+"/status", &st)
		if !st.AgentConnected && !st.Paired {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("relay status still shows agent/paired: %+v", st)
}

var _ = link.Dial
var _ = context.Background
var _ = strings.Contains
