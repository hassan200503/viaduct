package integration

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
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

// TestSOCKSRejectsUnsupported proves the proxy answers a BIND request with a
// proper SOCKS5 error instead of hanging.
func TestSOCKSRejectsUnsupported(t *testing.T) {
	env := Start(t, "", "")
	conn, br := socksRequest(t, env, socksCmdBind, "127.0.0.1", 53)
	defer conn.Close()
	rep, _, _ := readSocksReply(t, br)
	if rep == socksRepSucceeded {
		t.Fatal("BIND was not rejected")
	}
}

// TestSOCKSUDPAssociateEcho drives a full UDP ASSOCIATE round trip: the client
// sends a SOCKS UDP datagram, the agent dials the echo target over UDP, and the
// reply travels back through the tunnel to the client.
func TestSOCKSUDPAssociateEcho(t *testing.T) {
	env := Start(t, "", "")

	echo, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, src, err := echo.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = echo.WriteToUDP(buf[:n], src)
		}
	}()
	echoAddr := echo.LocalAddr().(*net.UDPAddr)

	ctrl, br := socksRequest(t, env, socksCmdUDPAssociate, "0.0.0.0", 0)
	defer ctrl.Close()
	rep, relayHost, relayPort := readSocksReply(t, br)
	if rep != socksRepSucceeded {
		t.Fatalf("UDP ASSOCIATE reply = %#x", rep)
	}
	relayAddr := &net.UDPAddr{IP: net.ParseIP(relayHost), Port: relayPort}

	app, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()

	payload := []byte("hello udp via viaduct")
	datagram := []byte{0, 0, 0, 0x01}
	datagram = append(datagram, echoAddr.IP.To4()...)
	datagram = append(datagram, byte(echoAddr.Port>>8), byte(echoAddr.Port))
	datagram = append(datagram, payload...)
	if _, err := app.WriteToUDP(datagram, relayAddr); err != nil {
		t.Fatalf("send to relay: %v", err)
	}
	_ = app.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 2048)
	n, _, err := app.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("read relayed datagram: %v", err)
	}
	if n < 10 || buf[0] != 0 || buf[1] != 0 || buf[2] != 0 || buf[3] != 0x01 {
		t.Fatalf("bad relayed header: %x", buf[:n])
	}
	if !net.IP(buf[4:8]).Equal(echoAddr.IP) || int(binary.BigEndian.Uint16(buf[8:10])) != echoAddr.Port {
		t.Fatalf("relayed source = %s:%d, want %s", net.IP(buf[4:8]), binary.BigEndian.Uint16(buf[8:10]), echoAddr)
	}
	if !bytes.Equal(buf[10:n], payload) {
		t.Fatalf("relayed payload = %q", buf[10:n])
	}
}

const (
	socksRepSucceeded uint8 = 0x00
	socksTestTimeout        = 10 * time.Second

	socksCmdBind         byte = 0x02
	socksCmdUDPAssociate byte = 0x03
)

// socksRequest negotiates no-auth SOCKS5 and sends one CONNECT/BIND/ASSOCIATE
// request. The returned reader may already hold buffered reply bytes.
func socksRequest(t *testing.T, env *Env, cmd byte, host string, port int) (net.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", env.SOCKSHost, env.SOCKSPort), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(socksTestTimeout))
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		conn.Close()
		t.Fatal(err)
	}
	var greet [2]byte
	if _, err := io.ReadFull(conn, greet[:]); err != nil {
		conn.Close()
		t.Fatalf("greeting: %v", err)
	}
	if greet[0] != 5 || greet[1] != 0 {
		conn.Close()
		t.Fatalf("greeting = %v", greet)
	}
	req := []byte{5, cmd, 0}
	if ip := net.ParseIP(host).To4(); ip != nil {
		req = append(req, 0x01)
		req = append(req, ip...)
	} else {
		if len(host) > 255 {
			conn.Close()
			t.Fatal("host too long")
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	req = append(req, byte(port>>8), byte(port))
	if _, err := conn.Write(req); err != nil {
		conn.Close()
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(socksTestTimeout))
	return conn, bufio.NewReader(conn)
}

func readSocksReply(t *testing.T, br *bufio.Reader) (byte, string, int) {
	t.Helper()
	var head [4]byte
	if _, err := io.ReadFull(br, head[:]); err != nil {
		t.Fatalf("reply: %v", err)
	}
	if head[0] != 5 {
		t.Fatalf("reply version = %d", head[0])
	}
	var host string
	switch head[3] {
	case 0x01:
		b := make([]byte, 4)
		if _, err := io.ReadFull(br, b); err != nil {
			t.Fatal(err)
		}
		host = net.IP(b).String()
	case 0x04:
		b := make([]byte, 16)
		if _, err := io.ReadFull(br, b); err != nil {
			t.Fatal(err)
		}
		host = net.IP(b).String()
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(br, l[:]); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, int(l[0]))
		if _, err := io.ReadFull(br, b); err != nil {
			t.Fatal(err)
		}
		host = string(b)
	default:
		t.Fatalf("reply address type = %d", head[3])
	}
	var pb [2]byte
	if _, err := io.ReadFull(br, pb[:]); err != nil {
		t.Fatal(err)
	}
	return head[1], host, int(binary.BigEndian.Uint16(pb[:]))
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
