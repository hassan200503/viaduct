package client

import (
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/hassan200503/viaduct/internal/config"
	"github.com/hassan200503/viaduct/internal/logbuf"
)

func streamTestClient(cfg *config.ClientConfig) *Client {
	return &Client{
		cfg:        cfg,
		log:        slog.New(slog.NewTextHandler(io.Discard, nil)),
		events:     logbuf.New(32),
		socksConns: make(map[net.Conn]struct{}),
	}
}

// startTestSOCKS runs the SOCKS handler without the full Client.Run (no TLS,
// no relay): the direct fallback path only needs the listener.
func startTestSOCKS(t *testing.T, c *Client) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go c.acceptSOCKS(ln)
	t.Cleanup(func() {
		ln.Close()
		c.closeSOCKSConns()
		c.socksWG.Wait()
	})
	return ln
}

// socksConnect performs the SOCKS5 handshake and CONNECT request, returning
// the reply code.
func socksConnect(t *testing.T, proxy net.Listener, target net.Listener) (net.Conn, byte) {
	t.Helper()
	conn, err := net.Dial("tcp", proxy.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	neg := make([]byte, 2)
	if _, err := io.ReadFull(conn, neg); err != nil {
		t.Fatal(err)
	}
	if neg[0] != 5 || neg[1] != 0 {
		t.Fatalf("negotiation reply = %v", neg)
	}
	addr := target.Addr().(*net.TCPAddr)
	req := []byte{5, 1, 0, 1, 127, 0, 0, 1, byte(addr.Port >> 8), byte(addr.Port)}
	if _, err := conn.Write(req); err != nil {
		t.Fatal(err)
	}
	rep := make([]byte, 10)
	if _, err := io.ReadFull(conn, rep); err != nil {
		t.Fatal(err)
	}
	return conn, rep[1]
}

func echoServer(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return ln
}

func shrinkTunnelWait(t *testing.T) {
	t.Helper()
	oldWait, oldDelay := tunnelWait, retryDelay
	tunnelWait, retryDelay = 10*time.Millisecond, 5*time.Millisecond
	t.Cleanup(func() {
		tunnelWait, retryDelay = oldWait, oldDelay
	})
}

func TestDirectFallbackServesSOCKS(t *testing.T) {
	shrinkTunnelWait(t)
	c := streamTestClient(&config.ClientConfig{ConnectPolicy: config.ConnectPolicyTunnelFallback})
	proxyLn := startTestSOCKS(t, c)
	origin := echoServer(t)

	conn, rep := socksConnect(t, proxyLn, origin)
	defer conn.Close()
	if rep != socksRepSucceeded {
		t.Fatalf("SOCKS reply = %#x, want success", rep)
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != "ping" {
		t.Fatalf("echoed %q, want ping", got)
	}
	if n := c.fallbackConns.Load(); n != 1 {
		t.Fatalf("fallbackConns = %d, want 1", n)
	}
}

func TestTunnelOnlyRefusesWithoutTunnel(t *testing.T) {
	shrinkTunnelWait(t)
	c := streamTestClient(&config.ClientConfig{ConnectPolicy: config.ConnectPolicyTunnel})
	proxyLn := startTestSOCKS(t, c)
	origin := echoServer(t)

	conn, rep := socksConnect(t, proxyLn, origin)
	defer conn.Close()
	if rep != socksRepGeneralFailure {
		t.Fatalf("SOCKS reply = %#x, want general failure", rep)
	}
	if n := c.fallbackConns.Load(); n != 0 {
		t.Fatalf("fallbackConns = %d, want 0 under tunnel-only policy", n)
	}
}
