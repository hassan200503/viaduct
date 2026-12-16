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
	// keep the PC online when the node path cannot open a stream, not to wait
	// as long as the tunnel would.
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
// also falls back, so a node-side outage cannot take the PC offline while its
// own internet still works.
func (c *Client) openStream(local net.Conn, host string, port int) (*proxyStream, error) {
	var lastErr error = errNotReady
	if c.cfg.TunnelEnabled() {
		deadline := time.Now().Add(tunnelWait)
		for {
			t := c.currentTunnel()
			if t != nil {
				ch, err := t.open(local, host, port)
				if err == nil {
					return &proxyStream{t: t, ch: ch, c: c}, nil
				}
				lastErr = err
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
	c.events.Add("info", "Direct fallback for %s:%d (node path unavailable)", host, port)
	c.log.Info("direct fallback", "host", host, "port", port)
	return &proxyStream{direct: remote, c: c}, nil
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
