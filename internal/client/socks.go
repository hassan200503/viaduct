package client

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hassan200503/viaduct/internal/proto"
)

const socksHandshakeTimeout = 10 * time.Second

const (
	socksUDPIdleTimeout = 2 * time.Minute
	socksUDPCleanupTick = 30 * time.Second
	socksUDPPendingMax  = 8
)

func (c *Client) acceptSOCKS(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if ne, ok := err.(net.Error); ok && ne.Temporary() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			c.log.Warn("SOCKS accept failed", "err", err)
			return
		}
		if tcp, ok := conn.(*net.TCPConn); ok {
			_ = tcp.SetKeepAlive(true)
			_ = tcp.SetKeepAlivePeriod(15 * time.Second)
		}
		c.addEventsConn(conn)
		c.socksWG.Add(1)
		go func() {
			defer c.socksWG.Done()
			defer c.removeEventsConn(conn)
			c.handleSOCKS(conn)
		}()
	}
}

func (c *Client) handleSOCKS(conn net.Conn) {
	owned := false
	defer func() {
		if !owned {
			_ = conn.Close()
		}
	}()
	_ = conn.SetDeadline(time.Now().Add(socksHandshakeTimeout))
	br := bufio.NewReader(conn)
	if err := socksNegotiate(br, conn); err != nil {
		c.log.Debug("SOCKS negotiation failed", "err", err)
		return
	}
	cmd, host, port, err := socksRequest(br)
	if err != nil {
		c.log.Debug("SOCKS request rejected", "err", err)
		_ = writeSocksReply(conn, socksRepGeneralFailure)
		return
	}
	if cmd == socksCmdUDPAssociate {
		c.serveSOCKSUDP(conn, br)
		return
	}
	if cmd != socksCmdConnect {
		_ = writeSocksReply(conn, socksRepCommandNotSupported)
		return
	}
	_ = conn.SetDeadline(time.Time{})

	stream, err := c.openStream(conn, host, port)
	if err != nil {
		_ = writeSocksReply(conn, socksFailureCode(err))
		c.log.Debug("SOCKS open failed", "err", err)
		return
	}
	_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if err := writeSocksReply(conn, socksRepSucceeded); err != nil {
		stream.close()
		return
	}
	_ = conn.SetWriteDeadline(time.Time{})
	owned = true
	stream.pump(conn, br, nil)
}

const (
	socksRepSucceeded           byte = 0x00
	socksRepGeneralFailure      byte = 0x01
	socksRepNotAllowed          byte = 0x02
	socksRepNetworkUnreach      byte = 0x03
	socksRepHostUnreach         byte = 0x04
	socksRepRefused             byte = 0x05
	socksRepTTLExpired          byte = 0x06
	socksRepCommandNotSupported byte = 0x07
	socksRepAddrNotSupported    byte = 0x08

	socksCmdConnect      byte = 0x01
	socksCmdBind         byte = 0x02
	socksCmdUDPAssociate byte = 0x03
)

func socksNegotiate(r *bufio.Reader, w io.Writer) error {
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return err
	}
	if hdr[0] != 5 {
		return fmt.Errorf("unsupported SOCKS version %d", hdr[0])
	}
	n := int(hdr[1])
	if n < 1 {
		return errors.New("no SOCKS methods offered")
	}
	methods := make([]byte, n)
	if _, err := io.ReadFull(r, methods); err != nil {
		return err
	}
	ok := false
	for _, m := range methods {
		if m == 0x00 {
			ok = true
			break
		}
	}
	if !ok {
		_, _ = w.Write([]byte{5, 0xff})
		return errors.New("no acceptable SOCKS method")
	}
	if err := writeFull(w, []byte{5, 0x00}); err != nil {
		return err
	}
	return nil
}

func socksRequest(r *bufio.Reader) (byte, string, int, error) {
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return 0, "", 0, err
	}
	if hdr[0] != 5 {
		return 0, "", 0, fmt.Errorf("unsupported SOCKS version %d", hdr[0])
	}
	if hdr[2] != 0 {
		return 0, "", 0, errors.New("non-zero SOCKS reserved byte")
	}
	cmd := hdr[1]
	var host string
	switch hdr[3] {
	case 0x01:
		b := make([]byte, 4)
		if _, err := io.ReadFull(r, b); err != nil {
			return 0, "", 0, err
		}
		host = net.IP(b).String()
	case 0x03:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(r, lb); err != nil {
			return 0, "", 0, err
		}
		if lb[0] == 0 {
			return 0, "", 0, errors.New("empty SOCKS domain name")
		}
		b := make([]byte, int(lb[0]))
		if _, err := io.ReadFull(r, b); err != nil {
			return 0, "", 0, err
		}
		if strings.IndexByte(string(b), 0) >= 0 {
			return 0, "", 0, errors.New("NUL in SOCKS domain name")
		}
		host = string(b)
	case 0x04:
		b := make([]byte, 16)
		if _, err := io.ReadFull(r, b); err != nil {
			return 0, "", 0, err
		}
		host = net.IP(b).String()
	default:
		return cmd, "", 0, fmt.Errorf("unsupported SOCKS address type %d", hdr[3])
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(r, pb); err != nil {
		return 0, "", 0, err
	}
	port := int(binary.BigEndian.Uint16(pb))
	return cmd, host, port, nil
}

func writeSocksReply(w io.Writer, rep byte) error {
	buf := []byte{5, rep, 0, 0x01, 0, 0, 0, 0, 0, 0}
	_ = setWriteDeadline(w, 5*time.Second)
	return writeFull(w, buf)
}

// writeSocksReplyAddr replies with the concrete address of the UDP relay.
func writeSocksReplyAddr(w io.Writer, rep byte, addr *net.UDPAddr) error {
	buf := []byte{5, rep, 0}
	if ip4 := addr.IP.To4(); ip4 != nil {
		buf = append(buf, 0x01)
		buf = append(buf, ip4...)
	} else {
		ip16 := addr.IP.To16()
		if ip16 == nil {
			return errors.New("SOCKS reply: invalid relay address")
		}
		buf = append(buf, 0x04)
		buf = append(buf, ip16...)
	}
	buf = append(buf, byte(addr.Port>>8), byte(addr.Port))
	_ = setWriteDeadline(w, 5*time.Second)
	return writeFull(w, buf)
}

// socksUDPHeader is the destination of one SOCKS5 UDP datagram.
type socksUDPHeader struct {
	host string
	port int
}

func (h socksUDPHeader) key() string {
	return net.JoinHostPort(strings.ToLower(h.host), strconv.Itoa(h.port))
}

// parseSocksUDP splits a SOCKS5 UDP datagram into its destination header and
// payload. Fragmentation is rejected: Viaduct carries whole datagrams, and no
// supported client uses SOCKS-level fragmentation.
func parseSocksUDP(b []byte) (socksUDPHeader, []byte, error) {
	if len(b) < 4 {
		return socksUDPHeader{}, nil, errors.New("short SOCKS UDP datagram")
	}
	if b[0] != 0 || b[1] != 0 {
		return socksUDPHeader{}, nil, errors.New("nonzero SOCKS UDP reserved bytes")
	}
	if b[2] != 0 {
		return socksUDPHeader{}, nil, errors.New("fragmented SOCKS UDP datagrams are not supported")
	}
	var hdr socksUDPHeader
	off := 4
	switch b[3] {
	case 0x01:
		if len(b) < off+4+2 {
			return socksUDPHeader{}, nil, io.ErrUnexpectedEOF
		}
		hdr.host = net.IP(b[off : off+4]).String()
		off += 4
	case 0x03:
		if len(b) < off+1 {
			return socksUDPHeader{}, nil, io.ErrUnexpectedEOF
		}
		n := int(b[off])
		off++
		if n == 0 {
			return socksUDPHeader{}, nil, errors.New("empty SOCKS UDP domain name")
		}
		if len(b) < off+n+2 {
			return socksUDPHeader{}, nil, io.ErrUnexpectedEOF
		}
		hdr.host = string(b[off : off+n])
		if strings.IndexByte(hdr.host, 0) >= 0 {
			return socksUDPHeader{}, nil, errors.New("NUL in SOCKS UDP domain name")
		}
		off += n
	case 0x04:
		if len(b) < off+16+2 {
			return socksUDPHeader{}, nil, io.ErrUnexpectedEOF
		}
		hdr.host = net.IP(b[off : off+16]).String()
		off += 16
	default:
		return socksUDPHeader{}, nil, fmt.Errorf("unsupported SOCKS UDP address type %d", b[3])
	}
	hdr.port = int(binary.BigEndian.Uint16(b[off : off+2]))
	off += 2
	if hdr.port == 0 {
		return socksUDPHeader{}, nil, errors.New("invalid SOCKS UDP target port")
	}
	return hdr, b[off:], nil
}

// appendSocksUDPHeader renders the reply header for a target. The target may
// be a domain name (resolved on the agent), so the original host is preserved.
func appendSocksUDPHeader(dst []byte, hdr socksUDPHeader) []byte {
	dst = append(dst, 0, 0, 0)
	if ip := net.ParseIP(hdr.host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			dst = append(dst, 0x01)
			dst = append(dst, ip4...)
		} else {
			dst = append(dst, 0x04)
			dst = append(dst, ip.To16()...)
		}
	} else {
		dst = append(dst, 0x03, byte(len(hdr.host)))
		dst = append(dst, hdr.host...)
	}
	dst = append(dst, byte(hdr.port>>8), byte(hdr.port))
	return dst
}

// socksUDPRelay is one UDP ASSOCIATE session. The TCP control connection keeps
// it alive; each destination is a separate tunnel channel opened on demand.
type socksUDPRelay struct {
	c         *Client
	udp       *net.UDPConn
	mu        sync.Mutex
	targets   map[string]*socksUDPTarget
	appAddr   *net.UDPAddr
	closed    chan struct{}
	closeOnce sync.Once
}

type socksUDPTarget struct {
	relay    *socksUDPRelay
	key      string
	hdr      socksUDPHeader
	ch       *channel
	pending  [][]byte
	lastUsed atomic.Int64
}

// serveSOCKSUDP binds a loopback UDP relay, answers the ASSOCIATE request, and
// keeps the association alive until the SOCKS control connection closes.
func (c *Client) serveSOCKSUDP(conn net.Conn, br *bufio.Reader) {
	localIP := net.IPv4(127, 0, 0, 1)
	if a, ok := conn.LocalAddr().(*net.TCPAddr); ok && a.IP != nil {
		localIP = a.IP
	}
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: localIP})
	if err != nil {
		_ = writeSocksReply(conn, socksRepGeneralFailure)
		c.log.Warn("SOCKS UDP relay bind failed", "err", err)
		return
	}
	_ = conn.SetDeadline(time.Time{})
	if err := writeSocksReplyAddr(conn, socksRepSucceeded, udp.LocalAddr().(*net.UDPAddr)); err != nil {
		_ = udp.Close()
		return
	}
	r := &socksUDPRelay{
		c:       c,
		udp:     udp,
		targets: make(map[string]*socksUDPTarget),
		closed:  make(chan struct{}),
	}
	c.log.Debug("SOCKS UDP association opened", "client", conn.RemoteAddr(), "relay", udp.LocalAddr())
	go r.readLoop()
	go r.cleanupLoop()
	_, _ = io.Copy(io.Discard, br)
	r.close()
	c.log.Debug("SOCKS UDP association closed", "client", conn.RemoteAddr())
}

func (r *socksUDPRelay) readLoop() {
	buf := make([]byte, 64<<10)
	for {
		n, src, err := r.udp.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-r.closed:
			default:
				r.c.log.Debug("SOCKS UDP read failed", "err", err)
			}
			return
		}
		hdr, payload, err := parseSocksUDP(buf[:n])
		if err != nil {
			r.c.log.Debug("SOCKS UDP datagram dropped", "err", err)
			continue
		}
		if !r.acceptSource(src) {
			continue
		}
		if len(payload) > proto.MaxDataLen {
			r.c.log.Debug("SOCKS UDP datagram too large", "len", len(payload))
			continue
		}
		r.forward(hdr, payload)
	}
}

// acceptSource locks the association to the first application source address,
// as RFC 1928 recommends.
func (r *socksUDPRelay) acceptSource(src *net.UDPAddr) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.appAddr == nil {
		r.appAddr = src
		return true
	}
	return r.appAddr.IP.Equal(src.IP) && r.appAddr.Port == src.Port
}

func (r *socksUDPRelay) forward(hdr socksUDPHeader, payload []byte) {
	key := hdr.key()
	now := time.Now().UnixNano()
	r.mu.Lock()
	select {
	case <-r.closed:
		r.mu.Unlock()
		return
	default:
	}
	t, ok := r.targets[key]
	if !ok {
		t = &socksUDPTarget{
			relay: r, key: key, hdr: hdr,
			pending: [][]byte{append([]byte(nil), payload...)},
		}
		t.lastUsed.Store(now)
		r.targets[key] = t
		r.mu.Unlock()
		go r.openTarget(t)
		return
	}
	t.lastUsed.Store(now)
	ch := t.ch
	if ch == nil {
		if len(t.pending) < socksUDPPendingMax {
			t.pending = append(t.pending, append([]byte(nil), payload...))
		}
		r.mu.Unlock()
		return
	}
	r.mu.Unlock()
	r.send(ch, payload)
}

func (r *socksUDPRelay) openTarget(t *socksUDPTarget) {
	if !r.c.cfg.TunnelEnabled() {
		r.dropTarget(t, errNotReady)
		return
	}
	tn := r.c.currentTunnel()
	if tn == nil {
		r.dropTarget(t, errNotReady)
		return
	}
	ch, err := tn.openUDP(t.hdr.host, t.hdr.port)
	if err != nil {
		r.dropTarget(t, err)
		return
	}
	r.mu.Lock()
	select {
	case <-r.closed:
		r.mu.Unlock()
		closeUDPChannel(ch)
		return
	default:
	}
	if r.targets[t.key] != t {
		r.mu.Unlock()
		closeUDPChannel(ch)
		return
	}
	t.ch = ch
	pending := t.pending
	t.pending = nil
	r.mu.Unlock()

	r.c.log.Debug("SOCKS UDP target opened", "target", t.key)
	go r.deliver(t)
	for _, p := range pending {
		r.send(ch, p)
	}
}

func (r *socksUDPRelay) deliver(t *socksUDPTarget) {
	ch := t.ch
	for {
		select {
		case <-r.closed:
			return
		case <-ch.done:
			r.removeTarget(t)
			return
		case b := <-ch.udpOut:
			t.lastUsed.Store(time.Now().UnixNano())
			r.mu.Lock()
			app := r.appAddr
			r.mu.Unlock()
			if app == nil {
				continue
			}
			out := appendSocksUDPHeader(make([]byte, 0, len(b)+22), t.hdr)
			out = append(out, b...)
			if _, err := r.udp.WriteToUDP(out, app); err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				r.c.log.Debug("SOCKS UDP reply failed", "err", err)
				continue
			}
			r.c.bytesDown.Add(uint64(len(b)))
		}
	}
}

func (r *socksUDPRelay) send(ch *channel, payload []byte) {
	if err := ch.t.sendChannelData(ch, payload); err != nil {
		r.c.log.Debug("SOCKS UDP send failed", "err", err)
		return
	}
	r.c.bytesUp.Add(uint64(len(payload)))
}

func (r *socksUDPRelay) dropTarget(t *socksUDPTarget, err error) {
	r.removeTarget(t)
	r.c.events.Add("debug", "SOCKS UDP target %s failed: %v", t.key, err)
	r.c.log.Debug("SOCKS UDP target open failed", "target", t.key, "err", err)
}

func (r *socksUDPRelay) removeTarget(t *socksUDPTarget) {
	r.mu.Lock()
	if r.targets[t.key] == t {
		delete(r.targets, t.key)
	}
	r.mu.Unlock()
}

func (r *socksUDPRelay) cleanupLoop() {
	ticker := time.NewTicker(socksUDPCleanupTick)
	defer ticker.Stop()
	for {
		select {
		case <-r.closed:
			return
		case <-ticker.C:
			cutoff := time.Now().Add(-socksUDPIdleTimeout).UnixNano()
			var stale []*channel
			r.mu.Lock()
			for key, t := range r.targets {
				if t.ch != nil && t.lastUsed.Load() < cutoff {
					delete(r.targets, key)
					stale = append(stale, t.ch)
				}
			}
			r.mu.Unlock()
			for _, ch := range stale {
				closeUDPChannel(ch)
			}
		}
	}
}

func (r *socksUDPRelay) close() {
	r.closeOnce.Do(func() {
		close(r.closed)
		r.mu.Lock()
		chans := make([]*channel, 0, len(r.targets))
		for _, t := range r.targets {
			if t.ch != nil {
				chans = append(chans, t.ch)
			}
		}
		r.targets = make(map[string]*socksUDPTarget)
		r.mu.Unlock()
		_ = r.udp.Close()
		for _, ch := range chans {
			closeUDPChannel(ch)
		}
	})
}

func closeUDPChannel(ch *channel) {
	ch.t.sendClose(ch)
	ch.close()
}

func setWriteDeadline(w io.Writer, d time.Duration) error {
	if c, ok := w.(net.Conn); ok {
		return c.SetWriteDeadline(time.Now().Add(d))
	}
	return nil
}

func writeFull(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}

func socksFailureCode(err error) byte {
	var oe *openError
	if errors.As(err, &oe) {
		if oe.code == "policy_denied" {
			return socksRepNotAllowed
		}
		msg := strings.ToLower(oe.code + " " + oe.msg)
		switch {
		case strings.Contains(msg, "refused"):
			return socksRepRefused
		case strings.Contains(msg, "no such host"),
			strings.Contains(msg, "unreachable"),
			strings.Contains(msg, "no route"):
			return socksRepHostUnreach
		case strings.Contains(msg, "timeout"), strings.Contains(msg, "timed out"):
			return socksRepTTLExpired
		case strings.Contains(msg, "unsupported_network"):
			return socksRepAddrNotSupported
		case strings.Contains(msg, "too_many_channels"):
			return socksRepGeneralFailure
		}
		return socksRepGeneralFailure
	}
	switch {
	case errors.Is(err, errOpenTimeout):
		return socksRepTTLExpired
	case errors.Is(err, errNotReady), errors.Is(err, errTunnelClosed):
		return socksRepGeneralFailure
	default:
		return socksRepGeneralFailure
	}
}
