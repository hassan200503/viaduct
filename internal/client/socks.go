package client

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

const socksHandshakeTimeout = 10 * time.Second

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
	if cmd != socksCmdConnect {
		_ = writeSocksReply(conn, socksRepCommandNotSupportedported)
		return
	}
	_ = conn.SetDeadline(time.Time{})

	t := c.currentTunnel()
	if t == nil {
		_ = writeSocksReply(conn, socksRepGeneralFailure)
		c.log.Debug("SOCKS request while tunnel is down")
		return
	}
	ch, err := t.open(conn, host, port)
	if err != nil {
		_ = writeSocksReply(conn, socksFailureCode(err))
		c.log.Debug("SOCKS open failed", "err", err)
		return
	}
	_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if err := writeSocksReply(conn, socksRepSucceeded); err != nil {
		ch.close()
		return
	}
	_ = conn.SetWriteDeadline(time.Time{})
	owned = true
	go t.pumpLocal(ch)
}

const (
	socksRepSucceeded                 byte = 0x00
	socksRepGeneralFailure            byte = 0x01
	socksRepNetworkUnreach            byte = 0x03
	socksRepHostUnreach               byte = 0x04
	socksRepRefused                   byte = 0x05
	socksRepTTLExpired                byte = 0x06
	socksRepCommandNotSupportedported byte = 0x07
	socksRepAddrNotSupported          byte = 0x08

	socksCmdConnect byte = 0x01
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
