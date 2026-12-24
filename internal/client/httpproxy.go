package client

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	httpProxyHandshakeTimeout = 10 * time.Second
	httpProxyMaxLineBytes     = 8 << 10
	httpProxyMaxHeaderBytes   = 64 << 10
	httpProxyMaxHeaders       = 256
)

var (
	errProxyRequestInvalid  = errors.New("invalid HTTP proxy request")
	errProxyHeadersTooLarge = errors.New("HTTP proxy request headers too large")
)

type proxyHeader struct {
	name  string
	value string
}

type proxyRequestHead struct {
	method  string
	target  string
	proto   string
	headers []proxyHeader
}

type plainProxyTarget struct {
	host        string
	port        int
	requestHead []byte
}

func (c *Client) acceptHTTPProxy(ln net.Listener) {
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
			c.log.Warn("HTTP proxy accept failed", "err", err)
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
			c.handleHTTPProxy(conn)
		}()
	}
}

func (c *Client) handleHTTPProxy(conn net.Conn) {
	owned := false
	defer func() {
		if !owned {
			_ = conn.Close()
		}
	}()
	_ = conn.SetDeadline(time.Now().Add(httpProxyHandshakeTimeout))
	br := bufio.NewReader(conn)
	head, err := readProxyRequestHead(br)
	if err != nil {
		if errors.Is(err, errProxyRequestInvalid) || errors.Is(err, errProxyHeadersTooLarge) {
			_ = writeProxyError(conn, http.StatusBadRequest)
		}
		c.log.Debug("HTTP proxy request rejected", "err", err)
		return
	}
	if head.method == http.MethodConnect {
		host, port, err := parseProxyConnectTarget(head.target)
		if err != nil {
			_ = writeProxyError(conn, http.StatusBadRequest)
			c.log.Debug("HTTP proxy CONNECT target rejected", "err", err)
			return
		}
		if err := conn.SetDeadline(time.Time{}); err != nil {
			return
		}
		stream, err := c.openStream(conn, host, port)
		if err != nil {
			_ = writeProxyError(conn, proxyOpenStatus(err))
			c.log.Debug("HTTP proxy CONNECT open failed", "err", err)
			return
		}
		_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if err := writeFull(conn, []byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
			stream.close()
			return
		}
		_ = conn.SetWriteDeadline(time.Time{})
		owned = true
		stream.pump(conn, br, nil)
		return
	}
	target, err := buildPlainProxyTarget(head)
	if err != nil {
		_ = writeProxyError(conn, http.StatusBadRequest)
		c.log.Debug("HTTP proxy request target rejected", "err", err)
		return
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return
	}
	stream, err := c.openStream(conn, target.host, target.port)
	if err != nil {
		_ = writeProxyError(conn, proxyOpenStatus(err))
		c.log.Debug("HTTP proxy open failed", "err", err)
		return
	}
	owned = true
	stream.pump(conn, br, target.requestHead)
}

func readProxyRequestHead(br *bufio.Reader) (*proxyRequestHead, error) {
	line, n, err := readProxyLine(br)
	if err != nil {
		return nil, err
	}
	total := n
	if total > httpProxyMaxHeaderBytes {
		return nil, errProxyHeadersTooLarge
	}
	parts := strings.Fields(line)
	if len(parts) != 3 || !validHTTPToken(parts[0]) || !validProxyTarget(parts[1]) ||
		(parts[2] != "HTTP/1.1" && parts[2] != "HTTP/1.0") {
		return nil, errProxyRequestInvalid
	}
	head := &proxyRequestHead{method: parts[0], target: parts[1], proto: parts[2]}
	for {
		line, n, err := readProxyLine(br)
		if err != nil {
			return nil, err
		}
		total += n
		if total > httpProxyMaxHeaderBytes {
			return nil, errProxyHeadersTooLarge
		}
		if line == "" {
			return head, nil
		}
		if len(head.headers) >= httpProxyMaxHeaders {
			return nil, errProxyHeadersTooLarge
		}
		if line[0] == ' ' || line[0] == '\t' {
			return nil, errProxyRequestInvalid
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			return nil, errProxyRequestInvalid
		}
		name := line[:colon]
		if !validHTTPToken(name) {
			return nil, errProxyRequestInvalid
		}
		value := strings.Trim(line[colon+1:], " \t")
		if !validHTTPHeaderValue(value) {
			return nil, errProxyRequestInvalid
		}
		head.headers = append(head.headers, proxyHeader{name: name, value: value})
	}
}

func readProxyLine(br *bufio.Reader) (string, int, error) {
	var b strings.Builder
	n := 0
	for {
		c, err := br.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) && n > 0 {
				return "", n, io.ErrUnexpectedEOF
			}
			return "", n, err
		}
		n++
		if n > httpProxyMaxLineBytes {
			return "", n, errProxyHeadersTooLarge
		}
		if c == '\n' {
			s := b.String()
			if strings.HasSuffix(s, "\r") {
				s = s[:len(s)-1]
			}
			return s, n, nil
		}
		b.WriteByte(c)
	}
}

func validProxyTarget(target string) bool {
	if target == "" {
		return false
	}
	for i := 0; i < len(target); i++ {
		if target[i] <= 0x20 || target[i] == 0x7f {
			return false
		}
	}
	return true
}

func validHTTPToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
			continue
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
			continue
		default:
			return false
		}
	}
	return true
}

func validHTTPHeaderValue(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\t' || (c >= 0x20 && c != 0x7f) {
			continue
		}
		return false
	}
	return true
}

func parseProxyConnectTarget(target string) (string, int, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil || host == "" || strings.ContainsAny(host, "/\\@ \t") || strings.IndexByte(host, 0) >= 0 {
		return "", 0, errProxyRequestInvalid
	}
	port, ok := parseProxyPort(portStr)
	if !ok {
		return "", 0, errProxyRequestInvalid
	}
	return host, port, nil
}

func parseProxyPort(portStr string) (int, bool) {
	if portStr == "" {
		return 0, false
	}
	for i := 0; i < len(portStr); i++ {
		if portStr[i] < '0' || portStr[i] > '9' {
			return 0, false
		}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return 0, false
	}
	return port, true
}

func buildPlainProxyTarget(head *proxyRequestHead) (*plainProxyTarget, error) {
	u, err := url.Parse(head.target)
	if err != nil || !u.IsAbs() || u.Opaque != "" || u.User != nil || u.Host == "" || u.Fragment != "" {
		return nil, errProxyRequestInvalid
	}
	if !strings.EqualFold(u.Scheme, "http") {
		return nil, errProxyRequestInvalid
	}
	host := u.Hostname()
	if host == "" || strings.IndexByte(host, 0) >= 0 {
		return nil, errProxyRequestInvalid
	}
	port := 80
	if portStr := u.Port(); portStr != "" {
		p, ok := parseProxyPort(portStr)
		if !ok {
			return nil, errProxyRequestInvalid
		}
		port = p
	}
	originForm := u.RequestURI()
	if originForm == "" || originForm[0] != '/' {
		originForm = "/" + originForm
	}

	hostSeen := false
	hasUpgrade := false
	hasConnectionUpgrade := false
	for _, h := range head.headers {
		switch strings.ToLower(h.name) {
		case "host":
			hostSeen = true
		case "upgrade":
			if h.value != "" {
				hasUpgrade = true
			}
		case "connection":
			if headerHasToken(h.value, "upgrade") {
				hasConnectionUpgrade = true
			}
		}
	}
	isUpgrade := hasUpgrade && hasConnectionUpgrade

	var buf bytes.Buffer
	fmt.Fprintf(&buf, "%s %s %s\r\n", head.method, originForm, head.proto)
	for _, h := range head.headers {
		lower := strings.ToLower(h.name)
		if lower == "proxy-connection" || lower == "proxy-authorization" {
			continue
		}
		if !isUpgrade && (lower == "connection" || lower == "keep-alive") {
			continue
		}
		buf.WriteString(h.name)
		buf.WriteString(": ")
		buf.WriteString(h.value)
		buf.WriteString("\r\n")
	}
	if !hostSeen {
		buf.WriteString("Host: ")
		buf.WriteString(u.Host)
		buf.WriteString("\r\n")
	}
	if !isUpgrade {
		buf.WriteString("Connection: close\r\n")
	}
	buf.WriteString("\r\n")
	return &plainProxyTarget{host: host, port: port, requestHead: buf.Bytes()}, nil
}

func headerHasToken(value, token string) bool {
	for _, part := range strings.Split(value, ",") {
		if strings.EqualFold(strings.TrimSpace(part), token) {
			return true
		}
	}
	return false
}

func proxyOpenStatus(err error) int {
	if errors.Is(err, errOpenTimeout) {
		return http.StatusGatewayTimeout
	}
	var oe *openError
	if errors.As(err, &oe) {
		if oe.code == "policy_denied" {
			return http.StatusForbidden
		}
		msg := strings.ToLower(oe.code + " " + oe.msg)
		if strings.Contains(msg, "timeout") || strings.Contains(msg, "timed out") {
			return http.StatusGatewayTimeout
		}
	}
	return http.StatusBadGateway
}

func writeProxyError(w io.Writer, status int) error {
	text := http.StatusText(status)
	if text == "" {
		text = "Error"
	}
	body := text + "\n"
	head := fmt.Sprintf("HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n",
		status, text, len(body))
	_ = setWriteDeadline(w, 5*time.Second)
	return writeFull(w, []byte(head+body))
}
