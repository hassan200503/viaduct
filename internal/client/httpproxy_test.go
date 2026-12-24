package client

import (
	"bufio"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

func readTestProxyHead(t *testing.T, raw string) (*proxyRequestHead, *bufio.Reader, error) {
	t.Helper()
	br := bufio.NewReader(strings.NewReader(raw))
	head, err := readProxyRequestHead(br)
	return head, br, err
}

func TestReadProxyRequestHeadBuffersTrailingBytes(t *testing.T) {
	raw := "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Connection: keep-alive\r\n\r\nAFTER"
	head, br, err := readTestProxyHead(t, raw)
	if err != nil {
		t.Fatal(err)
	}
	if head.method != http.MethodConnect || head.target != "example.com:443" || head.proto != "HTTP/1.1" {
		t.Fatalf("head = %+v", head)
	}
	if len(head.headers) != 2 || head.headers[0].name != "Host" || head.headers[1].name != "Proxy-Connection" {
		t.Fatalf("headers = %+v", head.headers)
	}
	rest, err := io.ReadAll(br)
	if err != nil {
		t.Fatal(err)
	}
	if string(rest) != "AFTER" {
		t.Fatalf("trailing bytes = %q", rest)
	}
}

func TestBuildPlainProxyTargetRewritesRequest(t *testing.T) {
	raw := "POST http://example.com:8080/a%2Fb?q=1 HTTP/1.1\r\n" +
		"Host: example.com:8080\r\n" +
		"Proxy-Connection: keep-alive\r\n" +
		"Proxy-Authorization: Basic secret\r\n" +
		"Connection: keep-alive\r\n" +
		"Keep-Alive: timeout=5\r\n" +
		"X-Test: one\r\n\r\nBODY"
	head, br, err := readTestProxyHead(t, raw)
	if err != nil {
		t.Fatal(err)
	}
	target, err := buildPlainProxyTarget(head)
	if err != nil {
		t.Fatal(err)
	}
	if target.host != "example.com" || target.port != 8080 {
		t.Fatalf("target = %s:%d", target.host, target.port)
	}
	prefix := string(target.requestHead)
	for _, want := range []string{
		"POST /a%2Fb?q=1 HTTP/1.1\r\n",
		"Host: example.com:8080\r\n",
		"X-Test: one\r\n",
		"Connection: close\r\n",
	} {
		if !strings.Contains(prefix, want) {
			t.Errorf("rewritten head missing %q:\n%s", want, prefix)
		}
	}
	for _, bad := range []string{"Proxy-Connection:", "Proxy-Authorization:", "Keep-Alive:", "Connection: keep-alive"} {
		if strings.Contains(prefix, bad) {
			t.Errorf("rewritten head still contains %q:\n%s", bad, prefix)
		}
	}
	if !strings.HasSuffix(prefix, "\r\n\r\n") {
		t.Fatalf("rewritten head does not end with blank line: %q", prefix)
	}
	rest, err := io.ReadAll(br)
	if err != nil {
		t.Fatal(err)
	}
	if string(rest) != "BODY" {
		t.Fatalf("body prefix buffered in reader = %q", rest)
	}
}

func TestBuildPlainProxyTargetMissingHostAndDefaultPort(t *testing.T) {
	head, _, err := readTestProxyHead(t, "GET http://example.com HTTP/1.1\r\n\r\n")
	if err != nil {
		t.Fatal(err)
	}
	target, err := buildPlainProxyTarget(head)
	if err != nil {
		t.Fatal(err)
	}
	if target.host != "example.com" || target.port != 80 {
		t.Fatalf("target = %s:%d", target.host, target.port)
	}
	want := "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
	if string(target.requestHead) != want {
		t.Fatalf("rewritten head = %q, want %q", target.requestHead, want)
	}
}

func TestBuildPlainProxyTargetUpgradePreserved(t *testing.T) {
	raw := "GET http://example.com/ws HTTP/1.1\r\n" +
		"Host: example.com\r\n" +
		"Proxy-Connection: keep-alive\r\n" +
		"Connection: Upgrade\r\n" +
		"Upgrade: websocket\r\n\r\n"
	head, _, err := readTestProxyHead(t, raw)
	if err != nil {
		t.Fatal(err)
	}
	target, err := buildPlainProxyTarget(head)
	if err != nil {
		t.Fatal(err)
	}
	prefix := string(target.requestHead)
	if !strings.Contains(prefix, "Connection: Upgrade\r\n") || !strings.Contains(prefix, "Upgrade: websocket\r\n") {
		t.Fatalf("upgrade headers not preserved:\n%s", prefix)
	}
	if strings.Contains(prefix, "Connection: close") || strings.Contains(prefix, "Proxy-Connection") {
		t.Fatalf("upgrade request wrongly rewritten:\n%s", prefix)
	}
}

func TestReadProxyRequestHeadRejectsMalformed(t *testing.T) {
	largeLine := strings.Repeat("A", httpProxyMaxLineBytes+1) + "\r\n"
	largeHeaders := "GET http://example.com/ HTTP/1.1\r\n" +
		strings.Repeat("X-Long: "+strings.Repeat("a", 7000)+"\r\n", 10) + "\r\n"
	cases := []struct {
		name string
		raw  string
		want error
	}{
		{"bad request line", "NOTHTTP\r\n\r\n", errProxyRequestInvalid},
		{"bad version", "GET http://example.com/ HTTP/2.0\r\n\r\n", errProxyRequestInvalid},
		{"header without colon", "GET http://example.com/ HTTP/1.1\r\nBadHeader\r\n\r\n", errProxyRequestInvalid},
		{"folded header", "GET http://example.com/ HTTP/1.1\r\nX: a\r\n b\r\n\r\n", errProxyRequestInvalid},
		{"bad header value", "GET http://example.com/ HTTP/1.1\r\nX: a\x00b\r\n\r\n", errProxyRequestInvalid},
		{"line too large", largeLine, errProxyHeadersTooLarge},
		{"headers too large", largeHeaders, errProxyHeadersTooLarge},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := readTestProxyHead(t, tc.raw)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
	if _, _, err := readTestProxyHead(t, "GET http://example.com/ HTTP/1.1\r\n"); err == nil {
		t.Fatal("truncated header block should fail")
	}
}

func TestBuildPlainProxyTargetRejectsInvalidTargets(t *testing.T) {
	targets := []string{
		"/relative/path",
		"ftp://example.com/file",
		"http://user@example.com/",
		"http://example.com:0/",
		"http://example.com:65536/",
		"http://example.com:abc/",
		"http://example.com/#fragment",
		"http:///missing-host",
	}
	for _, target := range targets {
		t.Run(target, func(t *testing.T) {
			head := &proxyRequestHead{method: http.MethodGet, target: target, proto: "HTTP/1.1"}
			if _, err := buildPlainProxyTarget(head); !errors.Is(err, errProxyRequestInvalid) {
				t.Fatalf("target %q err = %v", target, err)
			}
		})
	}
}

func TestParseProxyConnectTarget(t *testing.T) {
	host, port, err := parseProxyConnectTarget("example.com:443")
	if err != nil || host != "example.com" || port != 443 {
		t.Fatalf("got %q %d %v", host, port, err)
	}
	host, port, err = parseProxyConnectTarget("[::1]:8443")
	if err != nil || host != "::1" || port != 8443 {
		t.Fatalf("ipv6 got %q %d %v", host, port, err)
	}
	for _, target := range []string{
		"example.com", "example.com:0", "example.com:65536", "example.com:abc",
		":443", "user@example.com:443", "example.com/path:443",
	} {
		if _, _, err := parseProxyConnectTarget(target); !errors.Is(err, errProxyRequestInvalid) {
			t.Errorf("target %q err = %v", target, err)
		}
	}
}

func TestProxyOpenStatus(t *testing.T) {
	if got := proxyOpenStatus(errOpenTimeout); got != http.StatusGatewayTimeout {
		t.Fatalf("errOpenTimeout status = %d", got)
	}
	if got := proxyOpenStatus(&openError{code: "policy_denied", msg: "default deny"}); got != http.StatusForbidden {
		t.Fatalf("openError policy_denied status = %d", got)
	}
	if got := proxyOpenStatus(&openError{code: "timeout"}); got != http.StatusGatewayTimeout {
		t.Fatalf("openError timeout status = %d", got)
	}
	if got := proxyOpenStatus(&openError{code: "connection_refused"}); got != http.StatusBadGateway {
		t.Fatalf("openError refused status = %d", got)
	}
	if got := proxyOpenStatus(errTunnelClosed); got != http.StatusBadGateway {
		t.Fatalf("errTunnelClosed status = %d", got)
	}
}
