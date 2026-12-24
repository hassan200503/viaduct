package client

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
)

func reader(b []byte) *bufio.Reader { return bufio.NewReader(bytes.NewReader(b)) }

func TestSocksNegotiate(t *testing.T) {
	var out bytes.Buffer
	if err := socksNegotiate(reader([]byte{5, 2, 0x02, 0x00}), &out); err != nil {
		t.Fatalf("negotiate: %v", err)
	}
	if got := out.Bytes(); !bytes.Equal(got, []byte{5, 0x00}) {
		t.Fatalf("reply = %v", got)
	}
}

func TestSocksNegotiateRejects(t *testing.T) {
	tests := []struct {
		name string
		in   []byte
		warn []byte
	}{
		{"wrong version", []byte{4, 1, 0x00}, nil},
		{"no methods", []byte{5, 0}, nil},
		{"no no-auth method", []byte{5, 1, 0x02}, []byte{5, 0xff}},
		{"truncated methods", []byte{5, 3, 0x00}, nil},
	}
	for _, tt := range tests {
		var out bytes.Buffer
		err := socksNegotiate(reader(tt.in), &out)
		if err == nil {
			t.Errorf("%s: expected error", tt.name)
			continue
		}
		if tt.warn != nil && !bytes.Equal(out.Bytes(), tt.warn) {
			t.Errorf("%s: reply = %v, want %v", tt.name, out.Bytes(), tt.warn)
		}
	}
}

func TestSocksRequestIPv4(t *testing.T) {
	cmd, host, port, err := socksRequest(reader([]byte{5, 1, 0, 1, 10, 0, 0, 7, 0x1f, 0x90}))
	if err != nil {
		t.Fatal(err)
	}
	if cmd != socksCmdConnect || host != "10.0.0.7" || port != 8080 {
		t.Fatalf("got %v %q %d", cmd, host, port)
	}
}

func TestSocksRequestIPv6(t *testing.T) {
	in := []byte{5, 1, 0, 4}
	in = append(in, net.ParseIP("2001:db8::1").To16()...)
	in = append(in, 0x01, 0xbb)
	_, host, port, err := socksRequest(reader(in))
	if err != nil {
		t.Fatal(err)
	}
	if host != "2001:db8::1" || port != 443 {
		t.Fatalf("got %q %d", host, port)
	}
}

func TestSocksRequestDomain(t *testing.T) {
	in := append([]byte{5, 1, 0, 3, 11}, []byte("example.com")...)
	in = append(in, 0, 80)
	_, host, port, err := socksRequest(reader(in))
	if err != nil {
		t.Fatal(err)
	}
	if host != "example.com" || port != 80 {
		t.Fatalf("got %q %d", host, port)
	}
}

func TestSocksRequestRejects(t *testing.T) {
	cases := map[string][]byte{
		"wrong version":     {4, 1, 0, 1, 1, 2, 3, 4, 0, 1},
		"reserved non-zero": {5, 1, 9, 1, 1, 2, 3, 4, 0, 1},
		"unsupported atyp":  {5, 1, 0, 9, 1, 2, 3, 4, 0, 1},
		"empty domain":      {5, 1, 0, 3, 0, 0, 1},
		"nul domain":        {5, 1, 0, 3, 3, 'a', 0, 'b', 0, 1},
		"truncated header":  {5, 1},
	}
	for name, in := range cases {
		if _, _, _, err := socksRequest(reader(in)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestWriteSocksReply(t *testing.T) {
	var out bytes.Buffer
	if err := writeSocksReply(&out, socksRepRefused); err != nil {
		t.Fatal(err)
	}
	want := []byte{5, socksRepRefused, 0, 1, 0, 0, 0, 0, 0, 0}
	if !bytes.Equal(out.Bytes(), want) {
		t.Fatalf("reply = %v, want %v", out.Bytes(), want)
	}
}

func TestParseSocksUDP(t *testing.T) {
	v4 := []byte{0, 0, 0, 0x01, 192, 0, 2, 9, 0x1f, 0x90, 'h', 'i'}
	hdr, payload, err := parseSocksUDP(v4)
	if err != nil {
		t.Fatal(err)
	}
	if hdr.host != "192.0.2.9" || hdr.port != 8080 || string(payload) != "hi" {
		t.Fatalf("got %+v %q", hdr, payload)
	}

	domain := append([]byte{0, 0, 0, 0x03, 11}, []byte("example.com")...)
	domain = append(domain, 0, 53, 'x')
	hdr, payload, err = parseSocksUDP(domain)
	if err != nil {
		t.Fatal(err)
	}
	if hdr.host != "example.com" || hdr.port != 53 || string(payload) != "x" {
		t.Fatalf("got %+v %q", hdr, payload)
	}

	v6 := []byte{0, 0, 0, 0x04}
	v6 = append(v6, net.ParseIP("2001:db8::1").To16()...)
	v6 = append(v6, 0x01, 0xbb)
	hdr, payload, err = parseSocksUDP(v6)
	if err != nil {
		t.Fatal(err)
	}
	if hdr.host != "2001:db8::1" || hdr.port != 443 || len(payload) != 0 {
		t.Fatalf("got %+v %q", hdr, payload)
	}
}

func TestParseSocksUDPRejects(t *testing.T) {
	cases := map[string][]byte{
		"short":            {0, 0, 0},
		"reserved":         {1, 0, 0, 0x01, 127, 0, 0, 1, 0, 1},
		"fragmented":       {0, 0, 1, 0x01, 127, 0, 0, 1, 0, 1},
		"bad atyp":         {0, 0, 0, 0x09, 127, 0, 0, 1, 0, 1},
		"empty domain":     {0, 0, 0, 0x03, 0, 0, 1},
		"truncated v4":     {0, 0, 0, 0x01, 127, 0, 0},
		"truncated domain": {0, 0, 0, 0x03, 3, 'a', 'b'},
		"zero port":        {0, 0, 0, 0x01, 127, 0, 0, 1, 0, 0},
	}
	for name, in := range cases {
		if _, _, err := parseSocksUDP(in); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestAppendSocksUDPHeaderRoundTrip(t *testing.T) {
	for _, hdr := range []socksUDPHeader{
		{host: "192.0.2.9", port: 8080},
		{host: "example.com", port: 53},
		{host: "2001:db8::1", port: 443},
	} {
		b := appendSocksUDPHeader(nil, hdr)
		got, payload, err := parseSocksUDP(append(b, 'x'))
		if err != nil {
			t.Fatalf("%+v: %v", hdr, err)
		}
		if got != hdr || string(payload) != "x" {
			t.Fatalf("round trip %+v -> %+v %q", hdr, got, payload)
		}
	}
}

func TestSocksFailureCode(t *testing.T) {
	cases := []struct {
		err  error
		want byte
	}{
		{&openError{code: "policy_denied", msg: "default deny"}, socksRepNotAllowed},
		{&openError{code: "connect_failed", msg: "connection refused"}, socksRepRefused},
		{&openError{code: "dial_failed", msg: "lookup x: no such host"}, socksRepHostUnreach},
		{&openError{code: "dial_failed", msg: "network is unreachable"}, socksRepHostUnreach},
		{&openError{code: "dial_failed", msg: "i/o timeout"}, socksRepTTLExpired},
		{&openError{code: "unsupported_network", msg: "UDP"}, socksRepAddrNotSupported},
		{&openError{code: "too_many_channels", msg: ""}, socksRepGeneralFailure},
		{&openError{code: "other", msg: "weird"}, socksRepGeneralFailure},
		{errOpenTimeout, socksRepTTLExpired},
		{errNotReady, socksRepGeneralFailure},
		{errTunnelClosed, socksRepGeneralFailure},
		{errors.New("nope"), socksRepGeneralFailure},
	}
	for _, tt := range cases {
		if got := socksFailureCode(tt.err); got != tt.want {
			t.Errorf("socksFailureCode(%v) = %#x, want %#x", tt.err, got, tt.want)
		}
	}
}

type shortWriter struct {
	limit int
	buf   bytes.Buffer
}

func (w *shortWriter) Write(p []byte) (int, error) {
	if len(p) > w.limit {
		p = p[:w.limit]
	}
	return w.buf.Write(p)
}

func TestWriteFullHandlesShortWrites(t *testing.T) {
	w := &shortWriter{limit: 2}
	if err := writeFull(w, []byte("abcdefg")); err != nil {
		t.Fatal(err)
	}
	if got := w.buf.String(); got != "abcdefg" {
		t.Fatalf("got %q", got)
	}
}

type errWriter struct{}

func (errWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestWriteFullPropagatesError(t *testing.T) {
	if err := writeFull(errWriter{}, []byte("x")); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("err = %v", err)
	}
}
