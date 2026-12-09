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

func TestSocksFailureCode(t *testing.T) {
	cases := []struct {
		err  error
		want byte
	}{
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
