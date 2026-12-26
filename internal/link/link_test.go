package link

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hassan200503/viaduct/internal/auth"
	"github.com/hassan200503/viaduct/internal/certgen"
	"github.com/hassan200503/viaduct/internal/proto"
)

func TestAuthErrorFromFrame(t *testing.T) {
	tests := []struct {
		name string
		f    proto.Frame
		want string
	}{
		{
			name: "role busy",
			f: proto.Frame{Type: proto.TAuthErr, Payload: proto.Marshal(proto.AuthErr{
				Code: "role_busy", Message: "role already connected",
			})},
			want: "link: relay rejected authentication (role_busy)",
		},
		{
			name: "empty code",
			f:    proto.Frame{Type: proto.TAuthErr, Payload: proto.Marshal(proto.AuthErr{})},
			want: "link: relay rejected authentication (unknown)",
		},
		{
			name: "malformed payload",
			f:    proto.Frame{Type: proto.TAuthErr, Payload: []byte("{")},
			want: "link: relay rejected authentication",
		},
		{
			name: "oversized payload",
			f:    proto.Frame{Type: proto.TAuthErr, Payload: make([]byte, proto.MaxControlLen+1)},
			want: "link: relay rejected authentication",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := authErrorFromFrame(tt.f)
			if err == nil {
				t.Fatal("expected an error")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %q, want %q", err, tt.want)
			}
		})
	}
}

func TestPublicIPLookupIsOptIn(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("203.0.113.7\n"))
	}))
	defer srv.Close()
	t.Cleanup(func() {
		SetPublicIPLookup(false, "")
		pubIPCache.mu.Lock()
		pubIPCache.ip, pubIPCache.at = "", time.Time{}
		pubIPCache.mu.Unlock()
	})

	SetPublicIPLookup(false, srv.URL)
	if got := publicIP(); got != "" || hits.Load() != 0 {
		t.Fatalf("disabled lookup: ip=%q hits=%d, want empty and no request", got, hits.Load())
	}

	SetPublicIPLookup(true, srv.URL)
	if got := publicIP(); got != "203.0.113.7" || hits.Load() != 1 {
		t.Fatalf("enabled lookup: ip=%q hits=%d, want parsed IP and one request", got, hits.Load())
	}
	if got := publicIP(); got != "203.0.113.7" || hits.Load() != 1 {
		t.Fatalf("cached lookup: ip=%q hits=%d, want one request total", got, hits.Load())
	}

	var hits2 atomic.Int32
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits2.Add(1)
		_, _ = w.Write([]byte("198.51.100.9\n"))
	}))
	defer srv2.Close()

	SetPublicIPLookup(true, srv2.URL)
	if got := publicIP(); got != "198.51.100.9" || hits2.Load() != 1 {
		t.Fatalf("reconfigured lookup: ip=%q hits2=%d, want new IP and cache reset", got, hits2.Load())
	}

	SetPublicIPLookup(false, "")
	if publicIPOptions.url != "" {
		t.Fatalf("clearing lookup URL left %q", publicIPOptions.url)
	}
}

func testMTLSConfigs(t *testing.T) (serverTLS, clientTLS *tls.Config) {
	t.Helper()
	ca, err := certgen.NewCA("Viaduct Link Test CA")
	if err != nil {
		t.Fatal(err)
	}
	srvLeaf, err := ca.NewLeaf(certgen.LeafOptions{
		CommonName: "relay.test",
		DNSNames:   []string{"relay.test"},
		IPs:        []net.IP{net.ParseIP("127.0.0.1")},
		Server:     true,
	})
	if err != nil {
		t.Fatal(err)
	}
	cliLeaf, err := ca.NewLeaf(certgen.LeafOptions{CommonName: "client"})
	if err != nil {
		t.Fatal(err)
	}
	srvCert, err := tls.X509KeyPair(srvLeaf.CertPEM, srvLeaf.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	cliCert, err := tls.X509KeyPair(cliLeaf.CertPEM, cliLeaf.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca.CertPEM) {
		t.Fatal("failed to parse CA cert PEM")
	}
	return &tls.Config{
			Certificates: []tls.Certificate{srvCert},
			ClientAuth:   tls.RequireAndVerifyClientCert,
			ClientCAs:    pool,
			MinVersion:   tls.VersionTLS12,
		},
		&tls.Config{
			Certificates: []tls.Certificate{cliCert},
			RootCAs:      pool,
			ServerName:   "relay.test",
			MinVersion:   tls.VersionTLS12,
		}
}

func startFakeRelay(t *testing.T, srvTLS *tls.Config, handler func(conn *tls.Conn)) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvTLS)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(tc *tls.Conn) {
				defer tc.Close()
				if err := tc.Handshake(); err != nil {
					return
				}
				handler(tc)
			}(c.(*tls.Conn))
		}
	}()
	return ln.Addr().String()
}

func TestDialValidation(t *testing.T) {
	_, cliTLS := testMTLSConfigs(t)
	tok := make([]byte, auth.TokenLen)
	if _, _, err := Dial(context.Background(), cliTLS, "127.0.0.1:1", "client", []byte("short")); err == nil {
		t.Fatal("accepted short token")
	}
	if _, _, err := Dial(context.Background(), cliTLS, "127.0.0.1:1", "badrole", tok); err == nil {
		t.Fatal("accepted invalid role")
	}
}

func TestDialHandshakeAndFrameIO(t *testing.T) {
	srvTLS, cliTLS := testMTLSConfigs(t)
	tok := make([]byte, auth.TokenLen)
	for i := range tok {
		tok[i] = byte(i + 1)
	}
	chBytes := make([]byte, auth.ChallengeLen)
	for i := range chBytes {
		chBytes[i] = byte(0xA0 + i)
	}

	addr := startFakeRelay(t, srvTLS, func(tc *tls.Conn) {
		f, err := proto.ReadFrame(tc)
		if err != nil || f.Type != proto.THello {
			return
		}
		var hello proto.Hello
		if err := proto.Unmarshal(f.Payload, &hello); err != nil {
			return
		}
		nonce, err := auth.DecodeEnvelope(hello.Nonce, auth.NonceLen)
		if err != nil {
			return
		}
		_ = proto.WriteFrame(tc, proto.Frame{
			Version: proto.Version,
			Type:    proto.TAuthChallenge,
			Payload: proto.Marshal(proto.AuthChallenge{Challenge: auth.Encode(chBytes)}),
		})
		rf, err := proto.ReadFrame(tc)
		if err != nil || rf.Type != proto.TAuthResponse {
			return
		}
		var resp proto.AuthResponse
		if err := proto.Unmarshal(rf.Payload, &resp); err != nil {
			return
		}
		want := auth.Encode(auth.Proof(tok, hello.Role, chBytes, nonce))
		if resp.Proof != want {
			_ = proto.WriteFrame(tc, proto.Frame{
				Version: proto.Version,
				Type:    proto.TAuthErr,
				Payload: proto.Marshal(proto.AuthErr{Code: "bad_token"}),
			})
			return
		}
		_ = proto.WriteFrame(tc, proto.Frame{
			Version: proto.Version,
			Type:    proto.TAuthOK,
			Payload: proto.Marshal(proto.AuthOK{
				Version:          int(proto.Version),
				HeartbeatSeconds: 999, // out of range -> clamped to default
				NodeID:           hello.NodeID,
				Active:           true,
			}),
		})
		// Echo one frame back.
		msg, err := proto.ReadFrame(tc)
		if err != nil {
			return
		}
		_ = proto.WriteFrame(tc, msg)
	})

	conn, info, err := DialNodeKey(context.Background(), cliTLS, addr, "client", tok, "node-1", "node-1@2")
	if err != nil {
		t.Fatalf("DialNodeKey: %v", err)
	}
	defer conn.Close()
	if info.Heartbeat != defaultHeartbeat {
		t.Fatalf("heartbeat = %v, want default %v", info.Heartbeat, defaultHeartbeat)
	}
	if conn.Heartbeat() != defaultHeartbeat {
		t.Fatalf("conn.Heartbeat() = %v, want %v", conn.Heartbeat(), defaultHeartbeat)
	}
	if conn.RemoteAddr() == "" {
		t.Fatal("RemoteAddr is empty")
	}
	if err := conn.SendJSON(proto.TPing, proto.ChannelControl, map[string]string{"hi": "ok"}); err != nil {
		t.Fatalf("SendJSON: %v", err)
	}
	echo, err := conn.Read()
	if err != nil || echo.Type != proto.TPing {
		t.Fatalf("Read echo = (%+v, %v), want PING", echo, err)
	}

	// Wrong token must fail with auth code.
	badTok := make([]byte, auth.TokenLen)
	if _, _, err := Dial(context.Background(), cliTLS, addr, "client", badTok); err == nil || !strings.Contains(err.Error(), "bad_token") {
		t.Fatalf("wrong token error = %v, want bad_token", err)
	}
}

func TestDialRejectsMalformedRelayAuthReplies(t *testing.T) {
	srvTLS, cliTLS := testMTLSConfigs(t)
	tok := make([]byte, auth.TokenLen)
	chBytes := make([]byte, auth.ChallengeLen)

	cases := []struct {
		name    string
		handler func(*tls.Conn)
		wantErr string
	}{
		{
			name: "auth err before challenge",
			handler: func(tc *tls.Conn) {
				_, _ = proto.ReadFrame(tc)
				_ = proto.WriteFrame(tc, proto.Frame{
					Version: proto.Version, Type: proto.TAuthErr,
					Payload: proto.Marshal(proto.AuthErr{Code: "client_update_required"}),
				})
			},
			wantErr: "client_update_required",
		},
		{
			name: "unexpected frame instead of challenge",
			handler: func(tc *tls.Conn) {
				_, _ = proto.ReadFrame(tc)
				_ = proto.WriteFrame(tc, proto.Frame{Version: proto.Version, Type: proto.TPing})
			},
			wantErr: "auth challenge",
		},
		{
			name: "bad challenge length",
			handler: func(tc *tls.Conn) {
				_, _ = proto.ReadFrame(tc)
				_ = proto.WriteFrame(tc, proto.Frame{
					Version: proto.Version, Type: proto.TAuthChallenge,
					Payload: proto.Marshal(proto.AuthChallenge{Challenge: "not-valid"}),
				})
			},
			wantErr: "bad auth challenge",
		},
		{
			name: "wrong version in auth ok",
			handler: func(tc *tls.Conn) {
				_, _ = proto.ReadFrame(tc)
				_ = proto.WriteFrame(tc, proto.Frame{
					Version: proto.Version, Type: proto.TAuthChallenge,
					Payload: proto.Marshal(proto.AuthChallenge{Challenge: auth.Encode(chBytes)}),
				})
				_, _ = proto.ReadFrame(tc)
				_ = proto.WriteFrame(tc, proto.Frame{
					Version: proto.Version, Type: proto.TAuthOK,
					Payload: proto.Marshal(proto.AuthOK{Version: 99, HeartbeatSeconds: 10}),
				})
			},
			wantErr: "protocol version 99",
		},
		{
			name: "unexpected frame after auth response",
			handler: func(tc *tls.Conn) {
				_, _ = proto.ReadFrame(tc)
				_ = proto.WriteFrame(tc, proto.Frame{
					Version: proto.Version, Type: proto.TAuthChallenge,
					Payload: proto.Marshal(proto.AuthChallenge{Challenge: auth.Encode(chBytes)}),
				})
				_, _ = proto.ReadFrame(tc)
				_ = proto.WriteFrame(tc, proto.Frame{Version: proto.Version, Type: proto.TPong})
			},
			wantErr: "unexpected auth reply",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr := startFakeRelay(t, srvTLS, tc.handler)
			_, _, err := Dial(context.Background(), cliTLS, addr, "client", tok)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want substring %q", err, tc.wantErr)
			}
		})
	}
}
