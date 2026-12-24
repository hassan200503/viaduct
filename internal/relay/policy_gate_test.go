package relay

import (
	"bytes"
	"crypto/tls"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/hassan200503/viaduct/internal/auth"
	"github.com/hassan200503/viaduct/internal/certgen"
	"github.com/hassan200503/viaduct/internal/config"
	"github.com/hassan200503/viaduct/internal/proto"
)

// rawLegacyAuth performs the pre-feature hello handshake without advertising
// policy-v1. It returns the final auth frame type and any AUTH_ERR payload.
func rawLegacyAuth(t *testing.T, f *fixture, files tlsFiles, role string, token []byte) (proto.Type, proto.AuthErr) {
	t.Helper()
	tlsCfg, err := certgen.ClientTLSConfig(files.cert, files.key, files.ca, "localhost")
	if err != nil {
		t.Fatal(err)
	}
	tc, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", f.relayAddr, tlsCfg)
	if err != nil {
		t.Fatalf("raw %s dial: %v", role, err)
	}
	defer tc.Close()
	_ = tc.SetDeadline(time.Now().Add(5 * time.Second))

	nonce, err := auth.NewNonce()
	if err != nil {
		t.Fatal(err)
	}
	hello := proto.Hello{Version: int(proto.Version), Role: role, Nonce: auth.Encode(nonce)}
	if err := proto.WriteFrame(tc, proto.Frame{
		Version: proto.Version, Type: proto.THello, Payload: proto.Marshal(hello),
	}); err != nil {
		t.Fatalf("raw %s hello: %v", role, err)
	}
	frm, err := proto.ReadFrame(tc)
	if err != nil {
		t.Fatalf("raw %s challenge: %v", role, err)
	}
	if frm.Type == proto.TAuthErr {
		var ae proto.AuthErr
		_ = proto.Unmarshal(frm.Payload, &ae)
		return frm.Type, ae
	}
	if frm.Type != proto.TAuthChallenge {
		t.Fatalf("raw %s got %s, want AUTH_CHALLENGE", role, frm.Type)
	}
	var ch proto.AuthChallenge
	if err := proto.Unmarshal(frm.Payload, &ch); err != nil {
		t.Fatalf("raw %s challenge payload: %v", role, err)
	}
	challenge, err := auth.DecodeEnvelope(ch.Challenge, auth.ChallengeLen)
	if err != nil {
		t.Fatalf("raw %s challenge decode: %v", role, err)
	}
	proof := auth.Proof(token, role, challenge, nonce)
	if err := proto.WriteFrame(tc, proto.Frame{
		Version: proto.Version, Type: proto.TAuthResponse,
		Payload: proto.Marshal(proto.AuthResponse{Proof: auth.Encode(proof)}),
	}); err != nil {
		t.Fatalf("raw %s auth response: %v", role, err)
	}
	frm, err = proto.ReadFrame(tc)
	if err != nil {
		t.Fatalf("raw %s auth result: %v", role, err)
	}
	var ae proto.AuthErr
	if frm.Type == proto.TAuthErr {
		if err := proto.Unmarshal(frm.Payload, &ae); err != nil {
			t.Fatalf("raw %s auth error payload: %v", role, err)
		}
	}
	return frm.Type, ae
}

func TestEnforcedPolicyRejectsLegacyPeers(t *testing.T) {
	dir := t.TempDir()
	f := startRelayWith(t, false, func(cfg *config.RelayConfig) {
		cfg.AuditLog = filepath.Join(dir, "audit.jsonl")
		cfg.Policy = &config.PolicyConfig{File: filepath.Join(dir, "policy.json")}
	})

	clientFiles := tlsFiles{f.clientCert.ca, f.clientCert.cert, f.clientCert.key}
	typ, ae := rawLegacyAuth(t, f, clientFiles, "client", f.clientTok)
	if typ != proto.TAuthErr || ae.Code != "client_update_required" {
		t.Fatalf("legacy client auth = %s %+v, want AUTH_ERR client_update_required", typ, ae)
	}
	if ae.Message == "" {
		t.Fatal("legacy client rejection has no message")
	}

	agentFiles := tlsFiles{f.agentCert.ca, f.agentCert.cert, f.agentCert.key}
	typ, ae = rawLegacyAuth(t, f, agentFiles, "agent", bytes.Repeat([]byte{'a'}, auth.TokenLen))
	if typ != proto.TAuthErr || ae.Code != "agent_update_required" {
		t.Fatalf("legacy agent auth = %s %+v, want AUTH_ERR agent_update_required", typ, ae)
	}
}

func TestUnenforcedPolicyAllowsLegacyClient(t *testing.T) {
	dir := t.TempDir()
	disabled := false
	f := startRelayWith(t, false, func(cfg *config.RelayConfig) {
		cfg.AuditLog = filepath.Join(dir, "audit.jsonl")
		cfg.Policy = &config.PolicyConfig{File: filepath.Join(dir, "policy.json"), Enforced: &disabled}
	})
	clientFiles := tlsFiles{f.clientCert.ca, f.clientCert.cert, f.clientCert.key}
	typ, ae := rawLegacyAuth(t, f, clientFiles, "client", f.clientTok)
	if typ != proto.TAuthOK {
		t.Fatalf("legacy client auth with policy off = %s %+v, want AUTH_OK", typ, ae)
	}
}
