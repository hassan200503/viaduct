package certgen

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestCAAndLeafChain(t *testing.T) {
	ca, err := NewCA("Test CA")
	if err != nil {
		t.Fatal(err)
	}
	if !ca.Cert.IsCA {
		t.Fatal("CA certificate is not marked as CA")
	}
	server, err := ca.NewLeaf(LeafOptions{
		CommonName: "relay.test",
		DNSNames:   []string{"relay.test"},
		IPs:        []net.IP{net.ParseIP("127.0.0.1")},
		Server:     true,
	})
	if err != nil {
		t.Fatal(err)
	}
	client, err := ca.NewLeaf(LeafOptions{CommonName: "agent"})
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.Cert)
	if _, err := server.Cert.Verify(x509.VerifyOptions{
		Roots: roots, DNSName: "relay.test",
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		t.Fatalf("server certificate verify: %v", err)
	}
	if _, err := server.Cert.Verify(x509.VerifyOptions{
		Roots: roots, DNSName: "127.0.0.1",
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		t.Fatalf("server certificate IP verify: %v", err)
	}
	if _, err := client.Cert.Verify(x509.VerifyOptions{
		Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		t.Fatalf("client certificate verify: %v", err)
	}
	if _, err := client.Cert.Verify(x509.VerifyOptions{
		Roots: roots, DNSName: "relay.test",
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err == nil {
		t.Fatal("client certificate unexpectedly accepted as a server certificate")
	}
}

func TestWriteFilePermissions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "key.pem")
	if err := WriteFile(path, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if got := info.Mode().Perm(); got != 0o600 {
			t.Fatalf("mode = %#o, want 0600", got)
		}
	}
}

func TestMTLSHandshake(t *testing.T) {
	dir := t.TempDir()
	ca, err := NewCA("Test CA")
	if err != nil {
		t.Fatal(err)
	}
	server, err := ca.NewLeaf(LeafOptions{
		CommonName: "relay.test",
		DNSNames:   []string{"relay.test"},
		Server:     true,
	})
	if err != nil {
		t.Fatal(err)
	}
	agent, err := ca.NewLeaf(LeafOptions{CommonName: "agent"})
	if err != nil {
		t.Fatal(err)
	}
	caFile := filepath.Join(dir, "ca.pem")
	serverCert := filepath.Join(dir, "relay.pem")
	serverKey := filepath.Join(dir, "relay-key.pem")
	agentCert := filepath.Join(dir, "agent.pem")
	agentKey := filepath.Join(dir, "agent-key.pem")
	for path, data := range map[string][]byte{
		caFile: ca.CertPEM, serverCert: server.CertPEM, serverKey: server.KeyPEM,
		agentCert: agent.CertPEM, agentKey: agent.KeyPEM,
	} {
		if err := WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	serverCfg, err := ServerTLSConfig(serverCert, serverKey, caFile)
	if err != nil {
		t.Fatal(err)
	}
	clientCfg, err := ClientTLSConfig(agentCert, agentKey, caFile, "relay.test")
	if err != nil {
		t.Fatal(err)
	}

	peerCN, clientVersion, err := handshake(t, serverCfg, clientCfg)
	if err != nil {
		t.Fatalf("mTLS handshake: %v", err)
	}
	if peerCN != "agent" {
		t.Fatalf("server saw peer CN %q, want agent", peerCN)
	}
	if clientVersion < tls.VersionTLS12 {
		t.Fatalf("negotiated TLS version %#x, want >= TLS 1.2", clientVersion)
	}

	noCert := clientCfg.Clone()
	noCert.Certificates = nil
	if _, _, err := handshake(t, serverCfg, noCert); err == nil {
		t.Fatal("handshake without a client certificate succeeded")
	}

	otherCA, err := NewCA("Other CA")
	if err != nil {
		t.Fatal(err)
	}
	otherFile := filepath.Join(dir, "other-ca.pem")
	if err := WriteFile(otherFile, otherCA.CertPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	wrongCA, err := ClientTLSConfig(agentCert, agentKey, otherFile, "relay.test")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := handshake(t, serverCfg, wrongCA); err == nil {
		t.Fatal("handshake with the wrong CA succeeded")
	}
}

func handshake(t *testing.T, serverCfg, clientCfg *tls.Config) (peerCN string, version uint16, err error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	type result struct {
		cn      string
		version uint16
		err     error
	}
	serverErr := make(chan result, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			serverErr <- result{err: err}
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		tc := tls.Server(conn, serverCfg)
		if err := tc.Handshake(); err != nil {
			serverErr <- result{err: err}
			return
		}
		state := tc.ConnectionState()
		cn := ""
		if len(state.PeerCertificates) > 0 {
			cn = state.PeerCertificates[0].Subject.CommonName
		}
		serverErr <- result{cn: cn, version: state.Version}
	}()

	dialer := &net.Dialer{Timeout: 5 * time.Second}
	conn, dialErr := tls.DialWithDialer(dialer, "tcp", ln.Addr().String(), clientCfg)
	if dialErr == nil {
		version = conn.ConnectionState().Version
		conn.Close()
	}
	select {
	case srv := <-serverErr:
		if dialErr != nil {
			return "", 0, dialErr
		}
		if srv.err != nil {
			return "", 0, srv.err
		}
		return srv.cn, version, nil
	case <-time.After(10 * time.Second):
		return "", 0, errTimeout
	}
}

var errTimeout = &timeoutError{}

type timeoutError struct{}

func (*timeoutError) Error() string { return "timeout waiting for TLS handshake" }

func TestIntermediateCAChain(t *testing.T) {
	root, err := NewCA("Viaduct Root CA")
	if err != nil {
		t.Fatal(err)
	}
	if root.Intermediate() {
		t.Fatal("root CA reported as intermediate")
	}
	inter, err := NewIntermediate(root, "Viaduct Relay CA")
	if err != nil {
		t.Fatalf("NewIntermediate: %v", err)
	}
	if !inter.Intermediate() {
		t.Fatal("intermediate CA not marked as intermediate")
	}
	if string(inter.TrustBundlePEM()) != string(root.CertPEM) {
		t.Fatal("intermediate trust bundle is not the root certificate")
	}
	leaf, err := inter.NewLeaf(LeafOptions{CommonName: "agent", Validity: 24 * time.Hour})
	if err != nil {
		t.Fatalf("NewLeaf: %v", err)
	}
	kp, err := tls.X509KeyPair(leaf.CertPEM, leaf.KeyPEM)
	if err != nil {
		t.Fatalf("leaf chain is not a valid key pair: %v", err)
	}
	if len(kp.Certificate) != 2 {
		t.Fatalf("leaf chain has %d certificates, want 2 (leaf + intermediate)", len(kp.Certificate))
	}
	roots := x509.NewCertPool()
	roots.AddCert(root.Cert)
	inters := x509.NewCertPool()
	inters.AddCert(inter.Cert)
	if _, err := leaf.Cert.Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: inters,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		t.Fatalf("leaf does not chain to root via intermediate: %v", err)
	}
	if left := time.Until(leaf.Cert.NotAfter); left > 26*time.Hour || left < 22*time.Hour {
		t.Fatalf("leaf validity = %v, want about 24h", left)
	}
	if _, err := NewIntermediate(inter, "Nested CA"); err == nil {
		t.Fatal("intermediate CA with path length 0 signed another CA")
	}

	dir := t.TempDir()
	certPath := filepath.Join(dir, "intermediate.pem")
	keyPath := filepath.Join(dir, "intermediate-key.pem")
	chainPEM := append(append([]byte(nil), inter.CertPEM...), inter.ChainPEM...)
	if err := WriteFile(certPath, chainPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(keyPath, inter.KeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadCA(certPath, keyPath)
	if err != nil {
		t.Fatalf("LoadCA intermediate chain: %v", err)
	}
	if !loaded.Intermediate() {
		t.Fatal("loaded intermediate lost its parent chain")
	}
	leaf2, err := loaded.NewLeaf(LeafOptions{CommonName: "agent", Validity: time.Hour})
	if err != nil {
		t.Fatalf("NewLeaf from loaded intermediate: %v", err)
	}
	if _, err := leaf2.Cert.Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: inters,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		t.Fatalf("reloaded intermediate leaf does not verify: %v", err)
	}
}
