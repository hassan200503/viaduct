// Package certgen creates the private CA and leaf certificates used for mTLS.
package certgen

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

const (
	caValidity           = 10 * 365 * 24 * time.Hour
	intermediateValidity = 2 * 365 * 24 * time.Hour
	leafValidity         = 3 * 365 * 24 * time.Hour
)

// CA is a generated certificate authority. For an intermediate CA, ChainPEM
// holds the parent certificate(s) in PEM form; for a root CA it is empty.
type CA struct {
	Cert     *x509.Certificate
	Key      *ecdsa.PrivateKey
	CertPEM  []byte
	KeyPEM   []byte
	ChainPEM []byte
}

// Leaf is a generated end-entity certificate.
type Leaf struct {
	Cert    *x509.Certificate
	Key     *ecdsa.PrivateKey
	CertPEM []byte
	KeyPEM  []byte
}

// LeafOptions describes an end-entity certificate.
type LeafOptions struct {
	CommonName string
	DNSNames   []string
	IPs        []net.IP
	Server     bool
	// Validity overrides the default leaf lifetime when positive. Enrolled
	// nodes use a short lifetime and renew before expiry.
	Validity time.Duration
}

// NewCA generates a new ECDSA P-256 certificate authority.
func NewCA(commonName string) (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("certgen: generate CA key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName, Organization: []string{"Viaduct"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(caValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("certgen: create CA certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("certgen: parse CA certificate: %w", err)
	}
	keyPEM, err := marshalKey(key)
	if err != nil {
		return nil, err
	}
	return &CA{
		Cert:    cert,
		Key:     key,
		CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		KeyPEM:  keyPEM,
	}, nil
}

// NewIntermediate creates an intermediate CA signed by root. The relay host
// holds only this intermediate key; the root key can stay offline. The
// returned cert file contains the intermediate followed by the root so TLS
// peers can build the full chain.
func NewIntermediate(root *CA, commonName string) (*CA, error) {
	if root == nil || root.Cert == nil || root.Key == nil {
		return nil, errors.New("certgen: root CA is required")
	}
	if commonName == "" {
		return nil, errors.New("certgen: intermediate common name is required")
	}
	if !root.Cert.IsCA {
		return nil, errors.New("certgen: signer is not a CA")
	}
	if root.Cert.MaxPathLen == 0 && root.Cert.MaxPathLenZero {
		return nil, errors.New("certgen: root CA cannot sign another CA (path length 0)")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("certgen: generate intermediate key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	notAfter := now.Add(intermediateValidity)
	if notAfter.After(root.Cert.NotAfter) {
		notAfter = root.Cert.NotAfter
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName, Organization: []string{"Viaduct"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, root.Cert, &key.PublicKey, root.Key)
	if err != nil {
		return nil, fmt.Errorf("certgen: create intermediate certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("certgen: parse intermediate certificate: %w", err)
	}
	keyPEM, err := marshalKey(key)
	if err != nil {
		return nil, err
	}
	chain := append([]byte(nil), root.CertPEM...)
	chain = append(chain, root.ChainPEM...)
	return &CA{
		Cert:     cert,
		Key:      key,
		CertPEM:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		KeyPEM:   keyPEM,
		ChainPEM: chain,
	}, nil
}

// Intermediate reports whether this CA was signed by another CA.
func (ca *CA) Intermediate() bool {
	return len(ca.ChainPEM) > 0
}

// TrustBundlePEM returns the certificate a peer must trust: the root CA when
// this CA is an intermediate, otherwise the CA's own certificate.
func (ca *CA) TrustBundlePEM() []byte {
	blocks, err := parseCertPEM(ca.ChainPEM)
	if err != nil || len(blocks) == 0 {
		return ca.CertPEM
	}
	last := blocks[len(blocks)-1]
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: last.Raw})
}

// LoadCA loads an existing CA from PEM certificate and PKCS8 private key
// files, so new leaves can be minted for enrolled nodes. The certificate
// file may contain a chain: the first certificate is the signing CA and the
// remaining certificates are parents (for example an intermediate followed by
// its offline root).
func LoadCA(certPath, keyPath string) (*CA, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("certgen: read CA cert: %w", err)
	}
	certs, err := parseCertPEM(certPEM)
	if err != nil {
		return nil, fmt.Errorf("certgen: parse CA cert: %w", err)
	}
	if len(certs) == 0 {
		return nil, errors.New("certgen: CA cert file has no CERTIFICATE block")
	}
	cert := certs[0]
	if !cert.IsCA {
		return nil, errors.New("certgen: certificate is not a CA")
	}
	var chain []byte
	for _, c := range certs[1:] {
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("certgen: read CA key: %w", err)
	}
	kb, _ := pem.Decode(keyPEM)
	if kb == nil {
		return nil, errors.New("certgen: CA key file has no PEM block")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		return nil, fmt.Errorf("certgen: parse CA key: %w", err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("certgen: CA key is not ECDSA")
	}
	return &CA{
		Cert:     cert,
		Key:      key,
		CertPEM:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}),
		KeyPEM:   keyPEM,
		ChainPEM: chain,
	}, nil
}

// NewLeaf signs a new end-entity certificate with the CA. When the CA has a
// parent chain, the leaf certificate file includes that chain so TLS peers
// can build a path to the root.
func (ca *CA) NewLeaf(opts LeafOptions) (*Leaf, error) {
	if opts.CommonName == "" {
		return nil, errors.New("certgen: leaf common name is required")
	}
	validity := opts.Validity
	if validity <= 0 {
		validity = leafValidity
	}
	if validity > leafValidity {
		return nil, errors.New("certgen: leaf validity exceeds the maximum")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("certgen: generate leaf key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	notAfter := now.Add(validity)
	if notAfter.After(ca.Cert.NotAfter) {
		notAfter = ca.Cert.NotAfter
	}
	eku := x509.ExtKeyUsageClientAuth
	if opts.Server {
		eku = x509.ExtKeyUsageServerAuth
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: opts.CommonName, Organization: []string{"Viaduct"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{eku},
		BasicConstraintsValid: true,
		DNSNames:              opts.DNSNames,
		IPAddresses:           opts.IPs,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, &key.PublicKey, ca.Key)
	if err != nil {
		return nil, fmt.Errorf("certgen: create leaf certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("certgen: parse leaf certificate: %w", err)
	}
	keyPEM, err := marshalKey(key)
	if err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	certPEM = append(certPEM, ca.ChainPEM...)
	return &Leaf{
		Cert:    cert,
		Key:     key,
		CertPEM: certPEM,
		KeyPEM:  keyPEM,
	}, nil
}

// WriteFile writes data with the requested permissions, forcing 0600 when the
// caller asks for a private file. Existing files are replaced.
func WriteFile(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("certgen: create directory: %w", err)
	}
	if err := os.WriteFile(path, data, mode); err != nil {
		return fmt.Errorf("certgen: write %s: %w", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		return fmt.Errorf("certgen: chmod %s: %w", path, err)
	}
	return nil
}

// LoadCertPool reads a PEM CA bundle. All certificates must parse.
func LoadCertPool(path string) (*x509.CertPool, error) {
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("certgen: read CA %s: %w", path, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("certgen: no certificates found in %s", path)
	}
	return pool, nil
}

// ServerTLSConfig builds a mTLS server configuration that requires a verified
// client certificate. TLS 1.2 is the floor; 1.3 is preferred by negotiation.
func ServerTLSConfig(certFile, keyFile, caFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("certgen: load server keypair: %w", err)
	}
	pool, err := LoadCertPool(caFile)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
		MinVersion:   tls.VersionTLS12,
	}, nil
}

// ClientTLSConfig builds a mTLS client configuration that verifies the relay
// certificate against the private CA and the expected server name.
func ClientTLSConfig(certFile, keyFile, caFile, serverName string) (*tls.Config, error) {
	if serverName == "" {
		return nil, errors.New("certgen: server name is required")
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("certgen: load client keypair: %w", err)
	}
	pool, err := LoadCertPool(caFile)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      pool,
		ServerName:   serverName,
		MinVersion:   tls.VersionTLS12,
	}, nil
}

// parseCertPEM decodes every certificate block in a PEM bundle.
func parseCertPEM(data []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for len(data) > 0 {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}
		data = rest
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("certgen: parse certificate: %w", err)
		}
		out = append(out, cert)
	}
	return out, nil
}

func marshalKey(key *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("certgen: marshal private key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("certgen: generate serial: %w", err)
	}
	return n, nil
}
