package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	renewCheckInterval = 6 * time.Hour
	renewRetryInterval = 15 * time.Minute
)

// certReloader loads the node's client certificate from disk and rereads it
// when the file changes. This lets certificate renewal take effect on the next
// TLS handshake without a restart.
type certReloader struct {
	certPath string
	keyPath  string

	mu      sync.Mutex
	cert    *tls.Certificate
	certMod time.Time
	keyMod  time.Time
}

func newCertReloader(certPath, keyPath string) *certReloader {
	return &certReloader{certPath: certPath, keyPath: keyPath}
}

func (c *certReloader) get(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	certInfo, err := os.Stat(c.certPath)
	if err != nil {
		if c.cert != nil {
			return c.cert, nil
		}
		return nil, err
	}
	keyInfo, err := os.Stat(c.keyPath)
	if err != nil {
		if c.cert != nil {
			return c.cert, nil
		}
		return nil, err
	}
	if c.cert != nil && certInfo.ModTime().Equal(c.certMod) && keyInfo.ModTime().Equal(c.keyMod) {
		return c.cert, nil
	}
	cert, err := tls.LoadX509KeyPair(c.certPath, c.keyPath)
	if err != nil {
		if c.cert != nil {
			return c.cert, nil
		}
		return nil, err
	}
	c.cert = &cert
	c.certMod = certInfo.ModTime()
	c.keyMod = keyInfo.ModTime()
	return c.cert, nil
}

// renewLoop renews the enrolled node's short-lived certificate before it
// expires. It is a no-op for legacy agents (no node ID or no public wizard
// URL) and best-effort: a failed renewal is retried later and never blocks
// the tunnel loop.
func (a *Agent) renewLoop(ctx context.Context) {
	if a.cfg.PingURL == "" || a.cfg.NodeID == "" {
		return
	}
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			if a.renewIfNeeded(ctx) {
				timer.Reset(renewCheckInterval)
			} else {
				timer.Reset(renewRetryInterval)
			}
		}
	}
}

// renewIfNeeded returns false when renewal failed and should be retried soon,
// true when the certificate is fresh enough or was renewed successfully.
func (a *Agent) renewIfNeeded(ctx context.Context) bool {
	notAfter, notBefore, err := certTimes(a.cfg.TLS.Cert)
	if err != nil {
		a.log.Debug("node certificate renewal skipped", "err", err)
		return true
	}
	lifetime := notAfter.Sub(notBefore)
	if lifetime <= 0 {
		lifetime = 24 * time.Hour
	}
	remaining := time.Until(notAfter)
	if remaining > lifetime/3 {
		return true
	}
	err = a.renewCert(ctx)
	if err != nil {
		a.log.Warn("node certificate renewal failed", "err", err)
		return false
	}
	a.log.Info("node certificate renewed")
	return true
}

func (a *Agent) renewCert(ctx context.Context) error {
	body, err := json.Marshal(map[string]string{
		"node_id": a.cfg.NodeID,
		"token":   base64.RawURLEncoding.EncodeToString(a.token),
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimRight(a.cfg.PingURL, "/")+"/node-renew", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("skip_zrok_interstitial", "1")
	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		return fmt.Errorf("relay returned HTTP %d", resp.StatusCode)
	}
	var bundle struct {
		Cert     string `json:"cert"`
		Key      string `json:"key"`
		CA       string `json:"ca"`
		NotAfter string `json:"not_after"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&bundle); err != nil {
		return fmt.Errorf("decode renewal response: %w", err)
	}
	if bundle.Cert == "" || bundle.Key == "" {
		return errors.New("renewal response has no certificate")
	}
	if _, err := tls.X509KeyPair([]byte(bundle.Cert), []byte(bundle.Key)); err != nil {
		return fmt.Errorf("renewal certificate is invalid: %w", err)
	}
	if bundle.CA != "" {
		if _, _, err := certTimesFromPEM([]byte(bundle.CA)); err != nil {
			return fmt.Errorf("renewal CA is invalid: %w", err)
		}
	}
	if err := writeFileAtomic(a.cfg.TLS.Cert, []byte(bundle.Cert), 0o644); err != nil {
		return fmt.Errorf("write certificate: %w", err)
	}
	if err := writeFileAtomic(a.cfg.TLS.Key, []byte(bundle.Key), 0o600); err != nil {
		return fmt.Errorf("write key: %w", err)
	}
	return nil
}

func certTimes(certPath string) (notAfter, notBefore time.Time, err error) {
	data, err := os.ReadFile(certPath)
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	return certTimesFromPEM(data)
}

func certTimesFromPEM(data []byte) (notAfter, notBefore time.Time, err error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return time.Time{}, time.Time{}, errors.New("no certificate found")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	return cert.NotAfter, cert.NotBefore, nil
}

// writeFileAtomic writes data to a temporary file next to path and renames it
// into place, so a crash never leaves a truncated certificate or key.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".viaduct-renew-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}
