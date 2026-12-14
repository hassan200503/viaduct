// Package config loads and validates the per-role JSON configuration.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/hassan200503/viaduct/internal/auth"
	"github.com/hassan200503/viaduct/internal/secure"
)

// TLSFiles points at the CA and leaf certificate/key used for mTLS.
type TLSFiles struct {
	CA   string `json:"ca"`
	Cert string `json:"cert"`
	Key  string `json:"key"`
}

// RelayConfig configures the relay role.
type RelayConfig struct {
	Role         string        `json:"role"`
	Listen       string        `json:"listen"`
	HealthListen string        `json:"health_listen"`
	TLS          TLSFiles      `json:"tls"`
	AgentToken   string        `json:"agent_token"`
	ClientToken  string        `json:"client_token"`
	LogLevel     string        `json:"log_level"`
	Enroll       *EnrollConfig `json:"enroll,omitempty"`
}

// EnrollConfig enables the Node Wizard: one-click enrollment links for
// additional agent nodes with queueing and automatic failover. All fields
// are required when the section is present.
type EnrollConfig struct {
	BaseURL    string `json:"base_url"`             // public HTTPS base for wizard links (e.g. zrok endpoint)
	RelayAddr  string `json:"relay_addr"`           // public host:port agents dial for the data plane
	ZrokShare  string `json:"zrok_share,omitempty"` // private share nodes consume account-free
	ZrokDial   string `json:"zrok_dial,omitempty"`  // local bind the node's zrok access forwards to
	ZrokToken  string `json:"zrok_token,omitempty"` // account token nodes use for the one-time zrok enable
	ServerName string `json:"server_name"`          // TLS server name agents verify
	CACert     string `json:"ca_cert"`              // CA certificate PEM (leaf signing)
	CAKey      string `json:"ca_key"`               // CA private key PEM
	E2EKey     string `json:"e2e_key"`              // shared E2E key handed to nodes (base64url)
	BinDir     string `json:"bin_dir"`              // directory of downloadable node binaries
	StateFile  string `json:"state_file"`           // token/node store (JSON), e.g. run/wizard/tokens.json
	MaxNodes   int    `json:"max_nodes,omitempty"`
}

// AgentConfig configures the agent role.
type AgentConfig struct {
	Role        string   `json:"role"`
	Relay       string   `json:"relay"`
	ServerName  string   `json:"server_name"`
	TLS         TLSFiles `json:"tls"`
	Token       string   `json:"token"`
	E2EKey      string   `json:"e2e_key"`
	StatsListen string   `json:"stats_listen"`
	DNSServer   string   `json:"dns_server,omitempty"`
	NodeID      string   `json:"node_id,omitempty"`
	// PingURL is the public wizard base URL. When the agent cannot reach the
	// relay through the data path, it reports that here so the dashboard can
	// distinguish a dark device from one that is trying and failing. Empty
	// disables the reporting (legacy configs).
	PingURL  string `json:"ping_url,omitempty"`
	LogLevel string `json:"log_level"`
}

// ClientConfig configures the client role.
type ClientConfig struct {
	Role            string   `json:"role"`
	Relay           string   `json:"relay"`
	ServerName      string   `json:"server_name"`
	TLS             TLSFiles `json:"tls"`
	Token           string   `json:"token"`
	E2EKey          string   `json:"e2e_key"`
	SOCKSListen     string   `json:"socks_listen"`
	DashboardListen string   `json:"dashboard_listen"`
	LogLevel        string   `json:"log_level"`
}

// LoadRelay reads, validates and resolves a relay configuration.
func LoadRelay(path string) (*RelayConfig, error) {
	var c RelayConfig
	if err := loadStrict(path, &c); err != nil {
		return nil, err
	}
	if err := requireRole(c.Role, "relay"); err != nil {
		return nil, err
	}
	if err := validateListen("listen", c.Listen); err != nil {
		return nil, err
	}
	if c.HealthListen == "" {
		c.HealthListen = "127.0.0.1:8081"
	}
	if err := validateListen("health_listen", c.HealthListen); err != nil {
		return nil, err
	}
	if err := resolveTLS(path, &c.TLS, true); err != nil {
		return nil, err
	}
	if _, err := auth.DecodeEnvelope(c.AgentToken, auth.TokenLen); err != nil {
		return nil, fmt.Errorf("config: agent_token: %w", err)
	}
	if _, err := auth.DecodeEnvelope(c.ClientToken, auth.TokenLen); err != nil {
		return nil, fmt.Errorf("config: client_token: %w", err)
	}
	c.LogLevel = normalizeLogLevel(c.LogLevel)
	if c.Enroll != nil {
		if err := validateEnroll(c.Enroll); err != nil {
			return nil, err
		}
		resolveEnrollPaths(path, c.Enroll)
	}
	return &c, nil
}

// resolveEnrollPaths makes enroll file paths relative to the config file's
// directory, mirroring tls resolution, so the relay's working directory
// never matters.
func resolveEnrollPaths(configPath string, e *EnrollConfig) {
	base := filepath.Dir(configPath)
	resolve := func(p string) string {
		if p == "" || filepath.IsAbs(p) {
			return filepath.Clean(p)
		}
		return filepath.Join(base, p)
	}
	e.CACert = resolve(e.CACert)
	e.CAKey = resolve(e.CAKey)
	e.StateFile = resolve(e.StateFile)
	e.BinDir = resolve(e.BinDir)
}

// validateEnroll checks the optional Node Wizard section: when present, every
// field it needs to mint node credentials must be set.
func validateEnroll(e *EnrollConfig) error {
	reqs := []struct{ name, val string }{
		{"enroll.base_url", e.BaseURL},
		{"enroll.relay_addr", e.RelayAddr},
		{"enroll.server_name", e.ServerName},
		{"enroll.ca_cert", e.CACert},
		{"enroll.ca_key", e.CAKey},
		{"enroll.e2e_key", e.E2EKey},
		{"enroll.state_file", e.StateFile},
	}
	for _, r := range reqs {
		if r.val == "" {
			return fmt.Errorf("config: %s is required when enroll is enabled", r.name)
		}
	}
	if !strings.HasPrefix(e.BaseURL, "https://") {
		return fmt.Errorf("config: enroll.base_url must be https:// (wizard links carry secrets)")
	}
	// The zrok access leg is all-or-nothing: installers bake the private
	// share, the local dial address and the account token together. A relay
	// with a share but no account token would hand every new node an
	// installer that cannot enable zrok and therefore cannot connect.
	if e.ZrokShare != "" || e.ZrokDial != "" || e.ZrokToken != "" {
		if e.ZrokShare == "" {
			return fmt.Errorf("config: enroll.zrok_share is required when enroll.zrok_dial or enroll.zrok_token is set")
		}
		if e.ZrokDial == "" {
			return fmt.Errorf("config: enroll.zrok_dial is required when enroll.zrok_share is set")
		}
		if _, _, err := net.SplitHostPort(e.ZrokDial); err != nil {
			return fmt.Errorf("config: enroll.zrok_dial %q: must be host:port", e.ZrokDial)
		}
		if e.ZrokToken == "" {
			return fmt.Errorf("config: enroll.zrok_token is required when enroll.zrok_share is set (nodes need it for the one-time zrok enable)")
		}
	}
	// The E2E key is handed to every enrolled node; it must be a valid
	// 32-byte envelope or every minted node would be rejected at startup.
	if _, err := auth.DecodeEnvelope(e.E2EKey, 32); err != nil {
		return fmt.Errorf("config: enroll.e2e_key: %w", err)
	}
	if e.MaxNodes < 0 {
		return fmt.Errorf("config: enroll.max_nodes must be >= 0")
	}
	if e.MaxNodes == 0 {
		e.MaxNodes = 16
	}
	if e.BinDir == "" {
		e.BinDir = filepath.Join(filepath.Dir(e.StateFile), "bin")
	}
	return nil
}

// LoadAgent reads, validates and resolves an agent configuration.
func LoadAgent(path string) (*AgentConfig, error) {
	var c AgentConfig
	if err := loadStrict(path, &c); err != nil {
		return nil, err
	}
	if err := requireRole(c.Role, "agent"); err != nil {
		return nil, err
	}
	if err := validateListen("relay", c.Relay); err != nil {
		return nil, err
	}
	if c.ServerName == "" {
		host, _, err := net.SplitHostPort(c.Relay)
		if err != nil {
			return nil, fmt.Errorf("config: relay: %w", err)
		}
		c.ServerName = host
	}
	if err := resolveTLS(path, &c.TLS, true); err != nil {
		return nil, err
	}
	if _, err := auth.DecodeEnvelope(c.Token, auth.TokenLen); err != nil {
		return nil, fmt.Errorf("config: token: %w", err)
	}
	if _, err := auth.DecodeEnvelope(c.E2EKey, secure.KeyLen); err != nil {
		return nil, fmt.Errorf("config: e2e_key: %w", err)
	}
	if c.StatsListen == "" {
		c.StatsListen = "127.0.0.1:8082"
	}
	if err := validateListen("stats_listen", c.StatsListen); err != nil {
		return nil, err
	}
	if c.DNSServer != "" {
		if _, _, err := net.SplitHostPort(c.DNSServer); err != nil {
			return nil, fmt.Errorf("config: dns_server %q: must be host:port", c.DNSServer)
		}
	}
	c.LogLevel = normalizeLogLevel(c.LogLevel)
	return &c, nil
}

// LoadClient reads, validates and resolves a client configuration.
func LoadClient(path string) (*ClientConfig, error) {
	var c ClientConfig
	if err := loadStrict(path, &c); err != nil {
		return nil, err
	}
	if err := requireRole(c.Role, "client"); err != nil {
		return nil, err
	}
	if err := validateListen("relay", c.Relay); err != nil {
		return nil, err
	}
	if c.ServerName == "" {
		host, _, err := net.SplitHostPort(c.Relay)
		if err != nil {
			return nil, fmt.Errorf("config: relay: %w", err)
		}
		c.ServerName = host
	}
	if err := resolveTLS(path, &c.TLS, true); err != nil {
		return nil, err
	}
	if _, err := auth.DecodeEnvelope(c.Token, auth.TokenLen); err != nil {
		return nil, fmt.Errorf("config: token: %w", err)
	}
	if _, err := auth.DecodeEnvelope(c.E2EKey, secure.KeyLen); err != nil {
		return nil, fmt.Errorf("config: e2e_key: %w", err)
	}
	if c.SOCKSListen == "" {
		c.SOCKSListen = "127.0.0.1:1080"
	}
	if err := validateListen("socks_listen", c.SOCKSListen); err != nil {
		return nil, err
	}
	if c.DashboardListen == "" {
		c.DashboardListen = "127.0.0.1:8787"
	}
	if err := validateListen("dashboard_listen", c.DashboardListen); err != nil {
		return nil, err
	}
	c.LogLevel = normalizeLogLevel(c.LogLevel)
	return &c, nil
}

// AgentTokenBytes decodes the relay's agent token.
func (c *RelayConfig) AgentTokenBytes() ([]byte, error) {
	return auth.DecodeEnvelope(c.AgentToken, auth.TokenLen)
}

// ClientTokenBytes decodes the relay's client token.
func (c *RelayConfig) ClientTokenBytes() ([]byte, error) {
	return auth.DecodeEnvelope(c.ClientToken, auth.TokenLen)
}

// TokenBytes decodes the agent token.
func (c *AgentConfig) TokenBytes() ([]byte, error) {
	return auth.DecodeEnvelope(c.Token, auth.TokenLen)
}

// E2EKeyBytes decodes the agent end-to-end key.
func (c *AgentConfig) E2EKeyBytes() ([]byte, error) {
	return auth.DecodeEnvelope(c.E2EKey, secure.KeyLen)
}

// TokenBytes decodes the client token.
func (c *ClientConfig) TokenBytes() ([]byte, error) {
	return auth.DecodeEnvelope(c.Token, auth.TokenLen)
}

// E2EKeyBytes decodes the client end-to-end key.
func (c *ClientConfig) E2EKeyBytes() ([]byte, error) {
	return auth.DecodeEnvelope(c.E2EKey, secure.KeyLen)
}

func loadStrict(path string, dst any) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("config: open %s: %w", path, err)
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("config: decode %s: %w", path, err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return fmt.Errorf("config: %s contains trailing data", path)
	}
	return nil
}

func requireRole(got, want string) error {
	if got != want {
		return fmt.Errorf("config: role is %q, expected %q", got, want)
	}
	return nil
}

func resolveTLS(configPath string, t *TLSFiles, mustExist bool) error {
	if t.CA == "" || t.Cert == "" || t.Key == "" {
		return errors.New("config: tls.ca, tls.cert and tls.key are required")
	}
	base := filepath.Dir(configPath)
	resolve := func(p string) string {
		if filepath.IsAbs(p) {
			return filepath.Clean(p)
		}
		return filepath.Join(base, p)
	}
	t.CA = resolve(t.CA)
	t.Cert = resolve(t.Cert)
	t.Key = resolve(t.Key)
	if mustExist {
		for name, p := range map[string]string{"ca": t.CA, "cert": t.Cert, "key": t.Key} {
			if _, err := os.Stat(p); err != nil {
				return fmt.Errorf("config: tls.%s: %w", name, err)
			}
		}
	}
	return nil
}

func validateListen(field, addr string) error {
	if strings.TrimSpace(addr) == "" {
		return fmt.Errorf("config: %s is required", field)
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("config: %s: %w", field, err)
	}
	_ = host
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("config: %s: invalid port %q", field, port)
	}
	return nil
}

func normalizeLogLevel(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "debug", "info", "warn", "error":
		return strings.ToLower(strings.TrimSpace(s))
	default:
		return "info"
	}
}
