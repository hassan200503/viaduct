// Package config loads and validates the per-role JSON configuration.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/hassan200503/viaduct/internal/auth"
	"github.com/hassan200503/viaduct/internal/policy"
	"github.com/hassan200503/viaduct/internal/rbac"
	"github.com/hassan200503/viaduct/internal/secure"
)

// Client connect policies.
const (
	ConnectPolicyTunnel         = "tunnel"
	ConnectPolicyTunnelFallback = "tunnel_fallback"
	ConnectPolicyDirect         = "direct"
)

// DefaultClientSubject is the subject assigned to the legacy shared
// client_token when egress policy identifies clients.
const DefaultClientSubject = "user:default"

// maxClientIdentities bounds the per-client token table.
const maxClientIdentities = 10000

// TLSFiles points at the CA and leaf certificate/key used for mTLS.
type TLSFiles struct {
	CA   string `json:"ca"`
	Cert string `json:"cert"`
	Key  string `json:"key"`
}

// RelayConfig configures the relay role.
type RelayConfig struct {
	Role         string `json:"role"`
	Listen       string `json:"listen"`
	HealthListen string `json:"health_listen"`
	// DashboardListen is an optional public listener for the always-on,
	// read-only relay dashboard. It requires DashboardToken for access.
	DashboardListen string `json:"dashboard_listen,omitempty"`
	// DashboardToken is the bearer token browsers enter once on the relay
	// dashboard. Never log or commit it.
	DashboardToken string `json:"dashboard_token,omitempty"`
	// DashboardTLSCert and DashboardTLSKey enable HTTPS on the dashboard
	// listener. Set both or neither; relative paths resolve against the
	// config file directory. Without them the dashboard may serve plain
	// HTTP only on a loopback address, or when DashboardAllowPlainHTTP is
	// explicitly set.
	DashboardTLSCert string `json:"dashboard_tls_cert,omitempty"`
	DashboardTLSKey  string `json:"dashboard_tls_key,omitempty"`
	// DashboardAllowPlainHTTP permits the dashboard to serve plain HTTP on a
	// non-loopback address. This is an explicit risk acceptance for a trusted
	// local network; prefer dashboard TLS for anything else.
	DashboardAllowPlainHTTP bool `json:"dashboard_allow_plain_http,omitempty"`
	// AuditLog is an optional path for the append-only JSON Lines security
	// audit log. Relative paths resolve against the config file directory.
	// When empty, auditing is off.
	AuditLog string `json:"audit_log,omitempty"`
	// GeoLookup enables the optional third-party city/country lookup for
	// node public IPs. It is off by default because it sends each node's
	// public IP to an external service over plain HTTP.
	GeoLookup bool `json:"geo_lookup,omitempty"`
	// AuthMaxFailures is the number of failed mTLS token proofs allowed per
	// remote IP before further attempts are refused. Zero uses the default
	// of 10; a negative value disables the limit.
	AuthMaxFailures int `json:"auth_max_failures,omitempty"`
	// AuthFailureWindowSeconds is how long a failure count is kept. Zero
	// uses the default of 300 seconds. Must be positive.
	AuthFailureWindowSeconds int      `json:"auth_failure_window_seconds,omitempty"`
	TLS                      TLSFiles `json:"tls"`
	AgentToken               string   `json:"agent_token"`
	ClientToken              string   `json:"client_token"`
	// ClientSubject is the policy subject assigned to the legacy shared
	// client_token. Empty uses "user:default".
	ClientSubject string `json:"client_subject,omitempty"`
	// ClientIdentities maps additional per-client tokens to one or more
	// policy subjects. A client authenticates by presenting one of these
	// tokens as client_token; the relay then attaches the listed subjects to
	// the session. Tokens are never logged.
	ClientIdentities []ClientIdentity `json:"client_identities,omitempty"`
	// Policy enables data-plane egress policy enforcement. When absent and
	// Admin is set, admin.policy_file is used and enforcement is on. When
	// both are set, Policy.File must name the same file as admin.policy_file.
	Policy     *PolicyConfig     `json:"policy,omitempty"`
	LogLevel   string            `json:"log_level"`
	Enroll     *EnrollConfig     `json:"enroll,omitempty"`
	NodeHealth *NodeHealthConfig `json:"node_health,omitempty"`
	// Admin enables the OIDC-protected admin API and console. It requires
	// audit_log so every admin action is recorded.
	Admin *AdminConfig `json:"admin,omitempty"`
}

// ClientIdentity binds one client token to policy subjects. All subjects are
// attached to the client session; a rule matches when any subject matches.
type ClientIdentity struct {
	Subjects []string `json:"subjects"`
	Token    string   `json:"token"`
}

// PolicyConfig configures data-plane egress policy enforcement. Agents
// receive the policy from the relay, evaluate each open, and report every
// decision for audit.
type PolicyConfig struct {
	// File is the policy JSON store. When empty and Admin is set,
	// admin.policy_file is used. Relative paths resolve against the config.
	File string `json:"file,omitempty"`
	// Enforced controls data-plane enforcement. Nil means true. Set false only
	// to keep a policy store loaded without filtering traffic.
	Enforced *bool `json:"enforced,omitempty"`
}

// DefaultAdminSessionTTLSeconds is the default admin session lifetime (8h).
const DefaultAdminSessionTTLSeconds = 8 * 60 * 60

// AdminConfig configures the optional admin listener. It serves an OIDC login
// flow, the RBAC-protected admin API, and a small policy console.
type AdminConfig struct {
	// Listen is the admin listener address. A non-loopback address requires
	// TLSCert and TLSKey.
	Listen  string `json:"listen"`
	TLSCert string `json:"tls_cert,omitempty"`
	TLSKey  string `json:"tls_key,omitempty"`
	// PolicyFile is the JSON policy store managed by the admin API. It is
	// created empty on first start when missing.
	PolicyFile string `json:"policy_file"`
	// SessionTTLSeconds bounds an admin session. Default 8h, max 7 days.
	SessionTTLSeconds int `json:"session_ttl_seconds,omitempty"`
	// SessionStore is an optional path for durable admin sessions. Session
	// IDs are stored only as hashes. Relative paths resolve against the
	// config file directory. Empty keeps sessions in memory.
	SessionStore string `json:"session_store,omitempty"`
	// BreakGlassFile is an optional path for a one-time local emergency login
	// token. `viaduct admin break-glass` writes its hash to this file. Empty
	// disables local break-glass access. Relative paths resolve against the
	// config file directory.
	BreakGlassFile string     `json:"break_glass_file,omitempty"`
	OIDC           OIDCConfig `json:"oidc"`
}

// OIDCConfig configures the OpenID Connect provider used for admin login.
type OIDCConfig struct {
	Issuer       string `json:"issuer"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret,omitempty"`
	RedirectURL  string `json:"redirect_url"`
	// Scopes default to openid profile email. "openid" is required.
	Scopes []string `json:"scopes,omitempty"`
	// GroupsClaim is the ID token claim that lists IdP groups (default "groups").
	GroupsClaim string `json:"groups_claim,omitempty"`
	// RoleMap maps claim values (usually group names) to Viaduct roles:
	// viewer, auditor, operator, admin or owner.
	RoleMap map[string]string `json:"role_map,omitempty"`
	// DefaultRole is assigned when no claim maps to a role. Empty means
	// deny access to authenticated users with no mapped role.
	DefaultRole string `json:"default_role,omitempty"`
}

// NodeHealthConfig controls relay-side node health supervision. The relay
// watches the agent stats each node reports (including its egress probe) and
// can move the client session to a standby node that still has internet.
// All fields are optional; zero values take the documented defaults.
type NodeHealthConfig struct {
	// AutoFailover enables switching the paired client to a healthy standby
	// when the active node's egress is down or its stats have gone stale.
	// Defaults to true when the section is present.
	AutoFailover *bool `json:"auto_failover,omitempty"`
	// EgressTimeoutSeconds is how long an egress result stays believable.
	// Defaults to 10.
	EgressTimeoutSeconds int `json:"egress_timeout_seconds,omitempty"`
	// StatsTimeoutSeconds is how long a node may go without stats before it
	// is considered wedged even if the TCP session is still alive. Defaults
	// to 30.
	StatsTimeoutSeconds int `json:"stats_timeout_seconds,omitempty"`
	// SwitchCooldownSeconds is the minimum gap between automatic switches.
	// Defaults to 15.
	SwitchCooldownSeconds int `json:"switch_cooldown_seconds,omitempty"`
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
	// CertValidityDays is the lifetime of newly issued node certificates.
	// Zero uses 30 days. Nodes renew automatically before expiry.
	CertValidityDays int `json:"cert_validity_days,omitempty"`
	// RelayCandidates are additional relay addresses handed to every
	// enrolled node. The relay auto-appends its private LAN addresses at
	// enroll time so a node on the same network can reach the relay even
	// when the public path is down. Entries must be host:port.
	RelayCandidates []string `json:"relay_candidates,omitempty"`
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
	// KeyID marks an enrolled node that holds its own derived end-to-end
	// key instead of the shared group key. It is the node id, optionally
	// followed by @<epoch> after a key rotation (for example node-2@3).
	KeyID string `json:"key_id,omitempty"`
	// PingURL is the public wizard base URL. When the agent cannot reach the
	// relay through the data path, it reports that here so the dashboard can
	// distinguish a dark device from one that is trying and failing. Empty
	// disables the reporting (legacy configs).
	PingURL string `json:"ping_url,omitempty"`
	// RelayCandidates are alternate relay addresses the agent tries when
	// the primary relay address fails (e.g. the relay's LAN address when
	// the public zrok path is down). Entries must be host:port.
	RelayCandidates []string `json:"relay_candidates,omitempty"`
	// EgressProbe is the set of host:port targets the agent dials directly
	// to prove this node still has internet. Defaults to public DNS
	// endpoints when empty.
	EgressProbe []string `json:"egress_probe,omitempty"`
	// EgressInterface pins outbound target connections to a named adapter.
	// Set it when the agent shares a machine with the TUN front end: without
	// it those connections follow the TUN routes and UDP loops through the
	// tunnel. Empty keeps the default route.
	EgressInterface string `json:"egress_interface,omitempty"`
	// PublicIPLookup enables the opt-in lookup of this machine's public IP
	// through an echo service (default https://api.ipify.org) for the
	// dashboard's advisory node address. Off by default: no third-party
	// request is made unless the operator enables it.
	PublicIPLookup bool `json:"public_ip_lookup,omitempty"`
	// PublicIPLookupURL overrides the echo service URL when PublicIPLookup is
	// enabled. Empty uses the default service.
	PublicIPLookupURL string `json:"public_ip_lookup_url,omitempty"`
	LogLevel          string `json:"log_level"`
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
	HTTPProxyListen string   `json:"http_proxy_listen,omitempty"`
	DashboardListen string   `json:"dashboard_listen"`
	SystemProxy     bool     `json:"system_proxy,omitempty"`
	// SystemEnvProxy publishes the HTTP proxy through the user's environment
	// (HTTP_PROXY/HTTPS_PROXY/ALL_PROXY) so command-line package managers
	// that ignore the Windows Internet Settings proxy still traverse the
	// nodes. It is restored on shutdown like system_proxy.
	SystemEnvProxy bool `json:"system_env_proxy,omitempty"`
	// ConnectPolicy picks the data path for proxied connections:
	//   tunnel          - only the node tunnel (legacy)
	//   tunnel_fallback - try the tunnel, fall back to a direct connection
	//                     when the tunnel is down or cannot open a stream
	//   direct          - only direct connections
	// Defaults to tunnel_fallback.
	ConnectPolicy string `json:"connect_policy,omitempty"`
	// PublicIPLookup enables the opt-in lookup of this machine's public IP
	// through an echo service (default https://api.ipify.org) for the
	// dashboard's advisory node address. Off by default.
	PublicIPLookup bool `json:"public_ip_lookup,omitempty"`
	// PublicIPLookupURL overrides the echo service URL when PublicIPLookup is
	// enabled. Empty uses the default service.
	PublicIPLookupURL string `json:"public_ip_lookup_url,omitempty"`
	LogLevel          string `json:"log_level"`
}

// Defaults for the TUN front end.
const (
	DefaultTunProxy      = "socks5://127.0.0.1:1080"
	DefaultTunName       = "Viaduct"
	DefaultTunAddress    = "198.18.0.1/15"
	DefaultTunMTU        = 1400
	DefaultTunUDPTimeout = 2 * time.Minute
)

// DefaultTunDNS is the resolver list installed on the TUN adapter. Public
// resolvers are reachable from the active node; a local network's private
// resolver is not when the node is remote.
var DefaultTunDNS = []string{"1.1.1.1", "8.8.8.8"}

// TunConfig configures the optional Windows TUN front end ("viaduct tun").
// It captures the IPv4 default routes, sends UDP through the paired SOCKS5
// client, and (by default) dials TCP directly on the physical adapter.
type TunConfig struct {
	Role string `json:"role"`
	// Proxy is the client SOCKS5 URL, e.g. socks5://127.0.0.1:11090.
	Proxy string `json:"proxy,omitempty"`
	// Name is the Wintun adapter name.
	Name string `json:"name,omitempty"`
	// Address is the IPv4 address and prefix assigned to the adapter.
	Address string `json:"address,omitempty"`
	MTU     int    `json:"mtu,omitempty"`
	// PhysicalInterface is the adapter used for direct TCP and to avoid
	// routing the machine's own traffic back into the TUN. Empty asks
	// Windows for the best interface before the routes are installed.
	PhysicalInterface string `json:"physical_interface,omitempty"`
	// DNS is installed on the TUN adapter. Defaults to public resolvers.
	DNS []string `json:"dns,omitempty"`
	// SplitTCP sends TCP straight out of the physical adapter instead of
	// through the tunnel. This keeps the relay and its zrok path off the
	// tunnel and avoids a recursive loop. Defaults to true.
	SplitTCP *bool `json:"split_tcp,omitempty"`
	// UDPTimeoutSeconds is how long an idle UDP flow is kept. Defaults to
	// 120.
	UDPTimeoutSeconds int    `json:"udp_timeout_seconds,omitempty"`
	LogLevel          string `json:"log_level"`
}

// SplitTCPEnabled reports whether TCP bypasses the tunnel (the default).
func (c *TunConfig) SplitTCPEnabled() bool {
	return c.SplitTCP == nil || *c.SplitTCP
}

// UDPTimeout returns the configured idle UDP flow timeout.
func (c *TunConfig) UDPTimeout() time.Duration {
	return time.Duration(c.UDPTimeoutSeconds) * time.Second
}

// LoadTun reads, validates and fills defaults for a TUN configuration.
func LoadTun(path string) (*TunConfig, error) {
	var c TunConfig
	if err := loadStrict(path, &c); err != nil {
		return nil, err
	}
	if err := requireRole(c.Role, "tun"); err != nil {
		return nil, err
	}
	if c.Proxy == "" {
		c.Proxy = DefaultTunProxy
	}
	if err := validateSocksProxy(c.Proxy); err != nil {
		return nil, err
	}
	if c.Name == "" {
		c.Name = DefaultTunName
	}
	c.Name = strings.TrimSpace(c.Name)
	if err := validateTunName(c.Name); err != nil {
		return nil, err
	}
	if c.Address == "" {
		c.Address = DefaultTunAddress
	}
	if err := validateTunAddress(c.Address); err != nil {
		return nil, err
	}
	if c.MTU == 0 {
		c.MTU = DefaultTunMTU
	}
	if c.MTU < 576 || c.MTU > 9000 {
		return nil, fmt.Errorf("config: mtu %d: must be between 576 and 9000", c.MTU)
	}
	c.PhysicalInterface = strings.TrimSpace(c.PhysicalInterface)
	if len(c.DNS) == 0 {
		c.DNS = append([]string(nil), DefaultTunDNS...)
	}
	for _, d := range c.DNS {
		if ip := net.ParseIP(d); ip == nil || ip.To4() == nil {
			return nil, fmt.Errorf("config: dns %q: must be an IPv4 address", d)
		}
	}
	if c.UDPTimeoutSeconds == 0 {
		c.UDPTimeoutSeconds = int(DefaultTunUDPTimeout / time.Second)
	}
	if c.UDPTimeoutSeconds < 1 || c.UDPTimeoutSeconds > 3600 {
		return nil, fmt.Errorf("config: udp_timeout_seconds %d: must be between 1 and 3600", c.UDPTimeoutSeconds)
	}
	c.LogLevel = normalizeLogLevel(c.LogLevel)
	return &c, nil
}

func validateSocksProxy(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("config: proxy: %w", err)
	}
	if u.Scheme != "socks5" && u.Scheme != "socks5h" {
		return fmt.Errorf("config: proxy %q: scheme must be socks5", raw)
	}
	if u.Host == "" {
		return fmt.Errorf("config: proxy %q: address is required", raw)
	}
	if _, _, err := net.SplitHostPort(u.Host); err != nil {
		return fmt.Errorf("config: proxy %q: must be host:port", raw)
	}
	if u.Path != "" && u.Path != "/" {
		return fmt.Errorf("config: proxy %q: must not have a path", raw)
	}
	return nil
}

func validateTunName(name string) error {
	if name == "" {
		return errors.New("config: name is required")
	}
	if len(name) > 128 {
		return errors.New("config: name: must be at most 128 characters")
	}
	if allDigits(name) {
		return fmt.Errorf("config: name %q: must not be numeric", name)
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("config: name %q: contains control characters", name)
		}
	}
	return nil
}

func validateTunAddress(addr string) error {
	ip, ipnet, err := net.ParseCIDR(addr)
	if err != nil {
		return fmt.Errorf("config: address %q: %w", addr, err)
	}
	if ip.To4() == nil || ipnet.IP.To4() == nil {
		return fmt.Errorf("config: address %q: must be IPv4", addr)
	}
	ones, bits := ipnet.Mask.Size()
	if bits != 32 || ones < 8 || ones > 30 {
		return fmt.Errorf("config: address %q: prefix must be between /8 and /30", addr)
	}
	return nil
}

func allDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

// DefaultRelayAuthMaxFailures is the default failed-proof limit per remote
// IP for a relay.
const DefaultRelayAuthMaxFailures = 10

// DefaultAuthFailureWindow is the default failure counting window.
const DefaultAuthFailureWindow = 300 * time.Second

// AuthLimit returns the effective per-IP failed authentication limit and its
// window. A limit of 0 means the limit is disabled.
func (c *RelayConfig) AuthLimit() (int, time.Duration) {
	max := c.AuthMaxFailures
	switch {
	case max == 0:
		max = DefaultRelayAuthMaxFailures
	case max < 0:
		max = 0
	}
	window := time.Duration(c.AuthFailureWindowSeconds) * time.Second
	if window <= 0 {
		window = DefaultAuthFailureWindow
	}
	return max, window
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
	if c.DashboardListen != "" {
		if err := validateListen("dashboard_listen", c.DashboardListen); err != nil {
			return nil, err
		}
		if len(c.DashboardToken) < 24 {
			return nil, errors.New("config: dashboard_token is required and must be at least 24 characters when dashboard_listen is set")
		}
		if strings.ContainsAny(c.DashboardToken, " \t\r\n") {
			return nil, errors.New("config: dashboard_token must not contain whitespace")
		}
	} else if c.DashboardToken != "" {
		return nil, errors.New("config: dashboard_token requires dashboard_listen")
	}
	if c.AuthMaxFailures < -1 {
		return nil, errors.New("config: auth_max_failures must be >= -1 (-1 disables the limit)")
	}
	if c.AuthFailureWindowSeconds < 0 {
		return nil, errors.New("config: auth_failure_window_seconds must be >= 0")
	}
	if (c.DashboardTLSCert == "") != (c.DashboardTLSKey == "") {
		return nil, errors.New("config: dashboard_tls_cert and dashboard_tls_key must be set together")
	}
	if c.DashboardTLSCert != "" && c.DashboardListen == "" {
		return nil, errors.New("config: dashboard TLS requires dashboard_listen")
	}
	if c.DashboardListen != "" && c.DashboardTLSCert == "" && !c.DashboardAllowPlainHTTP {
		if err := requireLoopback("dashboard_listen", c.DashboardListen); err != nil {
			return nil, errors.New("config: dashboard_listen needs dashboard_tls_cert and dashboard_tls_key for a non-loopback address (or set dashboard_allow_plain_http: true for a trusted local network)")
		}
	}
	if c.DashboardTLSCert != "" {
		for name, p := range map[string]string{"dashboard_tls_cert": c.DashboardTLSCert, "dashboard_tls_key": c.DashboardTLSKey} {
			resolved := filepath.Clean(p)
			if !filepath.IsAbs(resolved) {
				resolved = filepath.Join(filepath.Dir(path), resolved)
			}
			if _, err := os.Stat(resolved); err != nil {
				return nil, fmt.Errorf("config: %s: %w", name, err)
			}
			switch name {
			case "dashboard_tls_cert":
				c.DashboardTLSCert = resolved
			case "dashboard_tls_key":
				c.DashboardTLSKey = resolved
			}
		}
	}
	if c.AuditLog != "" {
		p := filepath.Clean(c.AuditLog)
		if !filepath.IsAbs(p) {
			p = filepath.Join(filepath.Dir(path), p)
		}
		c.AuditLog = p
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
	if err := validateClientIdentities(&c); err != nil {
		return nil, err
	}
	c.LogLevel = normalizeLogLevel(c.LogLevel)
	if c.Enroll != nil {
		if err := validateEnroll(c.Enroll); err != nil {
			return nil, err
		}
		resolveEnrollPaths(path, c.Enroll)
	}
	if c.NodeHealth != nil {
		if err := validateNodeHealth(c.NodeHealth); err != nil {
			return nil, err
		}
	}
	if c.Admin != nil {
		if err := validateAdmin(path, &c); err != nil {
			return nil, err
		}
	}
	if err := validatePolicy(path, &c); err != nil {
		return nil, err
	}
	return &c, nil
}

// PolicyEnforced reports whether the relay enforces egress policy. It is true
// when a policy section is present and enforced is not false.
func (c *RelayConfig) PolicyEnforced() bool {
	if c == nil || c.Policy == nil {
		return false
	}
	return c.Policy.Enforced == nil || *c.Policy.Enforced
}

func boolPtr(v bool) *bool { return &v }

func validateClientIdentities(rc *RelayConfig) error {
	subject := strings.TrimSpace(rc.ClientSubject)
	if subject == "" {
		subject = DefaultClientSubject
	}
	clean, err := policy.CleanSubjects([]string{subject})
	if err != nil || len(clean) != 1 {
		return errors.New("config: client_subject is invalid")
	}
	rc.ClientSubject = clean[0]

	if len(rc.ClientIdentities) > maxClientIdentities {
		return fmt.Errorf("config: too many client_identities (max %d)", maxClientIdentities)
	}
	agentTok, _ := auth.DecodeEnvelope(rc.AgentToken, auth.TokenLen)
	clientTok, _ := auth.DecodeEnvelope(rc.ClientToken, auth.TokenLen)
	seenTokens := map[string]bool{
		string(agentTok):  true,
		string(clientTok): true,
	}
	for i := range rc.ClientIdentities {
		ci := &rc.ClientIdentities[i]
		token, err := auth.DecodeEnvelope(strings.TrimSpace(ci.Token), auth.TokenLen)
		if err != nil {
			return fmt.Errorf("config: client_identities[%d].token: %w", i, err)
		}
		key := string(token)
		if seenTokens[key] {
			return fmt.Errorf("config: client_identities[%d].token duplicates another relay token", i)
		}
		seenTokens[key] = true
		ci.Token = strings.TrimSpace(ci.Token)
		subjects, err := policy.CleanSubjects(ci.Subjects)
		if err != nil {
			return fmt.Errorf("config: client_identities[%d].subjects: %w", i, err)
		}
		if len(subjects) == 0 {
			return fmt.Errorf("config: client_identities[%d].subjects needs at least one subject", i)
		}
		ci.Subjects = subjects
	}
	return nil
}

// validatePolicy resolves the policy store and enforces its safety rules. An
// admin block without an explicit policy section keeps its policy_file and
// enforces it: an editable policy that filters nothing would be misleading.
func validatePolicy(configPath string, rc *RelayConfig) error {
	if rc.Policy == nil && rc.Admin == nil {
		return nil
	}
	resolve := func(p string) string {
		if filepath.IsAbs(p) {
			return filepath.Clean(p)
		}
		return filepath.Join(filepath.Dir(configPath), filepath.Clean(p))
	}
	if rc.Policy == nil {
		rc.Policy = &PolicyConfig{File: rc.Admin.PolicyFile, Enforced: boolPtr(true)}
	}
	p := rc.Policy
	if p.Enforced == nil {
		p.Enforced = boolPtr(true)
	}
	file := strings.TrimSpace(p.File)
	if file == "" {
		if rc.Admin == nil {
			return errors.New("config: policy.file is required")
		}
		file = rc.Admin.PolicyFile
	}
	p.File = resolve(file)
	if rc.Admin != nil {
		if filepath.Clean(p.File) != filepath.Clean(rc.Admin.PolicyFile) {
			return errors.New("config: policy.file and admin.policy_file must name the same file")
		}
		rc.Admin.PolicyFile = p.File
	}
	if strings.TrimSpace(rc.AuditLog) == "" {
		return errors.New("config: policy requires audit_log so every policy decision is recorded")
	}
	return nil
}

func validateAdmin(configPath string, rc *RelayConfig) error {
	a := rc.Admin
	if strings.TrimSpace(rc.AuditLog) == "" {
		return errors.New("config: admin requires audit_log so admin actions are recorded")
	}
	if err := validateListen("admin.listen", a.Listen); err != nil {
		return err
	}
	if (a.TLSCert == "") != (a.TLSKey == "") {
		return errors.New("config: admin.tls_cert and admin.tls_key must be set together")
	}
	resolve := func(p string) string {
		if filepath.IsAbs(p) {
			return filepath.Clean(p)
		}
		return filepath.Join(filepath.Dir(configPath), filepath.Clean(p))
	}
	if a.TLSCert != "" {
		a.TLSCert = resolve(a.TLSCert)
		a.TLSKey = resolve(a.TLSKey)
		if _, err := os.Stat(a.TLSCert); err != nil {
			return fmt.Errorf("config: admin.tls_cert: %w", err)
		}
		if _, err := os.Stat(a.TLSKey); err != nil {
			return fmt.Errorf("config: admin.tls_key: %w", err)
		}
	} else if err := requireLoopback("admin.listen", a.Listen); err != nil {
		return errors.New("config: admin.listen needs admin.tls_cert and admin.tls_key for a non-loopback address")
	}
	if strings.TrimSpace(a.PolicyFile) == "" {
		return errors.New("config: admin.policy_file is required")
	}
	a.PolicyFile = resolve(a.PolicyFile)
	if a.SessionTTLSeconds == 0 {
		a.SessionTTLSeconds = DefaultAdminSessionTTLSeconds
	} else if a.SessionTTLSeconds < 60 || a.SessionTTLSeconds > 7*24*60*60 {
		return errors.New("config: admin.session_ttl_seconds must be between 60 and 604800")
	}
	if strings.TrimSpace(a.SessionStore) != "" {
		a.SessionStore = resolve(a.SessionStore)
	}
	if strings.TrimSpace(a.BreakGlassFile) != "" {
		a.BreakGlassFile = resolve(a.BreakGlassFile)
	}
	o := &a.OIDC
	if err := validateProviderURL("admin.oidc.issuer", o.Issuer, true); err != nil {
		return err
	}
	o.Issuer = strings.TrimRight(o.Issuer, "/")
	if strings.TrimSpace(o.ClientID) == "" || len(o.ClientID) > 256 || strings.ContainsAny(o.ClientID, " \t\r\n") {
		return errors.New("config: admin.oidc.client_id is required")
	}
	if len(o.ClientSecret) > 4096 {
		return errors.New("config: admin.oidc.client_secret is too long")
	}
	if err := validateProviderURL("admin.oidc.redirect_url", o.RedirectURL, true); err != nil {
		return err
	}
	if len(o.Scopes) == 0 {
		o.Scopes = []string{"openid", "profile", "email"}
	}
	seenOpenID := false
	for _, s := range o.Scopes {
		if s == "" || strings.ContainsAny(s, " \t\r\n") {
			return errors.New("config: admin.oidc.scopes contains an invalid scope")
		}
		if s == "openid" {
			seenOpenID = true
		}
	}
	if !seenOpenID {
		return errors.New("config: admin.oidc.scopes must include openid")
	}
	if o.GroupsClaim == "" {
		o.GroupsClaim = "groups"
	}
	if len(o.GroupsClaim) > 128 || strings.ContainsAny(o.GroupsClaim, " \t\r\n") {
		return errors.New("config: admin.oidc.groups_claim is invalid")
	}
	if len(o.RoleMap) == 0 && o.DefaultRole == "" {
		return errors.New("config: admin.oidc.role_map or default_role is required")
	}
	for group, role := range o.RoleMap {
		if strings.TrimSpace(group) == "" || len(group) > 256 || strings.ContainsAny(group, "\x00\r\n") {
			return errors.New("config: admin.oidc.role_map contains an invalid group name")
		}
		if !rbac.ValidRole(role) {
			return fmt.Errorf("config: admin.oidc.role_map[%q] has unknown role %q", group, role)
		}
	}
	if o.DefaultRole != "" && !rbac.ValidRole(o.DefaultRole) {
		return fmt.Errorf("config: admin.oidc.default_role has unknown role %q", o.DefaultRole)
	}
	return nil
}

// validateProviderURL accepts HTTPS URLs, or plain HTTP only on a loopback
// host (used by local providers and tests).
func validateProviderURL(field, raw string, pathAllowed bool) error {
	if strings.TrimSpace(raw) == "" {
		return fmt.Errorf("config: %s is required", field)
	}
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.Host == "" {
		return fmt.Errorf("config: %s must be an absolute URL", field)
	}
	if u.User != nil || u.Fragment != "" {
		return fmt.Errorf("config: %s must not contain user info or a fragment", field)
	}
	if !pathAllowed && (u.Path != "" && u.Path != "/") {
		return fmt.Errorf("config: %s must not contain a path", field)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		host := u.Hostname()
		ip := net.ParseIP(host)
		if strings.EqualFold(host, "localhost") || (ip != nil && ip.IsLoopback()) {
			return nil
		}
		return fmt.Errorf("config: %s must use https (http is allowed only on loopback)", field)
	default:
		return fmt.Errorf("config: %s must use https", field)
	}
}

func validateNodeHealth(n *NodeHealthConfig) error {
	for _, f := range []struct {
		name string
		val  int
	}{
		{"node_health.egress_timeout_seconds", n.EgressTimeoutSeconds},
		{"node_health.stats_timeout_seconds", n.StatsTimeoutSeconds},
		{"node_health.switch_cooldown_seconds", n.SwitchCooldownSeconds},
	} {
		if f.val < 0 {
			return fmt.Errorf("config: %s must be >= 0", f.name)
		}
	}
	return nil
}

// AutoFailoverEnabled reports whether relay-side node health supervision is
// on. It defaults to true: a relay that receives egress stats should act on
// them unless the operator explicitly opts out.
func (c *RelayConfig) AutoFailoverEnabled() bool {
	return c.NodeHealth == nil || c.NodeHealth.AutoFailover == nil || *c.NodeHealth.AutoFailover
}

// EgressTimeout returns the configured egress freshness window, or 0 when
// unset so the relay can apply its own default.
func (c *RelayConfig) EgressTimeout() int {
	if c.NodeHealth == nil {
		return 0
	}
	return c.NodeHealth.EgressTimeoutSeconds
}

// StatsTimeout returns the configured stats freshness window, or 0 when unset.
func (c *RelayConfig) StatsTimeout() int {
	if c.NodeHealth == nil {
		return 0
	}
	return c.NodeHealth.StatsTimeoutSeconds
}

// SwitchCooldown returns the configured minimum gap between switches, or 0.
func (c *RelayConfig) SwitchCooldown() int {
	if c.NodeHealth == nil {
		return 0
	}
	return c.NodeHealth.SwitchCooldownSeconds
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
	if e.CertValidityDays < 0 || e.CertValidityDays > 3650 {
		return fmt.Errorf("config: enroll.cert_validity_days must be between 0 and 3650 (0 uses the 30-day default)")
	}
	if e.CertValidityDays == 0 {
		e.CertValidityDays = 30
	}
	if e.BinDir == "" {
		e.BinDir = filepath.Join(filepath.Dir(e.StateFile), "bin")
	}
	if err := validateHostPortList("enroll.relay_candidates", e.RelayCandidates); err != nil {
		return err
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
	if c.KeyID != "" {
		if len(c.KeyID) > 128 {
			return nil, errors.New("config: key_id is malformed")
		}
		keyNode, _, err := secure.ParseNodeKeyID(c.KeyID)
		if err != nil {
			return nil, fmt.Errorf("config: key_id: %w", err)
		}
		if c.NodeID != "" && keyNode != c.NodeID {
			return nil, errors.New("config: key_id must match node_id (optionally with @epoch)")
		}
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
	if err := validateHostPortList("relay_candidates", c.RelayCandidates); err != nil {
		return nil, err
	}
	if err := validateHostPortList("egress_probe", c.EgressProbe); err != nil {
		return nil, err
	}
	if len(c.EgressProbe) == 0 {
		c.EgressProbe = append([]string(nil), DefaultEgressProbe...)
	}
	c.EgressInterface = strings.TrimSpace(c.EgressInterface)
	c.PublicIPLookupURL = strings.TrimSpace(c.PublicIPLookupURL)
	if c.PublicIPLookupURL != "" {
		if err := validateProviderURL("public_ip_lookup_url", c.PublicIPLookupURL, true); err != nil {
			return nil, err
		}
	}
	c.LogLevel = normalizeLogLevel(c.LogLevel)
	return &c, nil
}

// DefaultEgressProbe is the small set of direct targets the agent dials to
// decide whether this node still has internet. Multiple independent
// providers keep a single outage or filter from producing false negatives.
var DefaultEgressProbe = []string{
	"1.1.1.1:443",
	"8.8.8.8:53",
	"9.9.9.9:443",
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
	if c.HTTPProxyListen != "" {
		if err := validateListen("http_proxy_listen", c.HTTPProxyListen); err != nil {
			return nil, err
		}
	}
	c.PublicIPLookupURL = strings.TrimSpace(c.PublicIPLookupURL)
	if c.PublicIPLookupURL != "" {
		if err := validateProviderURL("public_ip_lookup_url", c.PublicIPLookupURL, true); err != nil {
			return nil, err
		}
	}
	if c.SystemProxy {
		if c.HTTPProxyListen == "" {
			return nil, errors.New("config: http_proxy_listen is required when system_proxy is enabled")
		}
		if err := requireLoopback("http_proxy_listen", c.HTTPProxyListen); err != nil {
			return nil, err
		}
	}
	if c.SystemEnvProxy {
		if c.HTTPProxyListen == "" {
			return nil, errors.New("config: http_proxy_listen is required when system_env_proxy is enabled")
		}
		if err := requireLoopback("http_proxy_listen", c.HTTPProxyListen); err != nil {
			return nil, err
		}
	}
	switch c.ConnectPolicy {
	case "":
		c.ConnectPolicy = ConnectPolicyTunnelFallback
	case ConnectPolicyTunnel, ConnectPolicyTunnelFallback, ConnectPolicyDirect:
	default:
		return nil, fmt.Errorf("config: connect_policy %q: must be %q, %q or %q", c.ConnectPolicy,
			ConnectPolicyTunnel, ConnectPolicyTunnelFallback, ConnectPolicyDirect)
	}
	c.LogLevel = normalizeLogLevel(c.LogLevel)
	return &c, nil
}

// TunnelEnabled reports whether proxied connections may use the node tunnel.
func (c *ClientConfig) TunnelEnabled() bool {
	return c.ConnectPolicy != ConnectPolicyDirect
}

// DirectEnabled reports whether proxied connections may use a direct path.
func (c *ClientConfig) DirectEnabled() bool {
	return c.ConnectPolicy != ConnectPolicyTunnel
}

func requireLoopback(field, addr string) error {
	host, _, _ := net.SplitHostPort(addr)
	ip := net.ParseIP(host)
	if !strings.EqualFold(host, "localhost") && (ip == nil || !ip.IsLoopback()) {
		return fmt.Errorf("config: %s must bind to a loopback address", field)
	}
	return nil
}

func validateHostPortList(field string, addrs []string) error {
	for _, a := range addrs {
		if _, _, err := net.SplitHostPort(a); err != nil {
			return fmt.Errorf("config: %s %q: must be host:port", field, a)
		}
	}
	return nil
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
