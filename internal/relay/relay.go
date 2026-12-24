// Package relay implements the public rendezvous server. It authenticates one
// agent and one client, pairs them, and forwards frames without reading the
// end-to-end encrypted inner payloads.
package relay

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hassan200503/viaduct/internal/admin"
	"github.com/hassan200503/viaduct/internal/audit"
	"github.com/hassan200503/viaduct/internal/auth"
	"github.com/hassan200503/viaduct/internal/certgen"
	"github.com/hassan200503/viaduct/internal/config"
	"github.com/hassan200503/viaduct/internal/enroll"
	"github.com/hassan200503/viaduct/internal/nodewizard"
	"github.com/hassan200503/viaduct/internal/policy"
	"github.com/hassan200503/viaduct/internal/proto"
	"github.com/hassan200503/viaduct/internal/status"
	"github.com/hassan200503/viaduct/internal/version"
)

const (
	authTimeout    = 10 * time.Second
	readTimeout    = 60 * time.Second
	writeTimeout   = 30 * time.Second
	heartbeat      = 20
	statusInterval = 2 * time.Second
	maxPending     = 16

	defaultEgressTimeout  = 10 * time.Second
	defaultStatsTimeout   = 30 * time.Second
	defaultSwitchCooldown = 15 * time.Second
)

// Tuning knobs as vars so tests can run the supervisor fast; production keeps
// the defaults: supervise every 2s and require a down verdict to persist 6s
// (the agent probes every 5s, so that means a second probe confirmed it
// instead of one transient dial failure).
var (
	healthInterval  = 2 * time.Second
	failoverConfirm = 6 * time.Second
)

var errRejected = errors.New("relay: connection rejected")

// Server is the relay process.
type Server struct {
	cfg        *config.RelayConfig
	log        *slog.Logger
	tlsCfg     *tls.Config
	agentToken []byte
	clientTok  []byte
	start      time.Time
	enroll     *enroll.Service
	audit      *audit.Logger
	admin      *admin.Server
	// policy is the active egress policy shared with the admin API. When
	// policyEnforced is true, agents must apply it and support policy-v1.
	policy           *policy.Engine
	policyEnforced   bool
	clientSubject    string
	clientIdentities []clientIdentity
	policyAllows     atomic.Uint64
	policyDenies     atomic.Uint64
	// authLimiter throttles failed mTLS token proofs per remote IP;
	// dashLimiter does the same for failed relay dashboard tokens.
	authLimiter *failureLimiter
	dashLimiter *failureLimiter

	mu          sync.Mutex
	authMu      sync.Mutex
	agent       *peer
	standbys    []*peer
	client      *peer
	paired      bool
	agentStats  *status.AgentStats
	bytesAgent  atomic.Uint64
	bytesClient atomic.Uint64
	// traffic derives real one-second throughput history from the two byte
	// counters for the public dashboard.
	traffic trafficTracker
	// lastSeen records when each node last dropped its connection, keyed by
	// node ID. Persisted to presence.json so a relay restart does not reset
	// every enrolled device to "never seen".
	lastSeen map[string]time.Time
	// nodeMeta remembers each node's last self-report (hostname, platform,
	// addresses, public IP) so offline rows keep showing which device they
	// are instead of degrading to bare IDs. Keyed by node ID and persisted.
	nodeMeta map[string]*proto.NodeInfo
	// geoCache maps a self-reported public IP to a coarse "City, Country"
	// label resolved once per address. Empty string means a lookup failed;
	// the dashboard renders that as "-". Persisted with the rest of the
	// diagnostics so offline rows keep their location after a restart.
	geoCache map[string]string
	// geoMu guards geoPending, the in-flight set that keeps concurrent
	// registrations from spawning duplicate geolocation lookups. It never
	// guards geoCache (that stays under mu) and is never held across I/O.
	geoMu      sync.Mutex
	geoPending map[string]bool
	// lastAttempt records each node's most recent reachability report from
	// the /node-ping public path (guarded by mu). It answers the question
	// the data path cannot: is an offline device dark, or trying and
	// failing? Persisted across relay restarts.
	lastAttempt map[string]attemptRec

	// presencePath is where the diagnostics above are persisted
	// (presence.json beside the enroll state file); empty when enrollment
	// is disabled. persistKick coalesces saves, statusKick pushes a STATUS
	// frame to the connected dashboard immediately after a topology change
	// instead of waiting for the next 2s tick.
	presencePath string
	persistKick  chan struct{}
	statusKick   chan struct{}
	// lastAutoSwitch is when automatic failover last moved the active slot
	// (guarded by mu). It enforces the switch cooldown so a flapping node
	// cannot thrash the client between standbys.
	lastAutoSwitch time.Time

	connMu sync.Mutex
	conns  map[net.Conn]struct{}
	wg     sync.WaitGroup
}

// attemptRec is one accepted node-ping report.
type attemptRec struct {
	at  time.Time
	err string
}

// clientIdentity is one decoded client token and its policy subjects.
type clientIdentity struct {
	token    []byte
	subjects []string
}

type peer struct {
	server *Server
	role   string
	nodeID string
	// keyID is the enrolled node's end-to-end key id for this connection
	// (node-id or node-id@epoch after rotation). Empty for legacy agents;
	// the relay then advertises the plain node id.
	keyID  string
	info   *proto.NodeInfo
	conn   *tls.Conn
	remote string
	since  time.Time
	ready  atomic.Bool
	sendMu sync.Mutex
	closed sync.Once
	// subjects are the authenticated policy subjects for a client session.
	// The relay writes them into SESSION_INIT so clients cannot choose them.
	subjects []string
	// policyCapable records that the peer advertised the policy-v1 feature.
	policyCapable bool
	// policySent is the policy digest this connection has received. The
	// digest is immutable for the connection once pushed.
	policySent       atomic.Pointer[string]
	policyPushMu     sync.Mutex
	policyPushActive atomic.Bool

	// health is the node's own last self-report, recorded from every
	// AGENT_STATS frame (active and standby alike). It lets the relay see a
	// node whose tunnel is up but whose internet is not.
	healthMu sync.Mutex
	health   peerHealth
}

// peerHealth is the last health self-report from one agent. Zero statsAt
// means the peer has never sent stats (legacy agents send them too, so this
// is only a short window right after connecting).
type peerHealth struct {
	statsAt     time.Time
	egressOK    int8 // -1 unknown, 0 down, 1 up
	egressAt    time.Time
	egressAtSet time.Time
	egressErr   string
	downSince   time.Time
}

// recordStats merges one AGENT_STATS frame into the peer's health. The
// egress fields are optional: a legacy agent leaves the verdict unknown and
// the relay never fails over on egress alone for it.
func (p *peer) recordStats(st status.AgentStats, now time.Time) {
	p.healthMu.Lock()
	defer p.healthMu.Unlock()
	p.health.statsAt = now
	if st.EgressOK == nil {
		return
	}
	if st.EgressCheckedAt != nil {
		p.health.egressAt = *st.EgressCheckedAt
	}
	p.health.egressAtSet = now
	p.health.egressErr = st.EgressError
	if *st.EgressOK {
		p.health.egressOK = 1
		p.health.downSince = time.Time{}
		return
	}
	if p.health.egressOK != 0 {
		p.health.downSince = now
	}
	p.health.egressOK = 0
}

// healthSnapshot returns a consistent copy of the peer's health.
func (p *peer) healthSnapshot() peerHealth {
	p.healthMu.Lock()
	defer p.healthMu.Unlock()
	return p.health
}

func (h peerHealth) statsFresh(now time.Time, max time.Duration) bool {
	return !h.statsAt.IsZero() && now.Sub(h.statsAt) <= max
}

// egressFresh reports the current egress verdict when it is fresh enough to
// act on. A stale verdict (probes stopped) is treated as unknown.
func (h peerHealth) egressFresh(now time.Time, max time.Duration) (known, up bool) {
	if h.egressOK < 0 || h.egressAtSet.IsZero() || now.Sub(h.egressAtSet) > max {
		return false, false
	}
	return true, h.egressOK == 1
}

// New validates configuration material and prepares the relay.
func New(cfg *config.RelayConfig, logger *slog.Logger) (*Server, error) {
	if logger == nil {
		logger = slog.Default()
	}
	agentToken, err := cfg.AgentTokenBytes()
	if err != nil {
		return nil, fmt.Errorf("relay: agent token: %w", err)
	}
	clientToken, err := cfg.ClientTokenBytes()
	if err != nil {
		return nil, fmt.Errorf("relay: client token: %w", err)
	}
	tlsCfg, err := certgen.ServerTLSConfig(cfg.TLS.Cert, cfg.TLS.Key, cfg.TLS.CA)
	if err != nil {
		return nil, err
	}
	clientSubject := strings.TrimSpace(cfg.ClientSubject)
	if clientSubject == "" {
		clientSubject = config.DefaultClientSubject
	}
	if clean, err := policy.CleanSubjects([]string{clientSubject}); err != nil || len(clean) != 1 {
		return nil, errors.New("relay: client_subject is invalid")
	} else {
		clientSubject = clean[0]
	}
	clientIdentities, err := relayClientIdentities(cfg, agentToken, clientToken)
	if err != nil {
		return nil, err
	}
	policyPath, policyEnforced, err := effectivePolicy(cfg)
	if err != nil {
		return nil, err
	}
	maxFail, failWindow := cfg.AuthLimit()
	s := &Server{
		cfg:              cfg,
		log:              logger,
		tlsCfg:           tlsCfg,
		agentToken:       agentToken,
		clientTok:        clientToken,
		clientSubject:    clientSubject,
		clientIdentities: clientIdentities,
		start:            time.Now(),
		authLimiter:      newFailureLimiter(maxFail, failWindow),
		dashLimiter:      newFailureLimiter(maxFail, failWindow),
		conns:            make(map[net.Conn]struct{}),
		lastSeen:         make(map[string]time.Time),
		nodeMeta:         make(map[string]*proto.NodeInfo),
		geoCache:         make(map[string]string),
		lastAttempt:      make(map[string]attemptRec),
		statusKick:       make(chan struct{}, 1),
		persistKick:      make(chan struct{}, 1),
	}
	if cfg.AuditLog != "" {
		auditLog, err := audit.Open(cfg.AuditLog)
		if err != nil {
			return nil, fmt.Errorf("relay: audit log: %w", err)
		}
		s.audit = auditLog
	}
	if policyPath != "" && strings.TrimSpace(cfg.AuditLog) == "" {
		return nil, errors.New("relay: policy requires audit_log")
	}
	var engine *policy.Engine
	if policyPath != "" {
		engine, err = loadOrInitPolicy(policyPath, s.audit)
		if err != nil {
			return nil, fmt.Errorf("relay: policy: %w", err)
		}
		if raw, _ := engine.Raw(); policyEnforced && len(raw) > proto.MaxPolicySize {
			return nil, fmt.Errorf("relay: policy is %d bytes; agents accept at most %d", len(raw), proto.MaxPolicySize)
		}
		s.policy = engine
		s.policyEnforced = policyEnforced
	}
	if cfg.Admin != nil {
		if s.audit == nil {
			return nil, errors.New("relay: admin requires audit_log")
		}
		// effectivePolicy always yields a store when Admin is set, so engine
		// is non-nil here.
		adminSrv, err := admin.New(cfg.Admin, engine, s.audit, logger)
		if err != nil {
			return nil, fmt.Errorf("relay: admin: %w", err)
		}
		s.admin = adminSrv
	}
	if cfg.Enroll != nil {
		// Keep per-node diagnostics next to the enrollment state so a
		// redeploy or restart never forgets a device that has connected
		// before.
		if cfg.Enroll.StateFile != "" {
			s.presencePath = filepath.Join(filepath.Dir(cfg.Enroll.StateFile), "presence.json")
			s.loadPresence()
		}
		svc, err := enroll.New(enroll.EnrollOptions{
			BaseURL:         cfg.Enroll.BaseURL,
			RelayAddr:       cfg.Enroll.RelayAddr,
			ServerName:      cfg.Enroll.ServerName,
			CACertPath:      cfg.Enroll.CACert,
			CAKeyPath:       cfg.Enroll.CAKey,
			E2EKey:          cfg.Enroll.E2EKey,
			StateFile:       cfg.Enroll.StateFile,
			MaxNodes:        cfg.Enroll.MaxNodes,
			Audit:           s.audit,
			Heartbeat:       heartbeat,
			ZrokShare:       cfg.Enroll.ZrokShare,
			ZrokDial:        cfg.Enroll.ZrokDial,
			ZrokToken:       cfg.Enroll.ZrokToken,
			RelayCandidates: cfg.Enroll.RelayCandidates,
			CertValidity:    time.Duration(cfg.Enroll.CertValidityDays) * 24 * time.Hour,
		})
		if err != nil {
			return nil, fmt.Errorf("relay: enroll service: %w", err)
		}
		s.enroll = svc
	}
	return s, nil
}

// Run accepts connections until ctx is canceled. It returns nil on orderly
// shutdown.
func (s *Server) Run(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.cfg.Listen)
	if err != nil {
		return fmt.Errorf("relay: listen %s: %w", s.cfg.Listen, err)
	}
	defer ln.Close()
	healthLn, err := net.Listen("tcp", s.cfg.HealthListen)
	if err != nil {
		return fmt.Errorf("relay: health listen %s: %w", s.cfg.HealthListen, err)
	}
	var dashLn net.Listener
	if s.cfg.DashboardListen != "" {
		dashLn, err = net.Listen("tcp", s.cfg.DashboardListen)
		if err != nil {
			healthLn.Close()
			return fmt.Errorf("relay: dashboard listen %s: %w", s.cfg.DashboardListen, err)
		}
		if s.cfg.DashboardTLSCert != "" {
			cert, err := tls.LoadX509KeyPair(s.cfg.DashboardTLSCert, s.cfg.DashboardTLSKey)
			if err != nil {
				dashLn.Close()
				healthLn.Close()
				return fmt.Errorf("relay: dashboard TLS: %w", err)
			}
			dashLn = tls.NewListener(dashLn, &tls.Config{
				Certificates: []tls.Certificate{cert},
				MinVersion:   tls.VersionTLS12,
			})
		}
	}
	var adminLn net.Listener
	if s.cfg.Admin != nil && s.admin != nil {
		adminLn, err = net.Listen("tcp", s.cfg.Admin.Listen)
		if err != nil {
			if dashLn != nil {
				dashLn.Close()
			}
			healthLn.Close()
			return fmt.Errorf("relay: admin listen %s: %w", s.cfg.Admin.Listen, err)
		}
		if s.cfg.Admin.TLSCert != "" {
			cert, err := tls.LoadX509KeyPair(s.cfg.Admin.TLSCert, s.cfg.Admin.TLSKey)
			if err != nil {
				adminLn.Close()
				if dashLn != nil {
					dashLn.Close()
				}
				healthLn.Close()
				return fmt.Errorf("relay: admin TLS: %w", err)
			}
			adminLn = tls.NewListener(adminLn, &tls.Config{
				Certificates: []tls.Certificate{cert},
				MinVersion:   tls.VersionTLS12,
			})
		}
	}
	healthSrv := &http.Server{
		Handler:           s.healthHandler(),
		MaxHeaderBytes:    16 << 10,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		// No WriteTimeout: the health listener also serves the node wizard's
		// multi-megabyte binaries through the public share. A write timeout
		// here severed slow (real-world bandwidth) downloads mid-body -
		// curl error 18 with megabytes missing. The zrok frontend applies
		// its own timeouts; slow-reader goroutines here are bounded by it.
		WriteTimeout: 0,
		IdleTimeout:  60 * time.Second,
	}
	go func() {
		if err := healthSrv.Serve(healthLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.log.Error("health server stopped", "err", err)
		}
	}()
	var dashSrv *http.Server
	if dashLn != nil {
		dashSrv = &http.Server{
			Handler:           s.dashboardHandler(),
			MaxHeaderBytes:    16 << 10,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      10 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
		go func() {
			if err := dashSrv.Serve(dashLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				s.log.Error("dashboard server stopped", "err", err)
			}
		}()
	}
	var adminSrv *http.Server
	if adminLn != nil {
		adminSrv = &http.Server{
			Handler:           s.admin,
			MaxHeaderBytes:    16 << 10,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      15 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
		go func() {
			if err := adminSrv.Serve(adminLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				s.log.Error("admin server stopped", "err", err)
			}
		}()
	}
	adminAddr := ""
	if s.cfg.Admin != nil {
		adminAddr = s.cfg.Admin.Listen
	}
	s.log.Info("relay listening",
		"addr", s.cfg.Listen, "health", s.cfg.HealthListen,
		"dashboard", s.cfg.DashboardListen, "admin", adminAddr, "version", version.Version)

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()
	statusDone := make(chan struct{})
	go s.statusLoop(runCtx, statusDone)
	healthDone := make(chan struct{})
	go s.healthLoop(runCtx, healthDone)
	trafficDone := make(chan struct{})
	go s.trafficLoop(runCtx, trafficDone)
	presenceStop := make(chan struct{})
	presenceDone := make(chan struct{})
	go s.presenceLoop(presenceStop, presenceDone)

	var shutdownOnce sync.Once
	shutdown := func() {
		shutdownOnce.Do(func() {
			cancelRun()
			ln.Close()
			s.closeAll()
			if dashSrv != nil {
				_ = dashSrv.Close()
			}
			if adminSrv != nil {
				_ = adminSrv.Close()
			}
			shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = healthSrv.Shutdown(shCtx)
		})
	}
	go func() {
		<-ctx.Done()
		shutdown()
	}()

	sem := make(chan struct{}, maxPending)
	var acceptErr error
acceptLoop:
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				break
			}
			if ne, ok := err.(net.Error); ok && ne.Temporary() {
				s.log.Warn("temporary accept error", "err", err)
				time.Sleep(100 * time.Millisecond)
				continue
			}
			acceptErr = err
			break
		}
		if tcp, ok := conn.(*net.TCPConn); ok {
			_ = tcp.SetKeepAlive(true)
			_ = tcp.SetKeepAlivePeriod(15 * time.Second)
		}
		s.track(conn)
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			conn.Close()
			s.untrack(conn)
			break acceptLoop
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer func() { <-sem }()
			defer s.untrack(c)
			s.serveConn(ctx, c)
		}(conn)
	}

	shutdown()
	s.wg.Wait()
	<-statusDone
	<-healthDone
	<-trafficDone
	// Flush diagnostics only after every peer handler has recorded its
	// final drop, so the last-seen timestamps of a relay shutdown survive.
	close(presenceStop)
	<-presenceDone
	// Every peer handler has stopped; the audit log is safe to close.
	_ = s.audit.Close()
	if acceptErr != nil {
		return fmt.Errorf("relay: accept: %w", acceptErr)
	}
	s.log.Info("relay stopped")
	return nil
}

// effectivePolicy resolves the policy store path and whether enforcement is
// on. An admin section without an explicit policy section keeps its
// policy_file and enforces it. A policy section without a file falls back to
// admin.policy_file; when both name a file they must agree.
func effectivePolicy(cfg *config.RelayConfig) (path string, enforced bool, err error) {
	switch {
	case cfg.Policy != nil:
		path = strings.TrimSpace(cfg.Policy.File)
		enforced = cfg.Policy.Enforced == nil || *cfg.Policy.Enforced
		if path == "" && cfg.Admin != nil {
			path = cfg.Admin.PolicyFile
		}
		if path == "" {
			return "", false, errors.New("relay: policy.file is required")
		}
		if cfg.Admin != nil && filepath.Clean(path) != filepath.Clean(cfg.Admin.PolicyFile) {
			return "", false, errors.New("relay: policy.file and admin.policy_file must name the same file")
		}
	case cfg.Admin != nil:
		path = cfg.Admin.PolicyFile
		enforced = true
	}
	if path == "" && enforced {
		return "", false, errors.New("relay: policy file is required when enforcement is enabled")
	}
	return path, enforced, nil
}

// relayClientIdentities decodes and validates the per-client token table.
// Identity tokens must be well formed, distinct from each other and from the
// agent and legacy client tokens, and carry at least one valid subject.
func relayClientIdentities(cfg *config.RelayConfig, agentToken, clientToken []byte) ([]clientIdentity, error) {
	if len(cfg.ClientIdentities) == 0 {
		return nil, nil
	}
	seen := map[string]bool{
		string(agentToken):  true,
		string(clientToken): true,
	}
	out := make([]clientIdentity, 0, len(cfg.ClientIdentities))
	for i, ci := range cfg.ClientIdentities {
		tok, err := auth.DecodeEnvelope(strings.TrimSpace(ci.Token), auth.TokenLen)
		if err != nil {
			return nil, fmt.Errorf("relay: client_identities[%d].token: %w", i, err)
		}
		if seen[string(tok)] {
			return nil, fmt.Errorf("relay: client_identities[%d].token duplicates another relay token", i)
		}
		seen[string(tok)] = true
		subjects, err := policy.CleanSubjects(ci.Subjects)
		if err != nil {
			return nil, fmt.Errorf("relay: client_identities[%d].subjects: %w", i, err)
		}
		if len(subjects) == 0 {
			return nil, fmt.Errorf("relay: client_identities[%d].subjects needs at least one subject", i)
		}
		out = append(out, clientIdentity{token: tok, subjects: subjects})
	}
	return out, nil
}

// loadOrInitPolicy loads the admin-managed policy file. A missing file is
// created as an empty deny-by-default policy so a fresh deployment starts
// closed. An existing but invalid file fails startup instead of silently
// resetting policy.
func loadOrInitPolicy(path string, auditLog *audit.Logger) (*policy.Engine, error) {
	engine, err := policy.LoadFile(path, auditLog)
	if err == nil {
		return engine, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	empty := &policy.Set{Version: policy.Version, Rules: []policy.Rule{}}
	if err := policy.SaveFile(path, empty); err != nil {
		return nil, err
	}
	return policy.LoadFile(path, auditLog)
}

func (s *Server) statusLoop(ctx context.Context, done chan<- struct{}) {
	defer close(done)
	ticker := time.NewTicker(statusInterval)
	defer ticker.Stop()
	push := func() {
		// Drop connections of nodes revoked since they authenticated: a
		// revoked device must not keep serving traffic, and its row must
		// disappear from the dashboard without waiting for the next
		// reconnect.
		s.evictRevoked()
		s.pushPolicyUpdate()
		s.mu.Lock()
		client := s.client
		s.mu.Unlock()
		if client == nil || !client.ready.Load() {
			return
		}
		if err := client.sendJSON(proto.TStatus, s.snapshot()); err != nil {
			s.log.Debug("status send failed; closing client", "err", err)
			client.close()
		}
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			push()
		case <-s.statusKick:
			push()
		}
	}
}

// policyDigestSent reports the policy digest already pushed to this peer.
func (p *peer) policyDigestSent() string {
	if v := p.policySent.Load(); v != nil {
		return *v
	}
	return ""
}

// sendPolicyTo streams the current policy snapshot to an agent as POLICY
// chunks. The digest is recorded only after the final chunk is written; a
// failed push leaves the peer unsynced so the caller closes it.
func (s *Server) sendPolicyTo(p *peer) error {
	if !s.policyEnforced || s.policy == nil {
		return nil
	}
	if p == nil || p.role != "agent" || !p.policyCapable {
		return errors.New("relay: agent does not support egress policy")
	}
	data, digest := s.policy.Raw()
	if len(data) == 0 || len(data) > proto.MaxPolicySize {
		return fmt.Errorf("relay: policy snapshot size %d is out of range", len(data))
	}
	p.policyPushMu.Lock()
	defer p.policyPushMu.Unlock()
	if p.policyDigestSent() == digest {
		return nil
	}
	seq := 0
	for off := 0; off < len(data); {
		end := off + proto.MaxPolicyChunk
		if end > len(data) {
			end = len(data)
		}
		chunk := proto.PolicyChunk{
			Digest: digest, Seq: seq, Last: end == len(data), Data: data[off:end],
		}
		if err := p.sendJSON(proto.TPolicy, chunk); err != nil {
			return err
		}
		seq++
		off = end
	}
	d := digest
	p.policySent.Store(&d)
	s.log.Info("policy sent to agent", "node", p.nodeID, "digest", digest, "bytes", len(data), "chunks", seq)
	return nil
}

// pushPolicyUpdate sends the active policy to every ready agent whose last
// snapshot digest differs. At most one push runs per peer at a time, and a
// failed push closes the agent so it cannot serve with a stale or missing
// policy.
func (s *Server) pushPolicyUpdate() {
	if !s.policyEnforced || s.policy == nil {
		return
	}
	digest := s.policy.Digest()
	s.mu.Lock()
	var agents []*peer
	if s.agent != nil && s.agent.ready.Load() {
		agents = append(agents, s.agent)
	}
	for _, sp := range s.standbys {
		if sp.ready.Load() {
			agents = append(agents, sp)
		}
	}
	s.mu.Unlock()
	for _, p := range agents {
		if !p.policyCapable {
			s.log.Warn("closing agent without policy support", "node", p.nodeID)
			p.close()
			continue
		}
		if p.policyDigestSent() == digest {
			continue
		}
		if !p.policyPushActive.CompareAndSwap(false, true) {
			continue
		}
		go func(p *peer) {
			defer p.policyPushActive.Store(false)
			if err := s.sendPolicyTo(p); err != nil {
				s.log.Warn("policy push failed; closing agent", "node", p.nodeID, "err", err)
				p.close()
			}
		}(p)
	}
}

// healthLoop supervises the active node. A node can hold the active slot
// while its own internet is gone (the relay's TCP session survives a WAN
// outage as long as the node's local access leg is up). When that happens the
// client is moved to a standby that still reports egress, which is what makes
// "the PC stays online while any node has internet" true without an operator.
func (s *Server) healthLoop(ctx context.Context, done chan<- struct{}) {
	defer close(done)
	ticker := time.NewTicker(healthInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.autoFailover(time.Now())
		}
	}
}

func (s *Server) autoFailover(now time.Time) {
	if !s.cfg.AutoFailoverEnabled() {
		return
	}
	egressTimeout := durationOr(s.cfg.EgressTimeout(), defaultEgressTimeout)
	statsTimeout := durationOr(s.cfg.StatsTimeout(), defaultStatsTimeout)
	cooldown := durationOr(s.cfg.SwitchCooldown(), defaultSwitchCooldown)

	s.mu.Lock()
	active := s.agent
	standbys := append([]*peer(nil), s.standbys...)
	lastSwitch := s.lastAutoSwitch
	s.mu.Unlock()

	if active == nil || active.nodeID == "" || len(standbys) == 0 {
		return
	}
	if !lastSwitch.IsZero() && now.Sub(lastSwitch) < cooldown {
		return
	}

	ah := active.healthSnapshot()
	statsStale := !ah.statsFresh(now, statsTimeout)
	egressKnown, egressUp := ah.egressFresh(now, egressTimeout)
	egressDown := egressKnown && !egressUp && !ah.downSince.IsZero() &&
		now.Sub(ah.downSince) >= failoverConfirm
	if !statsStale && !egressDown {
		return
	}

	// Rank candidates: fresh stats + fresh egress-up is best; fresh stats
	// with no verdict is a gamble worth taking only because the active node
	// is already known bad; a known-down standby is never selected.
	var chosen *peer
	bestScore := -1
	for _, sp := range standbys {
		h := sp.healthSnapshot()
		if !h.statsFresh(now, statsTimeout) {
			continue
		}
		known, up := h.egressFresh(now, egressTimeout)
		score := 1
		if known {
			if !up {
				continue
			}
			score = 2
		}
		if score > bestScore {
			chosen, bestScore = sp, score
		}
	}
	if chosen == nil {
		s.log.Warn("active node unhealthy but no usable standby",
			"active", active.nodeID, "stats_stale", statsStale, "egress_down", egressDown)
		return
	}

	s.mu.Lock()
	if s.agent != active {
		// An operator (or a reconnect) changed the slot while we evaluated.
		s.mu.Unlock()
		return
	}
	removed := false
	for i, sp := range s.standbys {
		if sp == chosen {
			s.standbys = append(s.standbys[:i], s.standbys[i+1:]...)
			removed = true
			break
		}
	}
	if !removed {
		s.mu.Unlock()
		return
	}
	s.agent = chosen
	s.agentStats = nil
	s.lastAutoSwitch = now
	client := s.client
	s.mu.Unlock()

	reason := "egress down"
	if statsStale {
		reason = "stats stale"
	}
	s.log.Warn("automatic node failover", "from", active.nodeID, "to", chosen.nodeID, "reason", reason)
	s.audit.Log(audit.Event{Event: "node.failover", Outcome: "ok", Node: chosen.nodeID, Detail: "from=" + active.nodeID + " reason=" + reason})
	s.kickStatus()
	s.kickPresence()
	// Closing the old node makes its supervisor reconnect it into the
	// standby queue, so it can take the active slot back once healthy.
	active.close()
	if client != nil && client.ready.Load() {
		if err := client.sendJSON(proto.TPeerLost, proto.PeerLost{Role: "agent"}); err != nil {
			client.close()
		}
	}
	s.repairPairing()
}

func durationOr(seconds int, fallback time.Duration) time.Duration {
	if seconds <= 0 {
		return fallback
	}
	return time.Duration(seconds) * time.Second
}

// kickStatus requests an immediate STATUS frame for the connected client.
// Dashboard-visible changes (node connected, dropped, switched, reported
// unreachable) should not wait up to statusInterval to become visible.
func (s *Server) kickStatus() {
	if s.statusKick == nil {
		return
	}
	select {
	case s.statusKick <- struct{}{}:
	default:
	}
}

// evictRevoked closes live agent connections whose enrollment token no
// longer resolves to a live node. Revocation is checked against the enroll
// registry (which reloads from disk), so `viaduct enroll -revoke` takes
// effect within one status tick without restarting the relay.
func (s *Server) evictRevoked() {
	if s.enroll == nil {
		return
	}
	allowed := make(map[string]bool)
	for _, e := range s.enrolledNodes() {
		if e.NodeID != "" && !e.Revoked {
			allowed[e.NodeID] = true
		}
	}
	s.mu.Lock()
	var victims []*peer
	if s.agent != nil && s.agent.nodeID != "" && !allowed[s.agent.nodeID] {
		victims = append(victims, s.agent)
	}
	for _, sp := range s.standbys {
		if sp.nodeID != "" && !allowed[sp.nodeID] {
			victims = append(victims, sp)
		}
	}
	s.mu.Unlock()
	for _, p := range victims {
		s.log.Warn("closing revoked node", "node", p.nodeID, "remote", p.remote)
		s.audit.Log(audit.Event{Event: "node.revoked", Outcome: "ok", Node: p.nodeID, Remote: remoteIP(p.remote)})
		p.close()
	}
}

func (s *Server) serveConn(ctx context.Context, raw net.Conn) {
	tc := tls.Server(raw, s.tlsCfg)
	defer tc.Close()
	if err := tc.SetDeadline(time.Now().Add(authTimeout)); err != nil {
		return
	}
	if err := tc.HandshakeContext(ctx); err != nil {
		// INFO: a failed handshake on the node path is a real diagnostic
		// signal (wrong binary, broken TLS stack); the node data port is not
		// internet-exposed, so scanner noise is not a concern here.
		s.log.Info("TLS handshake failed", "remote", raw.RemoteAddr().String(), "err", err)
		return
	}
	p, err := s.authenticate(tc)
	if err != nil {
		return
	}
	defer s.drop(p)
	s.log.Info("peer authenticated", "role", p.role, "remote", p.remote)
	for {
		if err := tc.SetReadDeadline(time.Now().Add(readTimeout)); err != nil {
			return
		}
		f, err := proto.ReadFrame(tc)
		if err != nil {
			if ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
				s.log.Info("peer disconnected", "role", p.role, "err", err)
			}
			return
		}
		if err := s.handle(p, f); err != nil {
			s.log.Warn("closing peer after protocol error", "role", p.role, "err", err)
			return
		}
	}
}

func remoteIP(remote string) string {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return remote
	}
	return host
}

// queueDetail describes where an authenticated agent landed for the audit
// log (active slot or standby queue position).
func queueDetail(active bool, p *peer, s *Server) string {
	if p.role != "agent" || p.nodeID == "" {
		return ""
	}
	if active {
		return "active"
	}
	s.mu.Lock()
	pos := 0
	for i, sp := range s.standbys {
		if sp == p {
			pos = i + 1
			break
		}
	}
	n := len(s.standbys)
	s.mu.Unlock()
	if pos > 0 {
		return "standby position=" + strconv.Itoa(pos) + " queue=" + strconv.Itoa(n)
	}
	return "standby"
}

// authReject sends an authentication error, counts the failure against the
// remote IP, and writes an audit event. It always returns errRejected.
func (s *Server) authReject(tc *tls.Conn, remote, role, code, message string) (*peer, error) {
	ip := remoteIP(remote)
	s.authLimiter.Fail(ip)
	s.audit.Log(audit.Event{Event: "auth.failed", Outcome: "denied", Role: role, Remote: ip, Detail: code + ": " + message})
	s.sendAuthError(tc, code, message)
	return nil, errRejected
}

func (s *Server) authenticate(tc *tls.Conn) (*peer, error) {
	remote := tc.RemoteAddr().String()
	ip := remoteIP(remote)
	if wait := s.authLimiter.RetryAfter(ip); wait > 0 {
		s.audit.Log(audit.Event{Event: "auth.rate_limited", Outcome: "denied", Remote: ip, Detail: "retry after " + wait.Round(time.Second).String()})
		s.sendAuthError(tc, "rate_limited", "too many failed attempts; retry later")
		return nil, errRejected
	}
	if err := tc.SetReadDeadline(time.Now().Add(authTimeout)); err != nil {
		return nil, err
	}
	f, err := proto.ReadFrame(tc)
	if err != nil {
		s.log.Debug("no hello", "remote", remote, "err", err)
		return nil, err
	}
	if f.Type != proto.THello || f.Channel != proto.ChannelControl || len(f.Payload) > proto.MaxControlLen {
		return s.authReject(tc, remote, "", "bad_hello", "expected HELLO")
	}
	var hello proto.Hello
	if err := proto.Unmarshal(f.Payload, &hello); err != nil {
		return s.authReject(tc, remote, "", "bad_hello", "malformed HELLO")
	}
	policyCapable := proto.HasFeature(hello.Features, proto.FeaturePolicyV1)
	if hello.Version != int(proto.Version) {
		return s.authReject(tc, remote, hello.Role, "bad_version", "unsupported protocol version")
	}
	if hello.Role != "agent" && hello.Role != "client" {
		return s.authReject(tc, remote, "", "bad_role", "role must be agent or client")
	}
	nonce, err := auth.DecodeEnvelope(hello.Nonce, auth.NonceLen)
	if err != nil {
		return s.authReject(tc, remote, hello.Role, "bad_hello", "malformed HELLO nonce")
	}
	state := tc.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return s.authReject(tc, remote, hello.Role, "bad_certificate", "client certificate required")
	}
	if cn := state.PeerCertificates[0].Subject.CommonName; cn != hello.Role {
		s.log.Warn("certificate role mismatch", "remote", remote, "claim", hello.Role, "cn", cn)
		return s.authReject(tc, remote, hello.Role, "cert_role_mismatch", "certificate role does not match")
	}
	challenge, err := auth.NewChallenge()
	if err != nil {
		s.sendAuthError(tc, "internal", "temporary failure")
		return nil, err
	}
	if err := tc.SetWriteDeadline(time.Now().Add(authTimeout)); err != nil {
		return nil, err
	}
	if err := proto.WriteFrame(tc, proto.Frame{
		Version: proto.Version, Type: proto.TAuthChallenge,
		Payload: proto.Marshal(proto.AuthChallenge{Challenge: auth.Encode(challenge)}),
	}); err != nil {
		return nil, err
	}
	if err := tc.SetReadDeadline(time.Now().Add(authTimeout)); err != nil {
		return nil, err
	}
	f, err = proto.ReadFrame(tc)
	if err != nil {
		return nil, err
	}
	if f.Type != proto.TAuthResponse || len(f.Payload) > proto.MaxControlLen {
		return s.authReject(tc, remote, hello.Role, "auth_failed", "expected AUTH_RESPONSE")
	}
	var resp proto.AuthResponse
	if err := proto.Unmarshal(f.Payload, &resp); err != nil {
		return s.authReject(tc, remote, hello.Role, "auth_failed", "malformed AUTH_RESPONSE")
	}
	proof, err := auth.DecodeProof(resp.Proof)
	if err != nil {
		return s.authReject(tc, remote, hello.Role, "auth_failed", "malformed proof")
	}
	// Authentication resolves along two paths:
	//  - enrolled node (agent + NodeID): the relay finds WHICH per-node token
	//    verifies the proof; the verified token's node must match the claim.
	//  - classic shared token: agents/clients of a single-agent deployment.
	nodeID := ""
	verified := false
	var subjects []string
	if hello.Role == "client" {
		if hello.NodeID != "" {
			return s.authReject(tc, remote, hello.Role, "bad_hello", "clients do not carry a node id")
		}
		if auth.Verify(s.clientTok, hello.Role, challenge, nonce, proof) {
			verified = true
			subjects = []string{s.clientSubject}
		} else {
			// Per-client identities: try every configured token so a client
			// only presents a proof, never a subject. Constant-time compare
			// runs for each token; the table is operator-configured.
			for _, ci := range s.clientIdentities {
				if auth.Verify(ci.token, hello.Role, challenge, nonce, proof) {
					verified = true
					subjects = append([]string(nil), ci.subjects...)
					break
				}
			}
		}
	} else if hello.NodeID != "" {
		if s.enroll == nil {
			return s.authReject(tc, remote, hello.Role, "auth_failed", "node enrollment not enabled")
		}
		for _, nt := range s.enroll.NodeTokens() {
			if auth.Verify(nt.Token, "agent", challenge, nonce, proof) {
				if nt.NodeID == hello.NodeID {
					verified = true
					nodeID = nt.NodeID
				}
				break // exactly one node token should verify
			}
		}
	} else if auth.Verify(s.agentToken, hello.Role, challenge, nonce, proof) {
		verified = true
	}
	if !verified {
		s.log.Warn("authentication failed", "role", hello.Role, "remote", remote)
		return s.authReject(tc, remote, hello.Role, "auth_failed", "invalid token proof")
	}
	// A node may present its current or previous key id after a rotation.
	// Anything else is rejected, so a forged id never reaches the client.
	keyID := ""
	if hello.Role == "agent" && nodeID != "" {
		if hello.KeyID != "" {
			if s.enroll == nil || !s.enroll.KeyIDAllowed(nodeID, hello.KeyID) {
				return s.authReject(tc, remote, hello.Role, "bad_key_id", "unknown node key id")
			}
			keyID = hello.KeyID
		}
	} else if hello.KeyID != "" {
		return s.authReject(tc, remote, hello.Role, "bad_hello", "only enrolled agents carry a key id")
	}
	if s.policyEnforced && !policyCapable {
		// An agent that cannot evaluate policy, or a client that would fall
		// back to a direct connection on a policy denial, lets traffic bypass
		// egress rules. Reject outdated peers until they are updated. This is
		// not counted as a credential failure, so they do not lock themselves
		// out after a few reconnect attempts.
		code, msg := "agent_update_required", "this relay enforces egress policy; update the agent"
		if hello.Role == "client" {
			code, msg = "client_update_required", "this relay enforces egress policy; update the client"
		}
		s.audit.Log(audit.Event{Event: "auth.failed", Outcome: "denied", Role: hello.Role, Node: nodeID, Remote: ip, Detail: code + ": " + msg})
		s.sendAuthError(tc, code, msg)
		return nil, errRejected
	}
	s.authLimiter.Reset(ip)

	s.authMu.Lock()
	defer s.authMu.Unlock()
	p := &peer{
		server: s, role: hello.Role, nodeID: nodeID, keyID: keyID, info: hello.NodeInfo,
		conn: tc, remote: remote, since: time.Now().UTC(),
		subjects: subjects, policyCapable: policyCapable,
	}
	other, replaced, active := s.register(p)
	s.kickPresence()
	s.kickStatus()
	if replaced != nil {
		// Newest valid connection owns the slot it claimed. This is what
		// makes recovery from half-open TCP (Wi-Fi switch, NAT rebinding,
		// sleeping laptop) automatic: the reconnecting peer evicts the stale
		// socket instead of waiting for the relay's read timeout.
		s.log.Warn("replacing previous peer", "role", p.role, "node", p.nodeID,
			"old_remote", replaced.remote, "new_remote", remote)
		s.audit.Log(audit.Event{Event: "peer.replaced", Outcome: "ok", Role: p.role, Node: p.nodeID, Remote: ip, Detail: "old_remote=" + replaced.remote})
		replaced.close()
	}
	s.audit.Log(audit.Event{Event: "auth.success", Outcome: "ok", Role: p.role, Node: p.nodeID, Remote: ip, Detail: queueDetail(active, p, s)})
	okMsg := proto.AuthOK{Version: int(proto.Version), HeartbeatSeconds: heartbeat, PolicyEnforced: s.policyEnforced}
	if p.role == "agent" && p.nodeID != "" {
		s.mu.Lock()
		okMsg.NodeID = p.nodeID
		okMsg.Active = s.agent == p
		for i, sp := range s.standbys {
			if sp == p {
				okMsg.QueuePosition = i + 1
				break
			}
		}
		okMsg.QueueLen = len(s.standbys)
		s.mu.Unlock()
	}
	if err := p.sendJSON(proto.TAuthOK, okMsg); err != nil {
		s.drop(p)
		return nil, err
	}
	if p.role == "agent" && s.policyEnforced {
		// Push the policy before the agent can become ready or be paired, so
		// no client ever reaches an agent whose policy has not arrived.
		if err := s.sendPolicyTo(p); err != nil {
			s.log.Warn("policy push after auth failed; closing agent", "node", p.nodeID, "err", err)
			s.drop(p)
			return nil, err
		}
	}
	p.ready.Store(true)
	// A ready peer changes what the dashboard can show (active/standby
	// instead of offline); push that without waiting for the tick.
	s.kickStatus()
	if active && other != nil && other.ready.Load() {
		s.mu.Lock()
		s.paired = true
		s.mu.Unlock()
		s.log.Info("pairing established", "agent", s.agentRemote(), "client", s.clientRemote())
		activePeer := p
		if p.role != "agent" {
			activePeer = other
		}
		activeKeyID := peerKeyID(activePeer)
		if err := p.sendJSON(proto.TPeerReady, proto.PeerReady{Role: other.role, NodeID: activeKeyID}); err != nil {
			p.close()
			return nil, err
		}
		if err := other.sendJSON(proto.TPeerReady, proto.PeerReady{Role: p.role, NodeID: activeKeyID}); err != nil {
			other.close()
		}
	}
	return p, nil
}

// register installs p as the live peer for its role. Returns the opposite
// role's peer (when pairing may proceed), a replaced peer to evict, and
// whether p took an active slot. Enrolled agents (NodeID != "") join the
// standby queue instead of evicting the active node; legacy anonymous agents
// keep the newest-connection-wins rule.
func (s *Server) register(p *peer) (other *peer, replaced *peer, active bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Remember the node's self-report for the dashboard: live rows read the
	// peer directly, offline rows read this map, so a device that drops
	// still shows which machine it is. Also kick a geolocation lookup for a
	// newly seen public address. geoCache is read here under mu (its guard);
	// geoPending is only touched under geoMu, so register never juggles
	// locks and never releases mu mid-decision.
	if p.role == "agent" && p.nodeID != "" && p.info != nil {
		if s.nodeMeta == nil {
			s.nodeMeta = make(map[string]*proto.NodeInfo)
		}
		s.nodeMeta[p.nodeID] = p.info
		if ip := p.info.PublicIP; s.cfg.GeoLookup && ip != "" {
			if _, cached := s.geoCache[ip]; !cached {
				s.geoMu.Lock()
				inflight := s.geoPending != nil && s.geoPending[ip]
				if !inflight {
					if s.geoPending == nil {
						s.geoPending = make(map[string]bool)
					}
					s.geoPending[ip] = true
				}
				s.geoMu.Unlock()
				if !inflight {
					go s.lookupGeo(ip)
				}
			}
		}
	}
	if p.role == "agent" && p.nodeID != "" {
		// A successful connection proves the data path recovered: drop any
		// stale reachability failure so a later disconnect does not show an
		// outdated "device tried ..." message.
		delete(s.lastAttempt, p.nodeID)
		if s.agent != nil && s.agent.nodeID == p.nodeID {
			// Same node reconnecting while its stale socket still holds the
			// active slot: newest connection wins the slot (recovery path).
			replaced = s.agent
			s.agent = p
			s.agentStats = nil
			return s.client, replaced, true
		}
		if s.agent == nil {
			s.agent = p
			s.agentStats = nil
			return s.client, nil, true
		}
		for i, sp := range s.standbys {
			if sp.nodeID == p.nodeID {
				s.standbys[i] = p
				return nil, sp, false
			}
		}
		s.standbys = append(s.standbys, p)
		s.log.Info("node queued", "node", p.nodeID, "queue_len", len(s.standbys))
		return nil, nil, false
	}
	if p.role == "agent" {
		replaced = s.agent
		s.agent = p
		s.agentStats = nil
		other = s.client
		return other, replaced, true
	}
	replaced = s.client
	s.client = p
	other = s.agent
	return other, replaced, true
}

func (s *Server) drop(p *peer) {
	p.close()
	s.mu.Lock()
	var other *peer
	wasConnected := false
	notifyOther := false
	promoted := false
	if p.role == "agent" && p.nodeID != "" {
		if s.agent == p {
			// The active node went offline: promote the first standby so the
			// next client reconnect pairs with it immediately.
			s.agent = nil
			s.agentStats = nil
			wasConnected = true
			notifyOther = true
			s.paired = false
			promoted = len(s.standbys) > 0
			if promoted {
				next := s.standbys[0]
				s.standbys = s.standbys[1:]
				s.agent = next
				s.agentStats = nil
				s.log.Info("node promoted to active", "node", next.nodeID,
					"queue_len", len(s.standbys))
				s.audit.Log(audit.Event{Event: "node.promoted", Outcome: "ok", Node: next.nodeID, Detail: "previous=" + p.nodeID})
			}
		} else {
			for i, sp := range s.standbys {
				if sp == p {
					s.standbys = append(s.standbys[:i], s.standbys[i+1:]...)
					wasConnected = true
					s.log.Info("standby node left queue", "node", p.nodeID,
						"queue_len", len(s.standbys))
					break
				}
			}
		}
		if notifyOther {
			other = s.client
		}
	} else {
		if p.role == "agent" && s.agent == p {
			s.agent = nil
			s.agentStats = nil
			wasConnected = true
			notifyOther = true
		}
		if p.role == "client" && s.client == p {
			s.client = nil
			wasConnected = true
			notifyOther = true
		}
		if wasConnected {
			s.paired = false
		}
		if notifyOther {
			if p.role == "agent" {
				other = s.client
			} else {
				other = s.agent
			}
		}
	}
	if p.role == "agent" && p.nodeID != "" && wasConnected {
		// Diagnostics: remember when this device went dark so the dashboard
		// can say "last seen 2h ago" instead of a bare "offline".
		if s.lastSeen == nil {
			s.lastSeen = make(map[string]time.Time)
		}
		s.lastSeen[p.nodeID] = time.Now()
	}
	s.mu.Unlock()
	if p.role == "agent" && p.nodeID != "" {
		// Last-seen and meta are persisted; a status kick makes the newly
		// offline row / promoted standby visible immediately.
		s.kickPresence()
	}
	if wasConnected {
		s.kickStatus()
	}
	if !wasConnected {
		return
	}
	s.log.Info("peer disconnected", "role", p.role, "node", p.nodeID, "remote", p.remote)
	if other != nil && p.ready.Load() {
		if err := other.sendJSON(proto.TPeerLost, proto.PeerLost{Role: p.role}); err != nil {
			other.close()
		}
	}
	if promoted {
		// A standby took the active slot while the client may still be
		// connected. Re-establish pairing so the client re-negotiates its
		// end-to-end session with the promoted node instead of hanging on a
		// dead pairing until its own link drops.
		s.repairPairing()
	}
}

// peerKeyID returns the end-to-end key id advertised in PEER_READY for an
// enrolled agent. Legacy agents present no key id, so their epoch-1 node id
// is used. Clients ignore PEER_READY for a non-agent peer.
func peerKeyID(p *peer) string {
	if p == nil {
		return ""
	}
	if p.keyID != "" {
		return p.keyID
	}
	return p.nodeID
}

// repairPairing re-establishes pairing between the current active agent and
// client when both are authenticated and ready. It is used after automatic
// failover and after an operator-forced node switch: both sides receive
// PEER_READY, which makes the client restart its end-to-end session with the
// (new) active node.
func (s *Server) repairPairing() {
	s.mu.Lock()
	agent, client := s.agent, s.client
	ok := agent != nil && client != nil && agent.ready.Load() && client.ready.Load()
	s.paired = ok
	s.mu.Unlock()
	if !ok {
		return
	}
	s.log.Info("pairing established", "agent", agent.remote, "client", client.remote)
	keyID := peerKeyID(agent)
	if err := client.sendJSON(proto.TPeerReady, proto.PeerReady{Role: "agent", NodeID: keyID}); err != nil {
		client.close()
	}
	if err := agent.sendJSON(proto.TPeerReady, proto.PeerReady{Role: "client", NodeID: keyID}); err != nil {
		agent.close()
	}
}

// forceSwitch moves the active slot to a standby now (operator action from
// the client dashboard). An empty target selects the MOST RECENTLY connected
// standby; otherwise the named node is promoted. The previously active node's
// connection is closed; its serve loop's drop() call becomes a no-op because
// the slot already changed hands.
func (s *Server) forceSwitch(target string) (newActive, code, message string) {
	s.mu.Lock()
	old := s.agent
	var chosen *peer
	if target == "" {
		if len(s.standbys) == 0 {
			s.mu.Unlock()
			return "", "no_standby", "no standby node is online; nothing to switch to"
		}
		chosen = s.standbys[len(s.standbys)-1] // most recently queued
		s.standbys = s.standbys[:len(s.standbys)-1]
	} else {
		if old != nil && old.nodeID == target {
			s.mu.Unlock()
			return target, "", ""
		}
		for i, sp := range s.standbys {
			if sp.nodeID == target {
				chosen = sp
				s.standbys = append(s.standbys[:i], s.standbys[i+1:]...)
				break
			}
		}
		if chosen == nil {
			s.mu.Unlock()
			return "", "unknown_node", "no online standby with that node id"
		}
	}
	s.agent = chosen
	s.agentStats = nil
	s.lastAutoSwitch = time.Now()
	client := s.client
	s.mu.Unlock()
	s.kickStatus()
	s.kickPresence()
	s.log.Info("node switch requested", "from", nodeIDOf(old), "to", chosen.nodeID,
		"queue_len", len(s.standbys))
	s.audit.Log(audit.Event{Event: "node.switch", Outcome: "ok", Node: chosen.nodeID, Detail: "from=" + nodeIDOf(old)})
	if old != nil {
		old.close()
	}
	if client != nil && client.ready.Load() {
		// Reset the client's end-to-end session before re-pairing so stale
		// frames from the previous node cannot fail decryption.
		if err := client.sendJSON(proto.TPeerLost, proto.PeerLost{Role: "agent"}); err != nil {
			client.close()
		}
	}
	s.repairPairing()
	return chosen.nodeID, "", ""
}

func nodeIDOf(p *peer) string {
	if p == nil {
		return ""
	}
	return p.nodeID
}

// activeNodeID reports the current active node's id ("" when none).
func (s *Server) activeNodeID() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return nodeIDOf(s.agent)
}

func (s *Server) handle(p *peer, f proto.Frame) error {
	switch f.Type {
	case proto.TPing:
		if f.Channel != proto.ChannelControl {
			return errors.New("PING on a data channel")
		}
		return p.sendJSON(proto.TPong, struct{}{})
	case proto.TPong:
		if f.Channel != proto.ChannelControl {
			return errors.New("PONG on a data channel")
		}
		return nil
	case proto.TAgentStats:
		if p.role != "agent" {
			return errors.New("AGENT_STATS from client")
		}
		if f.Channel != proto.ChannelControl || len(f.Payload) > proto.MaxControlLen {
			return errors.New("invalid AGENT_STATS frame")
		}
		var st status.AgentStats
		if err := proto.Unmarshal(f.Payload, &st); err != nil {
			return err
		}
		// Record health for every agent, not just the active one: standbys
		// are exactly the failover candidates the relay needs to rank.
		p.recordStats(st, time.Now())
		s.mu.Lock()
		if s.agent == p { // only the active node's stats represent the tunnel
			s.agentStats = &st
		}
		s.mu.Unlock()
		return nil
	case proto.TControl:
		if p.role != "client" {
			return errors.New("CONTROL from agent")
		}
		if f.Channel != proto.ChannelControl || len(f.Payload) > proto.MaxControlLen {
			return errors.New("invalid CONTROL frame")
		}
		var req proto.Control
		if err := proto.Unmarshal(f.Payload, &req); err != nil {
			return err
		}
		s.handleControl(p, req)
		return nil
	case proto.TPolicyDecision:
		return s.handlePolicyDecision(p, f)
	case proto.THello, proto.TAuthChallenge, proto.TAuthResponse, proto.TAuthOK, proto.TAuthErr:
		return errors.New("authentication frame after authentication")
	case proto.TStatus, proto.TPolicy:
		return fmt.Errorf("%s is relay-to-peer only", f.Type)
	case proto.TSessionInit, proto.TSessionAck, proto.TOpen, proto.TOpenOK, proto.TOpenErr, proto.TData, proto.TClose, proto.TWindowUpdate:
		return s.forward(p, f)
	default:
		return fmt.Errorf("unknown frame type %d", f.Type)
	}
}

// handlePolicyDecision records one egress decision reported by the agent. The
// agent already enforced the decision; the relay adds the audit record and
// dashboard counters. Destination fields can originate from an untrusted
// client, so they are logged as data and never used for access control.
func (s *Server) handlePolicyDecision(p *peer, f proto.Frame) error {
	if p.role != "agent" {
		return errors.New("POLICY_DECISION from client")
	}
	if f.IsEncrypted() || f.Channel != proto.ChannelControl || len(f.Payload) > proto.MaxPolicyDecisionLen {
		return errors.New("invalid POLICY_DECISION frame")
	}
	var rep proto.PolicyDecision
	if err := proto.Unmarshal(f.Payload, &rep); err != nil {
		return err
	}
	subjects, err := policy.CleanSubjects(rep.Subjects)
	if err != nil {
		return fmt.Errorf("POLICY_DECISION subjects: %w", err)
	}
	req := policy.Request{
		Subjects: subjects,
		Host:     rep.Host,
		IP:       rep.IP,
		Port:     rep.Port,
		Protocol: rep.Protocol,
	}
	dec := policy.Decision{Allow: rep.Allow, RuleID: rep.RuleID, Reason: rep.Reason}
	if s.audit != nil {
		s.audit.Log(policy.DecisionEvent(req, dec))
	}
	if rep.Allow {
		s.policyAllows.Add(1)
	} else {
		s.policyDenies.Add(1)
	}
	return nil
}

func (s *Server) forward(p *peer, f proto.Frame) error {
	switch p.role {
	case "client":
		switch f.Type {
		case proto.TSessionInit, proto.TOpen, proto.TData, proto.TClose, proto.TWindowUpdate:
		default:
			return fmt.Errorf("frame %s not allowed from client", f.Type)
		}
	case "agent":
		switch f.Type {
		case proto.TSessionAck, proto.TOpenOK, proto.TOpenErr, proto.TData, proto.TClose, proto.TWindowUpdate:
		default:
			return fmt.Errorf("frame %s not allowed from agent", f.Type)
		}
	}
	if f.Type == proto.TSessionInit || f.Type == proto.TSessionAck {
		if f.IsEncrypted() || f.Channel != proto.ChannelControl {
			return fmt.Errorf("invalid %s framing", f.Type)
		}
		if len(f.Payload) > proto.MaxControlLen {
			return fmt.Errorf("%s payload too large", f.Type)
		}
	} else {
		if !f.IsEncrypted() {
			return fmt.Errorf("unencrypted %s frame", f.Type)
		}
		if f.Channel == proto.ChannelControl {
			return fmt.Errorf("%s on control channel", f.Type)
		}
	}

	s.mu.Lock()
	other := s.agent
	if p.role == "agent" {
		other = s.client
	}
	paired := s.paired
	s.mu.Unlock()
	if !paired || other == nil {
		s.log.Debug("frame dropped while unpaired", "from", p.role, "type", f.Type.String())
		return nil
	}
	if f.Type == proto.TSessionInit {
		if err := rewriteSessionSubjects(&f, p.subjects); err != nil {
			return fmt.Errorf("SESSION_INIT: %w", err)
		}
	}
	if err := other.send(f); err != nil {
		s.log.Debug("forward failed; closing receiver", "role", other.role, "err", err)
		other.close()
		return nil
	}
	if p.role == "agent" {
		s.bytesAgent.Add(uint64(proto.HeaderLen + len(f.Payload)))
	} else {
		s.bytesClient.Add(uint64(proto.HeaderLen + len(f.Payload)))
	}
	return nil
}

// rewriteSessionSubjects replaces the subjects in a SESSION_INIT payload with
// those authenticated at the relay, preserving every other field so newer
// clients may send fields the agent does not know about yet.
func rewriteSessionSubjects(f *proto.Frame, subjects []string) error {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(f.Payload, &obj); err != nil || obj == nil {
		return errors.New("malformed payload")
	}
	if subjects == nil {
		subjects = []string{}
	}
	rawSubjects, err := json.Marshal(subjects)
	if err != nil {
		return err
	}
	obj["subjects"] = rawSubjects
	b, err := json.Marshal(obj)
	if err != nil {
		return err
	}
	if len(b) > proto.MaxControlLen {
		return errors.New("payload too large after adding subjects")
	}
	f.Payload = b
	return nil
}

func (p *peer) send(f proto.Frame) error {
	p.sendMu.Lock()
	defer p.sendMu.Unlock()
	if err := p.conn.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil {
		return err
	}
	return proto.WriteFrame(p.conn, f)
}

func (p *peer) sendJSON(typ proto.Type, v any) error {
	return p.send(proto.Frame{
		Version: proto.Version, Type: typ, Payload: proto.Marshal(v),
	})
}

func (p *peer) close() {
	p.closed.Do(func() { _ = p.conn.Close() })
}

func (s *Server) sendAuthError(tc *tls.Conn, code, message string) {
	_ = tc.SetWriteDeadline(time.Now().Add(authTimeout))
	_ = proto.WriteFrame(tc, proto.Frame{
		Version: proto.Version, Type: proto.TAuthErr,
		Payload: proto.Marshal(proto.AuthErr{Code: code, Message: message}),
	})
	// Half-close lets the peer read the rejection instead of losing it to a
	// reset. The deferred Close in serveConn releases the socket.
	_ = tc.CloseWrite()
	// INFO, not Debug: a node knocking with a bad or revoked credential is
	// exactly what an operator diagnosing "my node is online but shows
	// offline" needs to see in the production log.
	s.log.Info("authentication rejected", "code", code)
}

// handleControl serves one operator request from the client and replies with
// a CONTROL frame. A reply is always sent, even on failure, so the dashboard
// can show a real error instead of waiting for a timeout.
func (s *Server) handleControl(p *peer, req proto.Control) {
	reply := proto.ControlReply{Op: req.Op}
	switch req.Op {
	case "switch_node":
		before := s.activeNodeID()
		active, code, message := s.forceSwitch(req.NodeID)
		reply.OK = code == ""
		reply.Code = code
		reply.Message = message
		reply.ActiveNodeID = active
		reply.ActiveBefore = before
		s.mu.Lock()
		reply.QueueLen = len(s.standbys)
		s.mu.Unlock()
	default:
		reply.OK = false
		reply.Code = "unknown_op"
		reply.Message = "unsupported control op"
	}
	if err := p.sendJSON(proto.TControl, reply); err != nil {
		s.log.Debug("control reply failed; closing client", "err", err)
		p.close()
	}
}

func (s *Server) snapshot() status.RelayStatus {
	// Read the enrollment registry before taking the relay mutex: the
	// registry reloads from disk under its own lock.
	enrolled := s.enrolledNodes()
	s.mu.Lock()
	var agentSince, clientSince *time.Time
	if s.agent != nil {
		t := s.agent.since
		agentSince = &t
	}
	if s.client != nil {
		t := s.client.since
		clientSince = &t
	}
	paired := s.paired
	var agentStats *status.AgentStats
	if s.agentStats != nil {
		copied := *s.agentStats
		agentStats = &copied
	}
	var nodes []status.NodeState
	if s.agent != nil && s.agent.nodeID != "" {
		t := s.agent.since
		nodes = append(nodes, s.nodeState(s.agent, "active", 0, &t))
	}
	for i, sp := range s.standbys {
		t := sp.since
		nodes = append(nodes, s.nodeState(sp, "standby", i+1, &t))
	}
	// Merge enrolled-but-offline nodes so the dashboard shows every enrolled
	// device and its state, not only the ones currently connected. Live rows
	// always win: a node that is active or standby keeps exactly one row, so
	// the merged list is [active, standbys..., offline...].
	if len(enrolled) > 0 {
		seen := make(map[string]bool, len(nodes)+len(enrolled))
		for _, n := range nodes {
			seen[n.ID] = true
		}
		var offline []status.NodeState
		for _, e := range enrolled {
			if e.NodeID == "" || e.Revoked || seen[e.NodeID] {
				continue
			}
			seen[e.NodeID] = true
			row := status.NodeState{ID: e.NodeID, State: "offline"}
			if t, ok := s.lastSeen[e.NodeID]; ok {
				tt := t
				row.LastSeen = &tt
			}
			// Offline rows keep the device's last self-report so an operator
			// can tell WHICH machine is dark, not just that a slot is empty.
			if mi, ok := s.nodeMeta[e.NodeID]; ok && mi != nil {
				row.Hostname = mi.Hostname
				row.OS = mi.OS
				row.Arch = mi.Arch
				row.Version = mi.Version
				row.IPs = mi.IPs
				row.PublicIP = mi.PublicIP
				if row.PublicIP != "" {
					row.Location = s.geoCache[row.PublicIP]
				}
			}
			// And its last reachability report, if the device is new enough
			// to send one: "device tried 2m ago: dial timeout" versus a
			// device that has been silent since the relay started.
			if la, ok := s.lastAttempt[e.NodeID]; ok {
				at := la.at
				row.LastAttempt = &at
				row.LastError = la.err
			}
			offline = append(offline, row)
		}
		// Enrollment order is not stable when shared links mint nodes in
		// batches; offline rows read best in natural node order
		// (node-2, node-6, ... node-10, node-22).
		sort.SliceStable(offline, func(i, j int) bool {
			return nodeIDLess(offline[i].ID, offline[j].ID)
		})
		nodes = append(nodes, offline...)
	}
	s.mu.Unlock()
	var policyStatus *status.PolicyStatus
	if s.policy != nil {
		ps := &status.PolicyStatus{
			Enforced: s.policyEnforced,
			Digest:   s.policy.Digest(),
			Rules:    s.policy.RuleCount(),
			Allows:   s.policyAllows.Load(),
			Denies:   s.policyDenies.Load(),
		}
		if agentStats != nil {
			ps.AgentDigest = agentStats.PolicyDigest
			ps.Synced = ps.Enforced && agentStats.PolicyEnforced &&
				ps.AgentDigest != "" && ps.AgentDigest == ps.Digest
		}
		policyStatus = ps
	}
	return status.RelayStatus{
		Version:            version.Version,
		UptimeSeconds:      int64(time.Since(s.start).Seconds()),
		AgentConnected:     agentSince != nil,
		ClientConnected:    clientSince != nil,
		Paired:             paired,
		AgentSince:         agentSince,
		ClientSince:        clientSince,
		BytesAgentToClient: s.bytesAgent.Load(),
		BytesClientToAgent: s.bytesClient.Load(),
		Agent:              agentStats,
		Nodes:              nodes,
		WizardBaseURL:      s.wizardBase(),
		Policy:             policyStatus,
		GeneratedAt:        time.Now().UTC(),
	}
}

// nodeIDLess orders node ids naturally: node-2 before node-10. Ids without
// a numeric suffix sort after numbered ones, lexicographically.
func nodeIDLess(a, b string) bool {
	na, oka := nodeNumber(a)
	nb, okb := nodeNumber(b)
	if oka && okb {
		return na < nb
	}
	if oka != okb {
		return oka
	}
	return a < b
}

func nodeNumber(id string) (int, bool) {
	if !strings.HasPrefix(id, "node-") {
		return 0, false
	}
	n, err := strconv.Atoi(strings.TrimPrefix(id, "node-"))
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// nodeState builds the status view of one peer, including its optional
// self-reported platform info and the relay-resolved location for its public
// address. Called with s.mu held: geoCache is read without a second lock.
func (s *Server) nodeState(p *peer, state string, pos int, since *time.Time) status.NodeState {
	ns := status.NodeState{ID: p.nodeID, State: state, Since: since, QueuePosition: pos}
	if p.info != nil {
		ns.Hostname = p.info.Hostname
		ns.OS = p.info.OS
		ns.Arch = p.info.Arch
		ns.Version = p.info.Version
		ns.IPs = p.info.IPs
		ns.PublicIP = p.info.PublicIP
		if ns.PublicIP != "" {
			ns.Location = s.geoCache[ns.PublicIP]
		}
	}
	if p.role == "agent" {
		h := p.healthSnapshot()
		if !h.statsAt.IsZero() {
			at := h.statsAt
			ns.LastStats = &at
		}
		if h.egressOK >= 0 && !h.egressAtSet.IsZero() {
			ok := h.egressOK == 1
			at := h.egressAt
			if at.IsZero() {
				at = h.egressAtSet
			}
			ns.EgressOK = &ok
			ns.EgressCheckedAt = &at
			ns.EgressError = h.egressErr
		}
	}
	return ns
}

// lookupGeo resolves a self-reported public IP to a coarse "City, Country"
// label via a free geolocation service. Best-effort and advisory: a failure
// leaves the pending flag cleared and the cache empty, so the next
// registration of the same address retries and the dashboard keeps showing
// everything else the node reported. The result is cached for the relay's
// lifetime; geolocation of a stable address does not change materially.
func (s *Server) lookupGeo(ip string) {
	defer func() {
		s.geoMu.Lock()
		delete(s.geoPending, ip)
		s.geoMu.Unlock()
	}()
	s.mu.Lock()
	_, done := s.geoCache[ip]
	s.mu.Unlock()
	if done {
		return
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://ip-api.com/json/" + url.PathEscape(ip) + "?fields=status,city,country")
	if err != nil {
		return
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	if err != nil {
		return
	}
	var gr struct {
		Status  string `json:"status"`
		City    string `json:"city"`
		Country string `json:"country"`
	}
	if json.Unmarshal(body, &gr) != nil || gr.Status != "success" {
		return
	}
	label := strings.TrimSpace(gr.City + ", " + gr.Country)
	label = strings.Trim(label, " ,")
	if label == "" {
		return
	}
	s.mu.Lock()
	if s.geoCache == nil {
		s.geoCache = make(map[string]string)
	}
	s.geoCache[ip] = label
	s.mu.Unlock()
	s.log.Debug("node location resolved", "ip", ip, "location", label)
	// The label is persisted and pushed with the next status so an
	// already-visible offline row gains its location without a refresh.
	s.kickPresence()
	s.kickStatus()
}

// recordNodePing accepts a node's reachability report from the public
// node-ping path. The report is authenticated against the enroll registry
// (node id + per-node token), and rate-limited to one accepted report per
// node every 4 minutes so a crash-looping device cannot spam the registry.
// Returns false for unknown nodes, wrong tokens, or throttled reports.
func (s *Server) recordNodePing(nodeID, token, errMsg string) bool {
	if nodeID == "" || token == "" {
		return false
	}
	if s.enroll == nil {
		return false
	}
	given, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(given) == 0 {
		return false
	}
	valid := false
	for _, nt := range s.enroll.NodeTokens() {
		if nt.NodeID == nodeID && subtle.ConstantTimeCompare(nt.Token, given) == 1 {
			valid = true
			break
		}
	}
	if !valid {
		return false
	}
	s.mu.Lock()
	if rec, ok := s.lastAttempt[nodeID]; ok && time.Since(rec.at) < 4*time.Minute {
		s.mu.Unlock()
		return false
	}
	if s.lastAttempt == nil {
		s.lastAttempt = make(map[string]attemptRec)
	}
	s.lastAttempt[nodeID] = attemptRec{at: time.Now().UTC(), err: errMsg}
	s.mu.Unlock()
	// The report is immediately visible and survives a relay restart.
	s.log.Info("node reachability report", "node", nodeID, "err", errMsg)
	s.kickPresence()
	s.kickStatus()
	return true
}

// enrolledNodes snapshots the enrollment registry so snapshot() can list
// enrolled-but-offline devices. Called without the relay mutex held: the
// registry serves its own lock and may reload from disk.
func (s *Server) enrolledNodes() []enroll.Entry {
	if s.enroll == nil {
		return nil
	}
	return s.enroll.List()
}

func (s *Server) healthHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if err := json.NewEncoder(w).Encode(s.snapshot()); err != nil {
			s.log.Debug("health status encode failed", "err", err)
		}
	})
	if s.enroll != nil {
		// Node Wizard: one-click enrollment, install scripts, node binaries
		// and the live queue. Served on the public HTTPS front-end (zrok).
		mux.HandleFunc("/node-renew", s.nodeRenewHandler)
		mux.HandleFunc("/node-key", s.nodeKeyHandler)
		nodewizard.Handler(mux, s.enroll, s.cfg.Enroll.BinDir, s.nodeStateFunc(), s.recordNodePing)
	}
	return healthSecurityHeaders(mux)
}

// healthSecurityHeaders adds conservative browser headers to the health and
// wizard listener without a restrictive CSP, because the wizard pages use
// inline styles and scripts.
func healthSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

// wizardBase returns the configured public Node Wizard base URL for the
// dashboard (advisory; empty when enrollment is not configured).
func (s *Server) wizardBase() string {
	if s.cfg.Enroll != nil {
		return s.cfg.Enroll.BaseURL
	}
	return ""
}

// nodeStateFunc exposes the live registry state to the wizard page. An
// enrolled device that is not currently connected reports "offline" instead
// of an empty state, so a friend checking /q sees the honest answer.
func (s *Server) nodeStateFunc() nodewizard.StateFunc {
	return func(nodeID string) (string, int) {
		enrolled := s.enrolledNodes()
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.agent != nil && s.agent.nodeID == nodeID {
			return "active", 0
		}
		for i, sp := range s.standbys {
			if sp.nodeID == nodeID {
				return "standby", i + 1
			}
		}
		for _, e := range enrolled {
			if e.NodeID == nodeID {
				return "offline", 0
			}
		}
		return "", 0
	}
}

func (s *Server) agentRemote() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.agent == nil {
		return ""
	}
	return s.agent.remote
}

func (s *Server) clientRemote() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.client == nil {
		return ""
	}
	return s.client.remote
}

func (s *Server) track(c net.Conn) {
	s.connMu.Lock()
	s.conns[c] = struct{}{}
	s.connMu.Unlock()
}

func (s *Server) untrack(c net.Conn) {
	s.connMu.Lock()
	delete(s.conns, c)
	s.connMu.Unlock()
}

func (s *Server) closeAll() {
	s.mu.Lock()
	peers := []*peer{s.agent, s.client}
	peers = append(peers, s.standbys...)
	s.mu.Unlock()
	for _, p := range peers {
		if p != nil {
			p.close()
		}
	}
	s.connMu.Lock()
	for c := range s.conns {
		_ = c.Close()
	}
	s.connMu.Unlock()
}
