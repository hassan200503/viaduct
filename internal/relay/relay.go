// Package relay implements the public rendezvous server. It authenticates one
// agent and one client, pairs them, and forwards frames without reading the
// end-to-end encrypted inner payloads.
package relay

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hassan200503/viaduct/internal/auth"
	"github.com/hassan200503/viaduct/internal/certgen"
	"github.com/hassan200503/viaduct/internal/config"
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

	mu          sync.Mutex
	authMu      sync.Mutex
	agent       *peer
	client      *peer
	paired      bool
	agentStats  *status.AgentStats
	bytesAgent  atomic.Uint64
	bytesClient atomic.Uint64

	connMu sync.Mutex
	conns  map[net.Conn]struct{}
	wg     sync.WaitGroup
}

type peer struct {
	server *Server
	role   string
	conn   *tls.Conn
	remote string
	since  time.Time
	ready  atomic.Bool
	sendMu sync.Mutex
	closed sync.Once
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
	return &Server{
		cfg:        cfg,
		log:        logger,
		tlsCfg:     tlsCfg,
		agentToken: agentToken,
		clientTok:  clientToken,
		start:      time.Now(),
		conns:      make(map[net.Conn]struct{}),
	}, nil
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
	healthSrv := &http.Server{
		Handler:           s.healthHandler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go func() {
		if err := healthSrv.Serve(healthLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.log.Error("health server stopped", "err", err)
		}
	}()
	s.log.Info("relay listening",
		"addr", s.cfg.Listen, "health", s.cfg.HealthListen, "version", version.Version)

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()
	statusDone := make(chan struct{})
	go s.statusLoop(runCtx, statusDone)

	var shutdownOnce sync.Once
	shutdown := func() {
		shutdownOnce.Do(func() {
			cancelRun()
			ln.Close()
			s.closeAll()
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
	if acceptErr != nil {
		return fmt.Errorf("relay: accept: %w", acceptErr)
	}
	s.log.Info("relay stopped")
	return nil
}

func (s *Server) statusLoop(ctx context.Context, done chan<- struct{}) {
	defer close(done)
	ticker := time.NewTicker(statusInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.mu.Lock()
			client := s.client
			s.mu.Unlock()
			if client == nil || !client.ready.Load() {
				continue
			}
			if err := client.sendJSON(proto.TStatus, s.snapshot()); err != nil {
				s.log.Debug("status send failed; closing client", "err", err)
				client.close()
			}
		}
	}
}

func (s *Server) serveConn(ctx context.Context, raw net.Conn) {
	tc := tls.Server(raw, s.tlsCfg)
	defer tc.Close()
	if err := tc.SetDeadline(time.Now().Add(authTimeout)); err != nil {
		return
	}
	if err := tc.HandshakeContext(ctx); err != nil {
		s.log.Debug("TLS handshake failed", "remote", raw.RemoteAddr().String(), "err", err)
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

func (s *Server) authenticate(tc *tls.Conn) (*peer, error) {
	remote := tc.RemoteAddr().String()
	if err := tc.SetReadDeadline(time.Now().Add(authTimeout)); err != nil {
		return nil, err
	}
	f, err := proto.ReadFrame(tc)
	if err != nil {
		s.log.Debug("no hello", "remote", remote, "err", err)
		return nil, err
	}
	if f.Type != proto.THello || f.Channel != proto.ChannelControl || len(f.Payload) > proto.MaxControlLen {
		s.sendAuthError(tc, "bad_hello", "expected HELLO")
		return nil, errRejected
	}
	var hello proto.Hello
	if err := proto.Unmarshal(f.Payload, &hello); err != nil {
		s.sendAuthError(tc, "bad_hello", "malformed HELLO")
		return nil, errRejected
	}
	if hello.Version != int(proto.Version) {
		s.sendAuthError(tc, "bad_version", "unsupported protocol version")
		return nil, errRejected
	}
	if hello.Role != "agent" && hello.Role != "client" {
		s.sendAuthError(tc, "bad_role", "role must be agent or client")
		return nil, errRejected
	}
	nonce, err := auth.DecodeEnvelope(hello.Nonce, auth.NonceLen)
	if err != nil {
		s.sendAuthError(tc, "bad_hello", "malformed HELLO nonce")
		return nil, errRejected
	}
	state := tc.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		s.sendAuthError(tc, "bad_certificate", "client certificate required")
		return nil, errRejected
	}
	if cn := state.PeerCertificates[0].Subject.CommonName; cn != hello.Role {
		s.sendAuthError(tc, "cert_role_mismatch", "certificate role does not match")
		s.log.Warn("certificate role mismatch", "remote", remote, "claim", hello.Role, "cn", cn)
		return nil, errRejected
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
		s.sendAuthError(tc, "auth_failed", "expected AUTH_RESPONSE")
		return nil, errRejected
	}
	var resp proto.AuthResponse
	if err := proto.Unmarshal(f.Payload, &resp); err != nil {
		s.sendAuthError(tc, "auth_failed", "malformed AUTH_RESPONSE")
		return nil, errRejected
	}
	proof, err := auth.DecodeProof(resp.Proof)
	if err != nil {
		s.sendAuthError(tc, "auth_failed", "malformed proof")
		return nil, errRejected
	}
	token := s.agentToken
	if hello.Role == "client" {
		token = s.clientTok
	}
	if !auth.Verify(token, hello.Role, challenge, nonce, proof) {
		s.sendAuthError(tc, "auth_failed", "invalid token proof")
		s.log.Warn("authentication failed", "role", hello.Role, "remote", remote)
		return nil, errRejected
	}

	s.authMu.Lock()
	defer s.authMu.Unlock()
	p := &peer{server: s, role: hello.Role, conn: tc, remote: remote, since: time.Now().UTC()}
	other, replaced := s.register(p)
	if replaced != nil {
		// Newest valid connection owns the role. This is what makes recovery
		// from half-open TCP (Wi-Fi switch, NAT rebinding, sleeping laptop)
		// automatic: the reconnecting peer evicts the stale socket instead of
		// waiting for the relay's read timeout to notice it.
		s.log.Warn("replacing previous peer for role", "role", p.role,
			"old_remote", replaced.remote, "new_remote", remote)
		replaced.close()
	}
	if err := p.sendJSON(proto.TAuthOK, proto.AuthOK{
		Version: int(proto.Version), HeartbeatSeconds: heartbeat,
	}); err != nil {
		s.drop(p)
		return nil, err
	}
	p.ready.Store(true)
	if other != nil && other.ready.Load() {
		s.mu.Lock()
		s.paired = true
		s.mu.Unlock()
		s.log.Info("pairing established", "agent", s.agentRemote(), "client", s.clientRemote())
		if err := p.sendJSON(proto.TPeerReady, proto.PeerReady{Role: other.role}); err != nil {
			p.close()
			return nil, err
		}
		if err := other.sendJSON(proto.TPeerReady, proto.PeerReady{Role: p.role}); err != nil {
			other.close()
		}
	}
	return p, nil
}

// register installs p as the live peer for its role and returns the opposite
// role's peer. If a previous peer held the same role, it is returned as
// replaced so the caller can evict it. The newest valid connection always
// wins; that is the recovery path for half-open sockets.
func (s *Server) register(p *peer) (other *peer, replaced *peer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p.role == "agent" {
		replaced = s.agent
		s.agent = p
		s.agentStats = nil
		other = s.client
	} else {
		replaced = s.client
		s.client = p
		other = s.agent
	}
	return other, replaced
}

func (s *Server) drop(p *peer) {
	p.close()
	s.mu.Lock()
	wasConnected := false
	if p.role == "agent" && s.agent == p {
		s.agent = nil
		s.agentStats = nil
		wasConnected = true
	}
	if p.role == "client" && s.client == p {
		s.client = nil
		wasConnected = true
	}
	if wasConnected {
		s.paired = false
	}
	var other *peer
	if wasConnected {
		if p.role == "agent" {
			other = s.client
		} else {
			other = s.agent
		}
	}
	s.mu.Unlock()
	if !wasConnected {
		return
	}
	s.log.Info("peer disconnected", "role", p.role, "remote", p.remote)
	if other != nil && p.ready.Load() {
		if err := other.sendJSON(proto.TPeerLost, proto.PeerLost{Role: p.role}); err != nil {
			other.close()
		}
	}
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
		s.mu.Lock()
		s.agentStats = &st
		s.mu.Unlock()
		return nil
	case proto.THello, proto.TAuthChallenge, proto.TAuthResponse, proto.TAuthOK, proto.TAuthErr:
		return errors.New("authentication frame after authentication")
	case proto.TStatus:
		return errors.New("STATUS is relay-to-client only")
	case proto.TSessionInit, proto.TSessionAck, proto.TOpen, proto.TOpenOK, proto.TOpenErr, proto.TData, proto.TClose:
		return s.forward(p, f)
	default:
		return fmt.Errorf("unknown frame type %d", f.Type)
	}
}

func (s *Server) forward(p *peer, f proto.Frame) error {
	switch p.role {
	case "client":
		switch f.Type {
		case proto.TSessionInit, proto.TOpen, proto.TData, proto.TClose:
		default:
			return fmt.Errorf("frame %s not allowed from client", f.Type)
		}
	case "agent":
		switch f.Type {
		case proto.TSessionAck, proto.TOpenOK, proto.TOpenErr, proto.TData, proto.TClose:
		default:
			return fmt.Errorf("frame %s not allowed from agent", f.Type)
		}
	}
	if f.Type == proto.TSessionInit || f.Type == proto.TSessionAck {
		if f.IsEncrypted() || f.Channel != proto.ChannelControl {
			return fmt.Errorf("invalid %s framing", f.Type)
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
	s.log.Debug("authentication rejected", "code", code)
}

func (s *Server) snapshot() status.RelayStatus {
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
	s.mu.Unlock()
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
		GeneratedAt:        time.Now().UTC(),
	}
}

func (s *Server) healthHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if err := json.NewEncoder(w).Encode(s.snapshot()); err != nil {
			s.log.Debug("health status encode failed", "err", err)
		}
	})
	return mux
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
