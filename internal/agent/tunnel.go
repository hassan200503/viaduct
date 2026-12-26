package agent

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hassan200503/viaduct/internal/flow"
	"github.com/hassan200503/viaduct/internal/netif"
	"github.com/hassan200503/viaduct/internal/policy"
	"github.com/hassan200503/viaduct/internal/proto"
	"github.com/hassan200503/viaduct/internal/secure"
)

const (
	dialTimeout    = 10 * time.Second
	writeTimeout   = 30 * time.Second
	maxChannels    = 1024
	chanQueueDepth = 16
)

var errSessionChanged = errors.New("agent: session changed")

// linkConn is the subset of link.Conn used by the tunnel, kept as an interface
// so the frame handling can be tested in isolation.
type linkConn interface {
	Read() (proto.Frame, error)
	Send(proto.Frame) error
	Close() error
}

type tunnel struct {
	ctx    context.Context
	cancel context.CancelFunc
	a      *Agent
	conn   linkConn
	hb     time.Duration

	writeMu    sync.Mutex
	flow       atomic.Bool
	byteFlow   atomic.Bool
	recvBudget *flow.SessionBudget
	session    atomic.Pointer[secure.Session]

	// subjects are the authenticated policy subjects carried by SESSION_INIT.
	// Channels copy the list when they open so a later session cannot change
	// an in-flight open's identity.
	subjectMu sync.RWMutex
	subjects  []string

	chMu     sync.Mutex
	channels map[uint32]*channel

	stopOnce sync.Once
	done     chan struct{}
}

func newTunnel(parent context.Context, a *Agent, conn linkConn, hb time.Duration) *tunnel {
	ctx, cancel := context.WithCancel(parent)
	t := &tunnel{
		ctx:        ctx,
		cancel:     cancel,
		a:          a,
		conn:       conn,
		hb:         hb,
		recvBudget: flow.NewSessionBudget(flow.DefaultMaxSessionWindow),
		channels:   make(map[uint32]*channel),
		done:       make(chan struct{}),
	}
	go func() {
		select {
		case <-ctx.Done():
			t.stop()
		case <-t.done:
		}
	}()
	return t
}

func (t *tunnel) run() error {
	defer t.stop()
	defer t.failAll("tunnel closed")
	go t.pingLoop()
	go t.statsLoop()
	for {
		f, err := t.conn.Read()
		if err != nil {
			if t.ctx.Err() != nil {
				return t.ctx.Err()
			}
			return fmt.Errorf("agent: read tunnel: %w", err)
		}
		if err := t.handle(f); err != nil {
			return err
		}
	}
}

func (t *tunnel) stop() {
	t.stopOnce.Do(func() {
		close(t.done)
		t.cancel()
		_ = t.conn.Close()
	})
}

func (t *tunnel) pingLoop() {
	ticker := time.NewTicker(t.hb)
	defer ticker.Stop()
	for {
		select {
		case <-t.done:
			return
		case <-ticker.C:
			if err := t.sendPlain(proto.TPing, nil); err != nil {
				return
			}
		}
	}
}

func (t *tunnel) statsLoop() {
	ticker := time.NewTicker(statsInterval)
	defer ticker.Stop()
	for {
		select {
		case <-t.done:
			return
		case <-ticker.C:
			if err := t.sendJSON(proto.TAgentStats, t.a.snapshot()); err != nil {
				return
			}
		}
	}
}

func (t *tunnel) handle(f proto.Frame) error {
	switch f.Type {
	case proto.TPing:
		if f.Channel != proto.ChannelControl {
			return errors.New("agent: PING on data channel")
		}
		return t.sendPlain(proto.TPong, nil)
	case proto.TPong:
		if f.Channel != proto.ChannelControl {
			return errors.New("agent: PONG on data channel")
		}
		return nil
	case proto.TPeerReady:
		return t.onPeerReady(f)
	case proto.TPeerLost:
		return t.onPeerLost(f)
	case proto.TSessionInit:
		return t.onSessionInit(f)
	case proto.TStatus:
		return nil
	case proto.TPolicy:
		return t.onPolicy(f)
	case proto.THello, proto.TAuthChallenge, proto.TAuthResponse, proto.TAuthOK, proto.TAuthErr,
		proto.TSessionAck, proto.TAgentStats, proto.TPolicyDecision, proto.TShutdown:
		return fmt.Errorf("agent: unexpected control frame %s", f.Type)
	}

	switch f.Type {
	case proto.TOpen, proto.TData, proto.TClose, proto.TWindowUpdate:
	case proto.TOpenOK, proto.TOpenErr:
		return fmt.Errorf("agent: %s is agent-to-client only", f.Type)
	default:
		return fmt.Errorf("agent: unexpected frame type %s", f.Type)
	}
	if !f.IsEncrypted() {
		return fmt.Errorf("agent: unencrypted %s frame", f.Type)
	}
	sess := t.session.Load()
	if sess == nil {
		// A stale frame from the previous pairing can arrive around a
		// reconnect. Without a session there is nothing safe to do.
		return nil
	}
	pt, err := sess.OpenFrame(f)
	if err != nil {
		return fmt.Errorf("agent: decrypt %s: %w", f.Type, err)
	}
	switch f.Type {
	case proto.TOpen:
		return t.onOpen(f.Channel, pt)
	case proto.TData:
		return t.onData(f.Channel, pt)
	case proto.TWindowUpdate:
		return t.onWindowUpdate(f.Channel, pt)
	default:
		return t.onClose(f.Channel, pt)
	}
}

func (t *tunnel) onPeerReady(f proto.Frame) error {
	if f.Channel != proto.ChannelControl || len(f.Payload) > proto.MaxControlLen {
		return errors.New("agent: invalid PEER_READY")
	}
	t.failAll("pairing reset")
	t.setSubjects(nil)
	t.a.sessionActive.Store(false)
	t.a.log.Info("pairing ready; waiting for session")
	return nil
}

func (t *tunnel) onPeerLost(f proto.Frame) error {
	if f.Channel != proto.ChannelControl || len(f.Payload) > proto.MaxControlLen {
		return errors.New("agent: invalid PEER_LOST")
	}
	t.failAll("client lost")
	t.session.Store(nil)
	t.setSubjects(nil)
	t.a.sessionActive.Store(false)
	t.a.log.Info("client lost")
	return nil
}

func (t *tunnel) setSubjects(subjects []string) {
	t.subjectMu.Lock()
	t.subjects = subjects
	t.subjectMu.Unlock()
}

func (t *tunnel) currentSubjects() []string {
	t.subjectMu.RLock()
	defer t.subjectMu.RUnlock()
	if len(t.subjects) == 0 {
		return nil
	}
	return append([]string(nil), t.subjects...)
}

// onPolicy applies one policy chunk pushed by the relay. A malformed or
// inconsistent chunk closes the tunnel, which forces a fresh authenticated
// connection and a complete resend.
func (t *tunnel) onPolicy(f proto.Frame) error {
	if f.IsEncrypted() || f.Channel != proto.ChannelControl || len(f.Payload) > proto.MaxPolicyFramePayload {
		return errors.New("agent: invalid POLICY")
	}
	var chunk proto.PolicyChunk
	if err := proto.Unmarshal(f.Payload, &chunk); err != nil {
		return err
	}
	if err := t.a.applyPolicyChunk(chunk); err != nil {
		return fmt.Errorf("agent: policy: %w", err)
	}
	return nil
}

func (t *tunnel) onSessionInit(f proto.Frame) error {
	if f.IsEncrypted() || f.Channel != proto.ChannelControl || len(f.Payload) > proto.MaxControlLen {
		return errors.New("agent: invalid SESSION_INIT")
	}
	var init proto.SessionInit
	if err := proto.Unmarshal(f.Payload, &init); err != nil {
		return err
	}
	if init.Version != int(proto.Version) {
		return fmt.Errorf("agent: session version %d", init.Version)
	}
	keyID, e2eKey := t.a.nodeKey()
	if keyID != "" && init.KeyID != keyID {
		return fmt.Errorf("agent: session key id %q does not match node key id %q", init.KeyID, keyID)
	}
	id, err := base64.RawURLEncoding.DecodeString(init.SessionID)
	if err != nil || len(id) != secure.SessionIDLen {
		return errors.New("agent: malformed session id")
	}
	// Subjects are written by the relay from the authenticated client token.
	// An older relay sends none; that is accepted so legacy tunnels keep
	// working, and policy enforcement (which requires a newer relay) still
	// denies an empty subject list by default.
	subjects, err := policy.CleanSubjects(init.Subjects)
	if err != nil {
		return fmt.Errorf("agent: session subjects: %w", err)
	}
	sess, err := secure.NewSession(e2eKey, id, "agent")
	if err != nil {
		return err
	}
	t.failAll("new session")
	flowOn := init.FlowControl
	byteFlowOn := init.FlowControl && init.ByteFlowControl
	t.flow.Store(flowOn)
	t.byteFlow.Store(byteFlowOn)
	t.setSubjects(subjects)
	t.writeMu.Lock()
	t.session.Store(sess)
	ack := proto.SessionAck{
		Version:         int(proto.Version),
		SessionID:       init.SessionID,
		FlowControl:     flowOn,
		ByteFlowControl: byteFlowOn,
		KeyID:           keyID,
	}
	err = t.writeJSONLocked(proto.TSessionAck, ack)
	t.writeMu.Unlock()
	if err != nil {
		return fmt.Errorf("agent: send SESSION_ACK: %w", err)
	}
	t.a.sessionActive.Store(true)
	t.a.log.Info("end-to-end session established")
	return nil
}

func (t *tunnel) onOpen(ch uint32, pt []byte) error {
	if ch == proto.ChannelControl || len(pt) > proto.MaxControlLen {
		return errors.New("agent: invalid OPEN")
	}
	var req proto.OpenRequest
	if err := proto.Unmarshal(pt, &req); err != nil {
		return err
	}
	network := strings.ToLower(strings.TrimSpace(req.Network))
	if network != "tcp" && network != "udp" {
		return t.openError(ch, "unsupported_network", "only tcp and udp are supported")
	}
	host := strings.TrimSpace(req.Host)
	if host == "" || len(host) > 253 || req.Port < 1 || req.Port > 65535 {
		return t.openError(ch, "bad_request", "invalid host or port")
	}
	sess := t.session.Load()
	if sess == nil {
		return t.openError(ch, "no_session", "no active session")
	}
	if t.byteFlow.Load() {
		if err := flow.ValidateInitialWindow(req.InitialWindow); err != nil {
			return t.openError(ch, "bad_request", err.Error())
		}
	}
	t.chMu.Lock()
	if _, exists := t.channels[ch]; exists {
		t.chMu.Unlock()
		return t.openError(ch, "duplicate_channel", "channel already in use")
	}
	if len(t.channels) >= maxChannels {
		t.chMu.Unlock()
		return t.openError(ch, "too_many_channels", "channel limit reached")
	}
	c := newChannel(ch, t, sess, network == "udp", req.InitialWindow, len(t.channels)+1)
	t.channels[ch] = c
	t.a.activeChans.Add(1)
	t.chMu.Unlock()

	go t.dialChannel(c, host, req.Port, network)
	return nil
}

// dnsResolver builds a resolver that queries a specific DNS server. Android
// has no /etc/resolv.conf, so a static binary cannot use the system resolver;
// an agent running under Termux sets dns_server in its config instead
// (Go issue #10714: the pure-Go resolver needs an explicit server there).
func dnsResolver(server string) *net.Resolver {
	return dnsResolverBound(server, nil)
}

func dnsResolverBound(server string, egress *netif.Binder) *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := &net.Dialer{}
			egress.Apply(d)
			return d.DialContext(ctx, network, server)
		},
	}
}

func (t *tunnel) dialChannel(c *channel, host string, port int, network string) {
	d := &net.Dialer{Timeout: dialTimeout, KeepAlive: 15 * time.Second}
	t.a.egress.Apply(d)
	if srv := t.a.cfg.DNSServer; srv != "" {
		d.Resolver = dnsResolverBound(srv, t.a.egress)
	}
	dialAddr := net.JoinHostPort(host, strconv.Itoa(port))
	if enforced, engine, _ := t.a.currentPolicy(); enforced {
		if engine == nil {
			// The relay requires policy but its snapshot has not arrived yet.
			// Fail closed without a decision record: no policy was evaluated.
			t.policyError(c, "policy_not_ready: egress policy is not loaded on the agent")
			return
		}
		cands, err := resolveTarget(host, d.Resolver)
		if err != nil {
			_ = t.sendEncrypted(proto.TOpenErr, c.id, proto.Marshal(proto.OpenReply{
				Code: "dial_failed", Message: truncate(err.Error(), 300),
			}), c.session)
			c.close()
			return
		}
		subjects := c.subjects
		dec, chosen, decisionIP := evaluateCandidates(subjects, host, port, network, cands, engine)
		report := proto.PolicyDecision{
			Subjects: subjects, Host: host, IP: decisionIP, Port: port, Protocol: network,
			Allow: dec.Allow, RuleID: dec.RuleID, Reason: dec.Reason,
		}
		// Report before dialing: with policy enforced, an allowed connection
		// must be recorded even if the target dial later fails.
		if err := t.sendJSON(proto.TPolicyDecision, report); err != nil {
			t.a.log.Warn("policy decision report failed; closing channel", "host", host, "port", port, "err", err)
			c.close()
			return
		}
		if dec.Allow {
			t.a.policyAllows.Add(1)
		} else {
			t.a.policyDenies.Add(1)
			reason := dec.Reason
			if reason == "" {
				reason = "not allowed by egress policy"
			}
			t.policyError(c, reason)
			return
		}
		// Dial the resolved address that was evaluated, not the hostname, so
		// DNS cannot return a different address after the decision.
		dialAddr = net.JoinHostPort(chosen.dialIP, strconv.Itoa(port))
	}
	conn, err := d.DialContext(t.ctx, network, dialAddr)
	if err != nil {
		_ = t.sendEncrypted(proto.TOpenErr, c.id, proto.Marshal(proto.OpenReply{
			Code: "dial_failed", Message: truncate(err.Error(), 300),
		}), c.session)
		c.close()
		return
	}
	if !c.setConn(conn) {
		return
	}
	openReply := proto.OpenReply{}
	if c.byteFlow && c.recvWin != nil {
		openReply.InitialWindow = c.recvWin.Window()
	}
	if err := t.sendEncrypted(proto.TOpenOK, c.id, proto.Marshal(openReply), c.session); err != nil {
		c.close()
		return
	}
	go t.writeTarget(c)
	go t.readTarget(c)
}

// policyError replies OPEN_ERR with the policy_denied code so the client
// treats the refusal as final and never retries it over its direct path.
func (t *tunnel) policyError(c *channel, message string) {
	_ = t.sendEncrypted(proto.TOpenErr, c.id, proto.Marshal(proto.OpenReply{
		Code: "policy_denied", Message: truncate(message, 300),
	}), c.session)
	c.close()
}

func (t *tunnel) writeTarget(c *channel) {
	if c.byteFlow {
		for {
			item, ok := c.byteOut.Pop(c.done)
			if !ok {
				return
			}
			if item.CloseWrite {
				if c.udp {
					c.close()
					return
				}
				if c.markWriteClosed() {
					c.close()
				}
				continue
			}
			if err := c.write(item.Data); err != nil {
				_ = t.sendEncrypted(proto.TClose, c.id, nil, c.session)
				c.close()
				return
			}
			if grant := c.recvWin.Consumed(len(item.Data), t.activeChannelCount()); grant > 0 {
				_ = t.sendEncrypted(proto.TWindowUpdate, c.id, proto.Marshal(proto.WindowUpdate{Bytes: grant}), c.session)
			}
			t.a.bytesOut.Add(uint64(len(item.Data)))
		}
	}
	for {
		select {
		case <-c.done:
			return
		case req := <-c.out:
			if req.closeWrite {
				if c.udp {
					c.close()
					return
				}
				if c.markWriteClosed() {
					c.close()
				}
				continue
			}
			if err := c.write(req.data); err != nil {
				_ = t.sendEncrypted(proto.TClose, c.id, nil, c.session)
				c.close()
				return
			}
			if c.flow {
				_ = t.sendEncrypted(proto.TWindowUpdate, c.id, proto.Marshal(proto.WindowUpdate{Frames: 1}), c.session)
			}
			t.a.bytesOut.Add(uint64(len(req.data)))
		}
	}
}

func (t *tunnel) readTarget(c *channel) {
	buf := make([]byte, proto.MaxDataLen)
	for {
		n, err := c.read(buf)
		if n > 0 {
			if c.byteFlow {
				rem := buf[:n]
				for len(rem) > 0 {
					take, ok := c.sendWin.Acquire(len(rem), c.done)
					if !ok {
						return
					}
					if sendErr := t.sendEncrypted(proto.TData, c.id, rem[:take], c.session); sendErr != nil {
						c.close()
						return
					}
					t.a.bytesIn.Add(uint64(take))
					rem = rem[take:]
				}
			} else {
				if !c.waitCredit() {
					return
				}
				if sendErr := t.sendEncrypted(proto.TData, c.id, buf[:n], c.session); sendErr != nil {
					c.close()
					return
				}
				t.a.bytesIn.Add(uint64(n))
			}
		}
		if err != nil {
			_ = t.sendEncrypted(proto.TClose, c.id, nil, c.session)
			if c.udp {
				c.close()
				return
			}
			if errors.Is(err, io.EOF) {
				if c.markReadDone() {
					c.close()
				}
				return
			}
			c.close()
			return
		}
	}
}

func (t *tunnel) onWindowUpdate(ch uint32, pt []byte) error {
	if ch == proto.ChannelControl || len(pt) > proto.MaxControlLen {
		return errors.New("agent: invalid WINDOW_UPDATE")
	}
	var up proto.WindowUpdate
	if err := proto.Unmarshal(pt, &up); err != nil {
		return err
	}
	c := t.channel(ch)
	if t.byteFlow.Load() {
		if up.Frames != 0 {
			return errors.New("agent: unexpected frame window update in byte-flow mode")
		}
		if err := flow.ValidateUpdateBytes(up.Bytes); err != nil {
			return err
		}
		if c == nil || !c.byteFlow {
			return nil
		}
		return c.sendWin.Grant(up.Bytes)
	}
	if up.Bytes != 0 || up.Frames < 1 || up.Frames > chanQueueDepth {
		return errors.New("agent: invalid window update")
	}
	if c == nil || !c.flow {
		return nil
	}
	c.grant(up.Frames)
	return nil
}

func (t *tunnel) onData(ch uint32, pt []byte) error {
	if ch == proto.ChannelControl || len(pt) > proto.MaxDataLen {
		return errors.New("agent: invalid DATA")
	}
	c := t.channel(ch)
	if c == nil {
		return nil
	}
	if !c.enqueue(writeReq{data: pt}) {
		if c.udp {
			// UDP is lossy by design: a full queue drops the datagram
			// instead of tearing down the whole association.
			return nil
		}
		go func() {
			_ = t.sendEncrypted(proto.TClose, ch, nil, c.session)
		}()
		c.close()
	}
	return nil
}

func (t *tunnel) onClose(ch uint32, pt []byte) error {
	if ch == proto.ChannelControl || len(pt) != 0 {
		return errors.New("agent: invalid CLOSE")
	}
	c := t.channel(ch)
	if c == nil {
		return nil
	}
	if !c.enqueue(writeReq{closeWrite: true}) {
		c.close()
	}
	return nil
}

func (t *tunnel) openError(ch uint32, code, message string) error {
	sess := t.session.Load()
	if sess == nil {
		return nil
	}
	_ = t.sendEncrypted(proto.TOpenErr, ch, proto.Marshal(proto.OpenReply{Code: code, Message: message}), sess)
	return nil
}

func (t *tunnel) sendEncrypted(typ proto.Type, ch uint32, pt []byte, want *secure.Session) error {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	sess := t.session.Load()
	if sess == nil {
		return errSessionChanged
	}
	if want != nil && sess != want {
		return errSessionChanged
	}
	f, err := sess.SealFrame(typ, ch, pt)
	if err != nil {
		return err
	}
	return t.conn.Send(f)
}

func (t *tunnel) sendJSON(typ proto.Type, v any) error {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	return t.writeJSONLocked(typ, v)
}

func (t *tunnel) writeJSONLocked(typ proto.Type, v any) error {
	return t.conn.Send(proto.Frame{
		Version: proto.Version, Type: typ, Payload: proto.Marshal(v),
	})
}

func (t *tunnel) sendPlain(typ proto.Type, payload []byte) error {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	return t.conn.Send(proto.Frame{Version: proto.Version, Type: typ, Payload: payload})
}

func (t *tunnel) activeChannelCount() int {
	t.chMu.Lock()
	defer t.chMu.Unlock()
	if len(t.channels) < 1 {
		return 1
	}
	return len(t.channels)
}

func (t *tunnel) channel(id uint32) *channel {
	t.chMu.Lock()
	defer t.chMu.Unlock()
	return t.channels[id]
}

func (t *tunnel) removeChannel(c *channel) {
	t.chMu.Lock()
	if t.channels[c.id] == c {
		delete(t.channels, c.id)
		t.a.activeChans.Add(-1)
	}
	t.chMu.Unlock()
}

func (t *tunnel) failAll(reason string) {
	t.chMu.Lock()
	chans := make([]*channel, 0, len(t.channels))
	for _, c := range t.channels {
		chans = append(chans, c)
	}
	t.channels = make(map[uint32]*channel)
	t.a.activeChans.Store(0)
	t.chMu.Unlock()
	for _, c := range chans {
		c.close()
	}
	if len(chans) > 0 {
		t.a.log.Debug("failed channels", "count", len(chans), "reason", reason)
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// channel is one proxied TCP stream or UDP target. Its mutex guards conn and
// the half-close flags; socket I/O happens outside the mutex.
type channel struct {
	id       uint32
	t        *tunnel
	session  *secure.Session
	udp      bool
	flow     bool
	byteFlow bool
	credit   chan struct{}
	sendWin  *flow.SendWindow
	recvWin  *flow.RecvWindow
	byteOut  *flow.ByteQueue
	subjects []string

	out  chan writeReq
	done chan struct{}

	mu        sync.Mutex
	conn      net.Conn
	closed    bool
	writeDone bool
	readDone  bool
}

type writeReq struct {
	data       []byte
	closeWrite bool
}

func newChannel(id uint32, t *tunnel, sess *secure.Session, udp bool, peerInitialWindow int, activeStreams int) *channel {
	c := &channel{
		id:       id,
		t:        t,
		session:  sess,
		udp:      udp,
		subjects: t.currentSubjects(),
		done:     make(chan struct{}),
	}
	if !udp && t.byteFlow.Load() {
		c.byteFlow = true
		c.sendWin = flow.NewSendWindow(peerInitialWindow)
		recvInit := t.recvBudget.InitialWindow(activeStreams)
		c.recvWin = flow.NewRecvWindow(recvInit, t.recvBudget)
		c.byteOut = flow.NewByteQueue(flow.MaxStreamWindow, t.recvBudget)
		return c
	}
	c.out = make(chan writeReq, chanQueueDepth+1)
	if !udp && t.flow.Load() {
		c.flow = true
		c.credit = make(chan struct{}, chanQueueDepth)
		for i := 0; i < chanQueueDepth; i++ {
			c.credit <- struct{}{}
		}
	}
	return c
}

// waitCredit takes one data-frame send credit when flow control is active.
// It returns false if the channel closes while waiting.
func (c *channel) waitCredit() bool {
	if !c.flow {
		return true
	}
	select {
	case <-c.credit:
		return true
	case <-c.done:
		return false
	}
}

// grant returns credits received from the peer, bounded by the window size.
func (c *channel) grant(frames int) {
	for i := 0; i < frames; i++ {
		select {
		case c.credit <- struct{}{}:
		default:
			return
		}
	}
}

func (c *channel) enqueue(req writeReq) bool {
	if c.byteFlow && c.byteOut != nil {
		return c.byteOut.Push(flow.QueueItem{Data: req.data, CloseWrite: req.closeWrite})
	}
	if c.out == nil || c.done == nil {
		return false
	}
	select {
	case <-c.done:
		return false
	default:
	}
	select {
	case c.out <- req:
		return true
	case <-c.done:
		return false
	default:
		return false
	}
}

func (c *channel) setConn(conn net.Conn) bool {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		_ = conn.Close()
		return false
	}
	c.conn = conn
	c.mu.Unlock()
	return true
}

func (c *channel) read(buf []byte) (int, error) {
	c.mu.Lock()
	conn := c.conn
	closed := c.closed
	c.mu.Unlock()
	if closed || conn == nil {
		return 0, net.ErrClosed
	}
	return conn.Read(buf)
}

func (c *channel) write(b []byte) error {
	c.mu.Lock()
	conn := c.conn
	closed := c.closed
	c.mu.Unlock()
	if closed || conn == nil {
		return net.ErrClosed
	}
	_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	_, err := conn.Write(b)
	return err
}

// markWriteClosed records that the client finished sending, half-closes the
// target's write side, and reports whether the channel should close now.
func (c *channel) markWriteClosed() bool {
	c.mu.Lock()
	c.writeDone = true
	conn := c.conn
	done := c.readDone
	c.mu.Unlock()
	if conn != nil {
		if tcp, ok := conn.(*net.TCPConn); ok {
			_ = tcp.CloseWrite()
		}
	}
	return done
}

// markReadDone records that the target finished sending. It reports whether
// the channel should close now (client already finished sending).
func (c *channel) markReadDone() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.readDone = true
	return c.writeDone
}

func (c *channel) close() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	conn := c.conn
	c.mu.Unlock()
	if c.byteOut != nil {
		c.byteOut.Close()
	}
	if c.done != nil {
		close(c.done)
	}
	if conn != nil {
		_ = conn.Close()
	}
	c.t.removeChannel(c)
}
