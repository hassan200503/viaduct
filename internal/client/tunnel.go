package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hassan200503/viaduct/internal/auth"
	"github.com/hassan200503/viaduct/internal/flow"
	"github.com/hassan200503/viaduct/internal/proto"
	"github.com/hassan200503/viaduct/internal/secure"
	"github.com/hassan200503/viaduct/internal/status"
)

const (
	openTimeout    = 15 * time.Second
	ackTimeout     = 15 * time.Second
	writeDead      = 30 * time.Second
	maxChannels    = 1024
	chanQueueDepth = 16
)

var (
	errNotReady     = errors.New("client: tunnel is not ready")
	errTunnelClosed = errors.New("client: tunnel closed")
	errOpenTimeout  = errors.New("client: opening target timed out")
	errChannelGone  = errors.New("client: channel is closed")
)

type openError struct {
	code string
	msg  string
}

func (e *openError) Error() string {
	if e.msg == "" {
		return "client: target open failed (" + e.code + ")"
	}
	return "client: target open failed (" + e.code + "): " + e.msg
}

// linkConn is the subset of link.Conn used by the tunnel, kept as an interface
// for tests.
type linkConn interface {
	Read() (proto.Frame, error)
	Send(proto.Frame) error
	Close() error
}

type tunnel struct {
	ctx    context.Context
	cancel context.CancelFunc
	c      *Client
	conn   linkConn
	hb     time.Duration

	writeMu      sync.Mutex
	flow         atomic.Bool
	byteFlow     atomic.Bool
	recvBudget   *flow.SessionBudget
	session      atomic.Pointer[secure.Session]
	pending      *secure.Session
	pendingID    string
	pendingKeyID string
	ackGen       uint64
	negotiating  bool
	closed       atomic.Bool

	chMu     sync.Mutex
	channels map[uint32]*channel
	nextID   atomic.Uint32

	stopOnce sync.Once
	done     chan struct{}

	// Operator control (node switch): one outstanding request at a time.
	ctrlMu    sync.Mutex
	ctrlReply chan *proto.ControlReply
}

func newTunnel(parent context.Context, c *Client, conn linkConn, hb time.Duration) *tunnel {
	ctx, cancel := context.WithCancel(parent)
	t := &tunnel{
		ctx:        ctx,
		cancel:     cancel,
		c:          c,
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
	defer func() {
		t.stop()
		t.session.Store(nil)
		t.c.sessionActive.Store(false)
		t.c.notifyDash()
		t.failAll(errTunnelClosed)
	}()
	go t.pingLoop()
	for {
		f, err := t.conn.Read()
		if err != nil {
			if t.ctx.Err() != nil {
				return t.ctx.Err()
			}
			return fmt.Errorf("client: read tunnel: %w", err)
		}
		if err := t.handle(f); err != nil {
			return err
		}
	}
}

func (t *tunnel) stop() {
	t.stopOnce.Do(func() {
		t.closed.Store(true)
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

func (t *tunnel) handle(f proto.Frame) error {
	switch f.Type {
	case proto.TPing:
		if f.Channel != proto.ChannelControl {
			return errors.New("client: PING on data channel")
		}
		return t.sendPlain(proto.TPong, nil)
	case proto.TPong:
		if f.Channel != proto.ChannelControl {
			return errors.New("client: PONG on data channel")
		}
		return nil
	case proto.TPeerReady:
		return t.onPeerReady(f)
	case proto.TPeerLost:
		return t.onPeerLost(f)
	case proto.TSessionAck:
		return t.onSessionAck(f)
	case proto.TStatus:
		return t.onStatus(f)
	case proto.TControl:
		return t.onControl(f)
	case proto.THello, proto.TAuthChallenge, proto.TAuthResponse, proto.TAuthOK, proto.TAuthErr,
		proto.TSessionInit, proto.TAgentStats, proto.TShutdown:
		return fmt.Errorf("client: unexpected control frame %s", f.Type)
	}

	switch f.Type {
	case proto.TOpenOK, proto.TOpenErr, proto.TData, proto.TClose, proto.TWindowUpdate:
	case proto.TOpen:
		return errors.New("client: OPEN is client-to-agent only")
	default:
		return fmt.Errorf("client: unexpected frame type %s", f.Type)
	}
	if !f.IsEncrypted() {
		return fmt.Errorf("client: unencrypted %s frame", f.Type)
	}
	sess := t.session.Load()
	if sess == nil {
		// Stale frames from the previous pairing can arrive between PEER_READY
		// and SESSION_ACK. They are not usable without the old session.
		return nil
	}
	pt, err := sess.OpenFrame(f)
	if err != nil {
		return fmt.Errorf("client: decrypt %s: %w", f.Type, err)
	}
	switch f.Type {
	case proto.TOpenOK:
		return t.onOpenOK(f.Channel, pt)
	case proto.TOpenErr:
		return t.onOpenErr(f.Channel, pt)
	case proto.TData:
		return t.onData(f.Channel, pt)
	case proto.TWindowUpdate:
		return t.onWindowUpdate(f.Channel, pt)
	default:
		return t.onClose(f.Channel, pt)
	}
}

func (t *tunnel) onStatus(f proto.Frame) error {
	if f.Channel != proto.ChannelControl || len(f.Payload) > proto.MaxControlLen {
		return errors.New("client: invalid STATUS")
	}
	var st status.RelayStatus
	if err := proto.Unmarshal(f.Payload, &st); err != nil {
		return err
	}
	t.c.setRelayStatus(&st)
	return nil
}

func (t *tunnel) onControl(f proto.Frame) error {
	if f.Channel != proto.ChannelControl || len(f.Payload) > proto.MaxControlLen {
		return errors.New("client: invalid CONTROL")
	}
	var reply proto.ControlReply
	if err := proto.Unmarshal(f.Payload, &reply); err != nil {
		return err
	}
	t.ctrlMu.Lock()
	ch := t.ctrlReply
	t.ctrlMu.Unlock()
	if ch != nil {
		select {
		case ch <- &reply:
		default:
		}
	}
	return nil
}

// requestControl sends one operator CONTROL request and waits for the relay's
// reply. Only one request may be outstanding; concurrent callers serialize.
// The registry mutex is held only to install/replace the reply channel — the
// wait itself must NOT hold it, or onControl (the reply deliverer, running on
// the tunnel reader goroutine) would deadlock until the timeout.
func (t *tunnel) requestControl(req proto.Control, timeout time.Duration) (*proto.ControlReply, error) {
	t.ctrlMu.Lock()
	if t.closed.Load() {
		t.ctrlMu.Unlock()
		return nil, errTunnelClosed
	}
	ch := make(chan *proto.ControlReply, 1)
	t.ctrlReply = ch
	t.ctrlMu.Unlock()
	defer func() {
		t.ctrlMu.Lock()
		t.ctrlReply = nil
		t.ctrlMu.Unlock()
	}()
	if err := t.sendPlain(proto.TControl, proto.Marshal(req)); err != nil {
		return nil, err
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case reply := <-ch:
		return reply, nil
	case <-timer.C:
		return nil, errors.New("client: control request timed out")
	case <-t.done:
		return nil, errTunnelClosed
	}
}

func (t *tunnel) onPeerReady(f proto.Frame) error {
	if f.Channel != proto.ChannelControl || len(f.Payload) > proto.MaxControlLen {
		return errors.New("client: invalid PEER_READY")
	}
	var ready proto.PeerReady
	if len(f.Payload) > 0 {
		if err := proto.Unmarshal(f.Payload, &ready); err != nil {
			return fmt.Errorf("client: invalid PEER_READY: %w", err)
		}
	}
	// A named active node gets its own derived key. The id is usually the
	// node id, or node-id@epoch after a key rotation. Legacy relays send an
	// empty node ID, so the shared base key stays in use for old deployments.
	keyID := ready.NodeID
	key := t.c.e2eKey
	if keyID != "" {
		derived, err := secure.DeriveNodeKeyByID(t.c.e2eKey, keyID)
		if err != nil {
			return fmt.Errorf("client: peer key id %q: %w", keyID, err)
		}
		key = derived
	}
	t.c.sessionActive.Store(false)
	t.flow.Store(false)
	t.byteFlow.Store(false)
	t.c.notifyDash()
	t.failAll(errors.New("pairing reset"))

	t.writeMu.Lock()
	t.negotiating = true
	gen, err := t.startSessionLocked(keyID, key)
	t.writeMu.Unlock()
	if err != nil {
		return err
	}
	t.c.events.Add("info", "Pairing detected; negotiating end-to-end session")
	t.c.log.Info("pairing detected; negotiating end-to-end session")
	t.armAckTimeout(gen)
	return nil
}

// startSessionLocked builds a pending session and sends SESSION_INIT. The
// caller holds t.writeMu.
func (t *tunnel) startSessionLocked(keyID string, key []byte) (uint64, error) {
	id, err := secure.NewSessionID()
	if err != nil {
		return 0, err
	}
	sess, err := secure.NewSession(key, id, "client")
	if err != nil {
		return 0, err
	}
	sid := auth.Encode(id)
	t.pending = sess
	t.pendingID = sid
	t.pendingKeyID = keyID
	t.ackGen++
	gen := t.ackGen
	init := proto.SessionInit{
		Version:         int(proto.Version),
		SessionID:       sid,
		FlowControl:     true,
		ByteFlowControl: true,
		KeyID:           keyID,
	}
	if err := t.conn.Send(proto.Frame{
		Version: proto.Version, Type: proto.TSessionInit, Payload: proto.Marshal(init),
	}); err != nil {
		return 0, fmt.Errorf("client: send SESSION_INIT: %w", err)
	}
	return gen, nil
}

// armAckTimeout stops the tunnel if the matching SESSION_ACK does not arrive.
func (t *tunnel) armAckTimeout(gen uint64) {
	time.AfterFunc(ackTimeout, func() {
		t.writeMu.Lock()
		still := t.negotiating && t.ackGen == gen
		t.writeMu.Unlock()
		if still {
			t.c.events.Add("warn", "End-to-end session negotiation timed out")
			t.stop()
		}
	})
}

func (t *tunnel) onSessionAck(f proto.Frame) error {
	if f.IsEncrypted() || f.Channel != proto.ChannelControl || len(f.Payload) > proto.MaxControlLen {
		return errors.New("client: invalid SESSION_ACK")
	}
	var ack proto.SessionAck
	if err := proto.Unmarshal(f.Payload, &ack); err != nil {
		return err
	}
	if ack.Version != int(proto.Version) {
		return fmt.Errorf("client: session ack version %d", ack.Version)
	}
	t.writeMu.Lock()
	if !t.negotiating || t.pending == nil || ack.SessionID != t.pendingID {
		t.writeMu.Unlock()
		return errors.New("client: unexpected SESSION_ACK")
	}
	if ack.KeyID != t.pendingKeyID {
		// A legacy agent ignores key IDs and keeps the shared base key.
		// Retry once with the base key so mixed versions still connect.
		if t.pendingKeyID != "" && ack.KeyID == "" {
			t.c.log.Warn("agent does not support per-node keys; retrying with shared key")
			gen, err := t.startSessionLocked("", t.c.e2eKey)
			t.writeMu.Unlock()
			if err != nil {
				return err
			}
			t.armAckTimeout(gen)
			return nil
		}
		t.writeMu.Unlock()
		return errors.New("client: session ack key id mismatch")
	}
	t.session.Store(t.pending)
	t.pending = nil
	t.pendingID = ""
	t.pendingKeyID = ""
	t.negotiating = false
	flowOn := ack.FlowControl
	byteFlowOn := ack.FlowControl && ack.ByteFlowControl
	t.writeMu.Unlock()
	t.flow.Store(flowOn)
	t.byteFlow.Store(byteFlowOn)
	t.c.tunnelDownUntil.Store(0)
	t.c.sessionActive.Store(true)
	t.c.notifyDash()
	t.c.events.Add("info", "End-to-end session established")
	t.c.log.Info("end-to-end session established")
	return nil
}

func (t *tunnel) onPeerLost(f proto.Frame) error {
	if f.Channel != proto.ChannelControl || len(f.Payload) > proto.MaxControlLen {
		return errors.New("client: invalid PEER_LOST")
	}
	t.writeMu.Lock()
	t.negotiating = false
	t.pending = nil
	t.pendingID = ""
	t.pendingKeyID = ""
	t.session.Store(nil)
	t.writeMu.Unlock()
	t.flow.Store(false)
	t.byteFlow.Store(false)
	t.c.sessionActive.Store(false)
	t.c.notifyDash()
	t.failAll(errors.New("agent lost"))
	t.c.events.Add("warn", "Agent lost; channels closed")
	t.c.log.Info("agent lost")
	return nil
}

func (t *tunnel) onOpenOK(ch uint32, pt []byte) error {
	if len(pt) > proto.MaxControlLen {
		return errors.New("client: OPEN_OK too large")
	}
	c := t.channel(ch)
	if c == nil {
		t.sendUnknownClose(ch)
		return nil
	}
	if c.byteFlow {
		var reply proto.OpenReply
		if len(pt) > 0 {
			if err := proto.Unmarshal(pt, &reply); err != nil {
				return err
			}
		}
		if err := flow.ValidateInitialWindow(reply.InitialWindow); err != nil {
			c.signal(err)
			return err
		}
		c.sendWin = flow.NewSendWindow(reply.InitialWindow)
	}
	c.signal(nil)
	c.opened.Store(true)
	return nil
}

func (t *tunnel) onOpenErr(ch uint32, pt []byte) error {
	if len(pt) > proto.MaxControlLen {
		return errors.New("client: OPEN_ERR too large")
	}
	var reply proto.OpenReply
	if err := proto.Unmarshal(pt, &reply); err != nil {
		return err
	}
	c := t.channel(ch)
	if c == nil {
		return nil
	}
	c.signal(&openError{code: reply.Code, msg: reply.Message})
	return nil
}

func (t *tunnel) onData(ch uint32, pt []byte) error {
	if ch == proto.ChannelControl || len(pt) > proto.MaxDataLen {
		return errors.New("client: invalid DATA")
	}
	c := t.channel(ch)
	if c == nil {
		t.sendUnknownClose(ch)
		return nil
	}
	if c.udp {
		if !c.enqueueUDP(pt) {
			// UDP is lossy by design: a full queue drops the datagram
			// instead of tearing down the whole association.
			return nil
		}
		return nil
	}
	if !c.enqueue(writeReq{data: pt}) {
		go t.sendClose(c)
		c.close()
	}
	return nil
}

func (t *tunnel) onWindowUpdate(ch uint32, pt []byte) error {
	if ch == proto.ChannelControl || len(pt) > proto.MaxControlLen {
		return errors.New("client: invalid WINDOW_UPDATE")
	}
	var up proto.WindowUpdate
	if err := proto.Unmarshal(pt, &up); err != nil {
		return err
	}
	c := t.channel(ch)
	if t.byteFlow.Load() {
		if up.Frames != 0 {
			return errors.New("client: unexpected frame window update in byte-flow mode")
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
		return errors.New("client: invalid window update")
	}
	if c == nil || !c.flow {
		return nil
	}
	c.grant(up.Frames)
	return nil
}

func (t *tunnel) onClose(ch uint32, pt []byte) error {
	if ch == proto.ChannelControl || len(pt) != 0 {
		return errors.New("client: invalid CLOSE")
	}
	c := t.channel(ch)
	if c == nil {
		return nil
	}
	if c.udp {
		c.close()
		return nil
	}
	if !c.enqueue(writeReq{closeWrite: true}) {
		c.close()
	}
	return nil
}

// open dials a TCP target through the agent and returns an established channel.
func (t *tunnel) open(local net.Conn, host string, port int) (*channel, error) {
	c, err := t.openChannel("tcp", host, port, local)
	if err != nil {
		return nil, err
	}
	go t.writeLocalLoop(c)
	return c, nil
}

// openUDP opens a UDP target through the agent. Datagrams from the target are
// delivered on c.udpOut; callers send with sendChannelData. There is no local
// socket for UDP, so no read/write pump is started here.
func (t *tunnel) openUDP(host string, port int) (*channel, error) {
	return t.openChannel("udp", host, port, nil)
}

func (t *tunnel) openChannel(network, host string, port int, local net.Conn) (*channel, error) {
	t.writeMu.Lock()
	if t.negotiating || t.closed.Load() {
		t.writeMu.Unlock()
		return nil, errNotReady
	}
	sess := t.session.Load()
	if sess == nil {
		t.writeMu.Unlock()
		return nil, errNotReady
	}
	t.chMu.Lock()
	if len(t.channels) >= maxChannels {
		t.chMu.Unlock()
		t.writeMu.Unlock()
		return nil, &openError{code: "too_many_channels", msg: "channel limit reached"}
	}
	var id uint32
	for {
		id = t.nextID.Add(1)
		if id == proto.ChannelControl {
			continue
		}
		if _, exists := t.channels[id]; !exists {
			break
		}
	}
	c := &channel{
		id: id, t: t, session: sess, conn: local, result: make(chan error, 1),
		done: make(chan struct{}),
	}
	req := proto.OpenRequest{Network: network, Host: host, Port: port}
	if network == "udp" {
		c.udp = true
		c.udpOut = make(chan []byte, chanQueueDepth)
	} else if t.byteFlow.Load() {
		c.byteFlow = true
		recvInit := t.recvBudget.InitialWindow(len(t.channels) + 1)
		c.recvWin = flow.NewRecvWindow(recvInit, t.recvBudget)
		c.byteOut = flow.NewByteQueue(flow.MaxStreamWindow, t.recvBudget)
		c.sendWin = flow.NewSendWindow(flow.DefaultInitialStreamWindow)
		req.InitialWindow = recvInit
	} else {
		c.out = make(chan writeReq, chanQueueDepth+1)
		if t.flow.Load() {
			c.flow = true
			c.credit = make(chan struct{}, chanQueueDepth)
			for i := 0; i < chanQueueDepth; i++ {
				c.credit <- struct{}{}
			}
		}
	}
	t.channels[id] = c
	t.c.activeChans.Add(1)
	t.chMu.Unlock()
	err := t.sendEncryptedLocked(sess, proto.TOpen, id, proto.Marshal(req))
	t.writeMu.Unlock()
	if err != nil {
		c.fail(err)
		return nil, err
	}

	timer := time.NewTimer(openTimeout)
	defer timer.Stop()
	select {
	case err := <-c.result:
		if err != nil {
			c.removeOnly()
			return nil, err
		}
		c.opened.Store(true)
		return c, nil
	case <-timer.C:
		t.sendClose(c)
		c.removeOnly()
		return nil, errOpenTimeout
	case <-t.done:
		c.fail(errTunnelClosed)
		return nil, errTunnelClosed
	}
}

func (t *tunnel) writeLocalLoop(c *channel) {
	if c.byteFlow {
		for {
			item, ok := c.byteOut.Pop(c.done)
			if !ok {
				return
			}
			if item.CloseWrite {
				if c.remoteClosed() {
					c.close()
				}
				continue
			}
			if err := c.writeLocal(item.Data); err != nil {
				t.sendClose(c)
				c.close()
				return
			}
			if grant := c.recvWin.Consumed(len(item.Data), t.activeChannelCount()); grant > 0 {
				t.sendByteWindowUpdate(c, grant)
			}
			t.c.bytesDown.Add(uint64(len(item.Data)))
		}
	}
	for {
		select {
		case <-c.done:
			return
		case req := <-c.out:
			if req.closeWrite {
				if c.remoteClosed() {
					c.close()
				}
				continue
			}
			if err := c.writeLocal(req.data); err != nil {
				t.sendClose(c)
				c.close()
				return
			}
			if c.flow {
				t.sendWindowUpdate(c, 1)
			}
			t.c.bytesDown.Add(uint64(len(req.data)))
		}
	}
}

func (t *tunnel) pumpLocal(c *channel) {
	t.pumpLocalFrom(c, c.conn, nil)
}

func (t *tunnel) sendLocalChunk(c *channel, b []byte) bool {
	if c.byteFlow {
		rem := b
		for len(rem) > 0 {
			take, ok := c.sendWin.Acquire(len(rem), c.done)
			if !ok {
				return false
			}
			if sendErr := t.sendChannelData(c, rem[:take]); sendErr != nil {
				c.close()
				return false
			}
			t.c.bytesUp.Add(uint64(take))
			rem = rem[take:]
		}
		return true
	}
	if !c.waitCredit() {
		return false
	}
	if sendErr := t.sendChannelData(c, b); sendErr != nil {
		c.close()
		return false
	}
	t.c.bytesUp.Add(uint64(len(b)))
	return true
}

func (t *tunnel) pumpLocalFrom(c *channel, r io.Reader, prefix []byte) {
	for len(prefix) > 0 {
		n := len(prefix)
		if n > proto.MaxDataLen {
			n = proto.MaxDataLen
		}
		if !t.sendLocalChunk(c, prefix[:n]) {
			return
		}
		prefix = prefix[n:]
	}
	buf := make([]byte, proto.MaxDataLen)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			if !t.sendLocalChunk(c, buf[:n]) {
				return
			}
		}
		if err != nil {
			t.sendClose(c)
			if errors.Is(err, io.EOF) && c.localFinished() {
				c.close()
			} else if !errors.Is(err, io.EOF) {
				c.close()
			}
			return
		}
	}
}

func (t *tunnel) sendChannelData(c *channel, b []byte) error {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	if c.closed.Load() {
		return errChannelGone
	}
	sess := t.session.Load()
	if sess == nil || sess != c.session {
		return errChannelGone
	}
	return t.sendEncryptedLocked(sess, proto.TData, c.id, b)
}

func (t *tunnel) sendWindowUpdate(c *channel, frames int) {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	if c.closed.Load() {
		return
	}
	sess := t.session.Load()
	if sess == nil || sess != c.session {
		return
	}
	_ = t.sendEncryptedLocked(sess, proto.TWindowUpdate, c.id, proto.Marshal(proto.WindowUpdate{Frames: frames}))
}

func (t *tunnel) sendByteWindowUpdate(c *channel, bytes int) {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	if c.closed.Load() {
		return
	}
	sess := t.session.Load()
	if sess == nil || sess != c.session {
		return
	}
	_ = t.sendEncryptedLocked(sess, proto.TWindowUpdate, c.id, proto.Marshal(proto.WindowUpdate{Bytes: bytes}))
}

func (t *tunnel) sendClose(c *channel) {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	sess := t.session.Load()
	if sess == nil || sess != c.session {
		return
	}
	_ = t.sendEncryptedLocked(sess, proto.TClose, c.id, nil)
}

func (t *tunnel) sendUnknownClose(ch uint32) {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	sess := t.session.Load()
	if sess == nil {
		return
	}
	_ = t.sendEncryptedLocked(sess, proto.TClose, ch, nil)
}

func (t *tunnel) sendEncryptedLocked(sess *secure.Session, typ proto.Type, ch uint32, pt []byte) error {
	f, err := sess.SealFrame(typ, ch, pt)
	if err != nil {
		return err
	}
	return t.conn.Send(f)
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
		t.c.activeChans.Add(-1)
	}
	t.chMu.Unlock()
}

func (t *tunnel) failAll(err error) {
	t.chMu.Lock()
	chans := make([]*channel, 0, len(t.channels))
	for _, c := range t.channels {
		chans = append(chans, c)
	}
	t.channels = make(map[uint32]*channel)
	t.c.activeChans.Store(0)
	t.chMu.Unlock()
	for _, c := range chans {
		c.fail(err)
	}
}

// channel is one proxied TCP stream or UDP target. Its mutex guards half-close
// flags; the socket is used outside the mutex so close can always interrupt I/O.
type channel struct {
	id       uint32
	t        *tunnel
	session  *secure.Session
	conn     net.Conn
	udp      bool
	flow     bool
	byteFlow bool
	credit   chan struct{}
	sendWin  *flow.SendWindow
	recvWin  *flow.RecvWindow
	byteOut  *flow.ByteQueue

	out    chan writeReq
	udpOut chan []byte
	done   chan struct{}

	result     chan error
	resultOnce sync.Once
	opened     atomic.Bool
	closed     atomic.Bool

	mu         sync.Mutex
	localDone  bool
	remoteDone bool
}

type writeReq struct {
	data       []byte
	closeWrite bool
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

func (c *channel) enqueueUDP(b []byte) bool {
	if c.udpOut == nil || c.done == nil {
		return false
	}
	select {
	case <-c.done:
		return false
	default:
	}
	select {
	case c.udpOut <- b:
		return true
	case <-c.done:
		return false
	default:
		return false
	}
}

func (c *channel) signal(err error) {
	c.resultOnce.Do(func() { c.result <- err })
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

// grant returns credits received from the peer. The channel capacity bounds
// outstanding credits so a duplicate or oversized update cannot grow it.
func (c *channel) grant(frames int) {
	for i := 0; i < frames; i++ {
		select {
		case c.credit <- struct{}{}:
		default:
			return
		}
	}
}

func (c *channel) writeLocal(b []byte) error {
	if c.closed.Load() {
		return net.ErrClosed
	}
	_ = c.conn.SetWriteDeadline(time.Now().Add(writeDead))
	for len(b) > 0 {
		n, err := c.conn.Write(b)
		if err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}

// localFinished records that the local application finished sending and
// reports whether the channel should close now (remote already finished).
func (c *channel) localFinished() bool {
	c.mu.Lock()
	c.localDone = true
	done := c.remoteDone
	c.mu.Unlock()
	return done
}

// remoteClosed records that the agent finished sending and half-closes the
// local write side. It reports whether the channel should close now (local
// application already finished).
func (c *channel) remoteClosed() bool {
	c.mu.Lock()
	c.remoteDone = true
	conn := c.conn
	done := c.localDone
	c.mu.Unlock()
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.CloseWrite()
	}
	return done
}

func (c *channel) removeOnly() {
	c.closed.Store(true)
	c.t.removeChannel(c)
}

func (c *channel) close() {
	if !c.closed.CompareAndSwap(false, true) {
		return
	}
	if c.byteOut != nil {
		c.byteOut.Close()
	}
	if c.done != nil {
		close(c.done)
	}
	if c.conn != nil {
		_ = c.conn.Close()
	}
	c.t.removeChannel(c)
}

func (c *channel) fail(err error) {
	c.signal(err)
	c.close()
}
