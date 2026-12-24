// Package proto implements the Viaduct wire framing shared by all roles.
package proto

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	// Version is the wire protocol version implemented by this build.
	Version uint8 = 1
	// HeaderLen is the fixed frame header size in bytes.
	HeaderLen = 12
	// MaxFrameLen bounds a single frame payload.
	MaxFrameLen = 1 << 20
	// MaxDataLen bounds plaintext bytes in a single DATA frame.
	MaxDataLen = 32 << 10
	// MaxControlLen bounds control message payloads processed by a role.
	MaxControlLen = 16 << 10
	// MaxPolicyChunk bounds the raw policy bytes in one POLICY chunk.
	MaxPolicyChunk = 256 << 10
	// MaxPolicyFramePayload bounds the encoded payload of one POLICY chunk.
	MaxPolicyFramePayload = 512 << 10
	// MaxPolicySize bounds the assembled policy document pushed to an agent.
	MaxPolicySize = 4 << 20
	// MaxPolicyDecisionLen bounds one agent policy decision report.
	MaxPolicyDecisionLen = 64 << 10
	// ChannelControl is the reserved control channel.
	ChannelControl uint32 = 0
	// FeaturePolicyV1 marks an agent that can receive and enforce egress
	// policy snapshots from the relay.
	FeaturePolicyV1 = "policy-v1"
)

// Type identifies a frame's purpose.
type Type uint8

const (
	THello          Type = 1
	TAuthChallenge  Type = 2
	TAuthResponse   Type = 3
	TAuthOK         Type = 4
	TAuthErr        Type = 5
	TPeerReady      Type = 6
	TPeerLost       Type = 7
	TStatus         Type = 8
	TPing           Type = 9
	TPong           Type = 10
	TSessionInit    Type = 11
	TOpen           Type = 12
	TOpenOK         Type = 13
	TOpenErr        Type = 14
	TData           Type = 15
	TClose          Type = 16
	TAgentStats     Type = 17
	TShutdown       Type = 18
	TSessionAck     Type = 19
	TControl        Type = 20
	TWindowUpdate   Type = 21
	TPolicy         Type = 22
	TPolicyDecision Type = 23
)

func (t Type) String() string {
	switch t {
	case THello:
		return "HELLO"
	case TAuthChallenge:
		return "AUTH_CHALLENGE"
	case TAuthResponse:
		return "AUTH_RESPONSE"
	case TAuthOK:
		return "AUTH_OK"
	case TAuthErr:
		return "AUTH_ERR"
	case TPeerReady:
		return "PEER_READY"
	case TPeerLost:
		return "PEER_LOST"
	case TStatus:
		return "STATUS"
	case TPing:
		return "PING"
	case TPong:
		return "PONG"
	case TSessionInit:
		return "SESSION_INIT"
	case TOpen:
		return "OPEN"
	case TOpenOK:
		return "OPEN_OK"
	case TOpenErr:
		return "OPEN_ERR"
	case TData:
		return "DATA"
	case TClose:
		return "CLOSE"
	case TAgentStats:
		return "AGENT_STATS"
	case TShutdown:
		return "SHUTDOWN"
	case TSessionAck:
		return "SESSION_ACK"
	case TControl:
		return "CONTROL"
	case TWindowUpdate:
		return "WINDOW_UPDATE"
	case TPolicy:
		return "POLICY"
	case TPolicyDecision:
		return "POLICY_DECISION"
	default:
		return fmt.Sprintf("TYPE(%d)", uint8(t))
	}
}

// Flags are frame-level attributes.
type Flags uint16

const (
	// FlagEncrypted marks an end-to-end AEAD protected inner frame.
	FlagEncrypted Flags = 1 << 0
)

// Frame is one protocol message. Payload is the raw wire payload (ciphertext
// for encrypted frames).
type Frame struct {
	Version uint8
	Type    Type
	Flags   Flags
	Channel uint32
	Payload []byte
}

// IsEncrypted reports whether the AEAD flag is set.
func (f Frame) IsEncrypted() bool { return f.Flags&FlagEncrypted != 0 }

// HeaderBytes builds a 12-byte header for the supplied fields. payloadLen is
// the payload length as it will appear on the wire.
func HeaderBytes(version uint8, typ Type, flags Flags, channel uint32, payloadLen int) ([HeaderLen]byte, error) {
	var h [HeaderLen]byte
	if payloadLen < 0 || payloadLen > MaxFrameLen {
		return h, fmt.Errorf("proto: payload length %d out of range", payloadLen)
	}
	binary.BigEndian.PutUint32(h[0:4], uint32(payloadLen))
	h[4] = version
	h[5] = byte(typ)
	binary.BigEndian.PutUint16(h[6:8], uint16(flags))
	binary.BigEndian.PutUint32(h[8:12], channel)
	return h, nil
}

// Header returns the frame's header as it appears on the wire.
func (f Frame) Header() ([HeaderLen]byte, error) {
	return HeaderBytes(f.Version, f.Type, f.Flags, f.Channel, len(f.Payload))
}

// WriteFrame writes one frame to w. Short writes are handled.
func WriteFrame(w io.Writer, f Frame) error {
	h, err := f.Header()
	if err != nil {
		return err
	}
	buf := make([]byte, HeaderLen+len(f.Payload))
	copy(buf, h[:])
	copy(buf[HeaderLen:], f.Payload)
	return writeAll(w, buf)
}

// ReadFrame reads exactly one frame from r. Unknown versions are rejected so
// that a mismatched peer fails closed instead of silently misparsing.
func ReadFrame(r io.Reader) (Frame, error) {
	var h [HeaderLen]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return Frame{}, err
	}
	length := binary.BigEndian.Uint32(h[0:4])
	version := h[4]
	typ := Type(h[5])
	flags := Flags(binary.BigEndian.Uint16(h[6:8]))
	channel := binary.BigEndian.Uint32(h[8:12])
	if length > MaxFrameLen {
		return Frame{}, fmt.Errorf("proto: frame length %d exceeds maximum %d", length, MaxFrameLen)
	}
	if version != Version {
		return Frame{}, fmt.Errorf("proto: unsupported version %d (want %d)", version, Version)
	}
	var payload []byte
	if length > 0 {
		payload = make([]byte, int(length))
		if _, err := io.ReadFull(r, payload); err != nil {
			return Frame{}, err
		}
	}
	return Frame{Version: version, Type: typ, Flags: flags, Channel: channel, Payload: payload}, nil
}

func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

// ErrClosed is returned by helpers when a peer is shutting down.
var ErrClosed = errors.New("proto: connection closed")
