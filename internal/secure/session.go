// Package secure implements the end-to-end AES-256-GCM session layer and
// HKDF-SHA256 key derivation shared by the agent and client.
package secure

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"github.com/hassan200503/viaduct/internal/proto"
)

const (
	KeyLen        = 32
	SessionIDLen  = 16
	NonceLen      = 12
	TagLen        = 16
	frameOverhead = NonceLen + TagLen
)

// NewSessionID returns a fresh random 16-byte session identifier.
func NewSessionID() ([]byte, error) {
	b := make([]byte, SessionIDLen)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("secure: generate session id: %w", err)
	}
	return b, nil
}

type direction struct {
	aead cipher.AEAD
	seq  uint64
}

// Session is one end-to-end pairing. Send and receive use independent keys and
// sequence spaces; Send is safe for concurrent use.
type Session struct {
	id       []byte
	sendMu   sync.Mutex
	send     direction
	recv     direction
	recvSeen bool
}

// NewSession derives directional keys for the given role. role must be
// "client" or "agent". The same e2e key and session ID must be used by both
// ends; the client sends on the c2a key, the agent on a2c.
func NewSession(e2eKey, sessionID []byte, role string) (*Session, error) {
	if len(e2eKey) != KeyLen {
		return nil, ErrBadKeyLength
	}
	if len(sessionID) != SessionIDLen {
		return nil, fmt.Errorf("secure: session id must be %d bytes", SessionIDLen)
	}
	c2a, err := HKDF(e2eKey, sessionID, []byte("viaduct-e2e-v1 c2a"), KeyLen)
	if err != nil {
		return nil, err
	}
	a2c, err := HKDF(e2eKey, sessionID, []byte("viaduct-e2e-v1 a2c"), KeyLen)
	if err != nil {
		return nil, err
	}
	sendKey, recvKey := a2c, c2a
	switch role {
	case "client":
		sendKey, recvKey = c2a, a2c
	case "agent":
		sendKey, recvKey = a2c, c2a
	default:
		return nil, fmt.Errorf("secure: unknown role %q", role)
	}
	sendAEAD, err := newGCM(sendKey)
	if err != nil {
		return nil, err
	}
	recvAEAD, err := newGCM(recvKey)
	if err != nil {
		return nil, err
	}
	id := make([]byte, len(sessionID))
	copy(id, sessionID)
	return &Session{id: id, send: direction{aead: sendAEAD}, recv: direction{aead: recvAEAD}}, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("secure: aes: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("secure: gcm: %w", err)
	}
	return gcm, nil
}

// ID returns the session identifier.
func (s *Session) ID() []byte {
	out := make([]byte, len(s.id))
	copy(out, s.id)
	return out
}

// SealFrame encrypts plaintext into a complete encrypted frame.
func (s *Session) SealFrame(typ proto.Type, channel uint32, plaintext []byte) (proto.Frame, error) {
	if err := validatePlaintextLen(len(plaintext)); err != nil {
		return proto.Frame{}, err
	}
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	if s.send.seq == ^uint64(0) {
		return proto.Frame{}, errors.New("secure: send sequence exhausted")
	}
	payloadLen := frameOverhead + len(plaintext)
	h, err := proto.HeaderBytes(proto.Version, typ, proto.FlagEncrypted, channel, payloadLen)
	if err != nil {
		return proto.Frame{}, err
	}
	aad := make([]byte, 0, len(h)+len(s.id))
	aad = append(aad, h[:]...)
	aad = append(aad, s.id...)

	nonce := make([]byte, NonceLen)
	binary.BigEndian.PutUint64(nonce[4:], s.send.seq)
	ct := s.send.aead.Seal(nil, nonce, plaintext, aad)
	payload := make([]byte, 0, frameOverhead+len(plaintext))
	payload = append(payload, nonce...)
	payload = append(payload, ct...)
	s.send.seq++
	return proto.Frame{
		Version: proto.Version,
		Type:    typ,
		Flags:   proto.FlagEncrypted,
		Channel: channel,
		Payload: payload,
	}, nil
}

// OpenFrame authenticates and decrypts an encrypted inner frame. It enforces
// the exact next sequence number: duplicates, reordering and gaps fail closed.
// OpenFrame is not safe for concurrent use; one tunnel reader owns it.
func (s *Session) OpenFrame(f proto.Frame) ([]byte, error) {
	if !f.IsEncrypted() {
		return nil, errors.New("secure: frame is not encrypted")
	}
	if f.Version != proto.Version {
		return nil, fmt.Errorf("secure: frame version %d", f.Version)
	}
	if len(f.Payload) < frameOverhead {
		return nil, errors.New("secure: frame payload too short")
	}
	nonce := f.Payload[:NonceLen]
	if nonce[0] != 0 || nonce[1] != 0 || nonce[2] != 0 || nonce[3] != 0 {
		return nil, errors.New("secure: invalid nonce prefix")
	}
	gotSeq := binary.BigEndian.Uint64(nonce[4:])
	if gotSeq != s.recv.seq {
		return nil, fmt.Errorf("secure: sequence mismatch (got %d want %d)", gotSeq, s.recv.seq)
	}
	h, err := f.Header()
	if err != nil {
		return nil, err
	}
	aad := make([]byte, 0, len(h)+len(s.id))
	aad = append(aad, h[:]...)
	aad = append(aad, s.id...)
	pt, err := s.recv.aead.Open(nil, nonce, f.Payload[NonceLen:], aad)
	if err != nil {
		return nil, errors.New("secure: authentication failed")
	}
	if s.recv.seq == ^uint64(0) {
		return nil, errors.New("secure: receive sequence exhausted")
	}
	s.recv.seq++
	s.recvSeen = true
	return pt, nil
}

func validatePlaintextLen(n int) error {
	if n < 0 || n > proto.MaxFrameLen-frameOverhead {
		return fmt.Errorf("secure: plaintext length %d out of range", n)
	}
	return nil
}
