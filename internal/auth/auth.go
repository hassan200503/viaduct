// Package auth implements the token challenge-response used after TLS.
package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

const (
	// Context domain-separates Viaduct authentication proofs.
	Context = "viaduct-auth-v1"
	// ChallengeLen is the relay challenge size in bytes.
	ChallengeLen = 32
	// NonceLen is the peer nonce size in bytes.
	NonceLen = 16
	// TokenLen is the decoded token size in bytes.
	TokenLen = 32
)

// NewChallenge returns a fresh cryptographically random relay challenge.
func NewChallenge() ([]byte, error) { return randomBytes(ChallengeLen) }

// NewNonce returns a fresh cryptographically random peer nonce.
func NewNonce() ([]byte, error) { return randomBytes(NonceLen) }

func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("auth: read random bytes: %w", err)
	}
	return b, nil
}

// Proof computes the HMAC proof for a token, role, challenge and nonce.
// The proof is domain-separated and includes the role to prevent cross-role
// reuse of a token.
func Proof(token []byte, role string, challenge, nonce []byte) []byte {
	m := hmac.New(sha256.New, token)
	m.Write([]byte(Context))
	m.Write([]byte{'\n'})
	m.Write([]byte(role))
	m.Write([]byte{'\n'})
	m.Write(challenge)
	m.Write([]byte{'\n'})
	m.Write(nonce)
	return m.Sum(nil)
}

// Verify checks a proof in constant time.
func Verify(token []byte, role string, challenge, nonce, proof []byte) bool {
	if len(token) == 0 || len(proof) == 0 {
		return false
	}
	want := Proof(token, role, challenge, nonce)
	return hmac.Equal(want, proof)
}

// Encode encodes bytes as unpadded base64url, the only secret encoding used in
// configuration and wire messages.
func Encode(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// DecodeEnvelope decodes an unpadded base64url value and enforces an exact
// decoded length. It never includes the value itself in the error.
func DecodeEnvelope(s string, wantLen int) ([]byte, error) {
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, errors.New("auth: malformed base64url value")
	}
	if len(b) != wantLen {
		return nil, fmt.Errorf("auth: decoded length %d, want %d", len(b), wantLen)
	}
	return b, nil
}

// DecodeProof decodes a proof without enforcing a specific length beyond
// SHA-256's output size.
func DecodeProof(s string) ([]byte, error) {
	return DecodeEnvelope(s, sha256.Size)
}
