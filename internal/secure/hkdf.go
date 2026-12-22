package secure

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
)

const hashLen = sha256.Size

// HKDF derives n bytes from secret using HKDF-SHA256 (RFC 5869).
func HKDF(secret, salt, info []byte, n int) ([]byte, error) {
	if n < 1 || n > 255*hashLen {
		return nil, fmt.Errorf("secure: invalid HKDF output length %d", n)
	}
	if len(salt) == 0 {
		salt = make([]byte, hashLen)
	}
	extract := hmac.New(sha256.New, salt)
	extract.Write(secret)
	prk := extract.Sum(nil)

	out := make([]byte, 0, n)
	var prev []byte
	for counter := byte(1); len(out) < n; counter++ {
		expand := hmac.New(sha256.New, prk)
		expand.Write(prev)
		expand.Write(info)
		expand.Write([]byte{counter})
		prev = expand.Sum(nil)
		out = append(out, prev...)
	}
	return out[:n], nil
}

// ErrBadKeyLength reports a key that is not 32 bytes.
var ErrBadKeyLength = errors.New("secure: key must be 32 bytes")

// nodeKeySalt domain-separates per-node keys from the session layer.
var nodeKeySalt = []byte("viaduct-node-key-v1")

// DeriveNodeKey derives the end-to-end key for one enrolled node from the
// client's master key. Each node receives only its own derived key, so a
// compromised node cannot derive keys for other nodes or recover the master.
// The derivation is stable for a given master and node ID.
func DeriveNodeKey(master []byte, nodeID string) ([]byte, error) {
	if len(master) != KeyLen {
		return nil, ErrBadKeyLength
	}
	if nodeID == "" {
		return nil, errors.New("secure: node id is required")
	}
	return HKDF(master, nodeKeySalt, []byte("viaduct-node-v1 "+nodeID), KeyLen)
}
