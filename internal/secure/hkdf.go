package secure

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"strconv"
	"strings"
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

// DeriveNodeKey derives the epoch-1 end-to-end key for one enrolled node from
// the client's master key. Each node receives only its own derived key, so a
// compromised node cannot derive keys for other nodes or recover the master.
// The derivation is stable for a given master and node ID.
func DeriveNodeKey(master []byte, nodeID string) ([]byte, error) {
	return DeriveNodeKeyEpoch(master, nodeID, 1)
}

// DeriveNodeKeyEpoch derives the end-to-end key for one enrolled node at a
// rotation epoch. Epoch 1 uses the original info string so existing node
// configs keep working. Later epochs add a domain-separated suffix, so
// rotating one node's key never reuses an earlier key.
func DeriveNodeKeyEpoch(master []byte, nodeID string, epoch int) ([]byte, error) {
	if len(master) != KeyLen {
		return nil, ErrBadKeyLength
	}
	if nodeID == "" {
		return nil, errors.New("secure: node id is required")
	}
	if epoch < 1 {
		return nil, errors.New("secure: node key epoch must be >= 1")
	}
	info := "viaduct-node-v1 " + nodeID
	if epoch > 1 {
		info += " e" + strconv.Itoa(epoch)
	}
	return HKDF(master, nodeKeySalt, []byte(info), KeyLen)
}

// NodeKeyID builds the wire key id for a node at a rotation epoch. Epoch 1
// keeps the plain node id for backward compatibility; later epochs append
// "@<epoch>".
func NodeKeyID(nodeID string, epoch int) string {
	if epoch <= 1 {
		return nodeID
	}
	return nodeID + "@" + strconv.Itoa(epoch)
}

// ParseNodeKeyID splits a wire key id into the node id and rotation epoch.
// A plain node id is epoch 1. Unknown or malformed formats are rejected.
func ParseNodeKeyID(keyID string) (nodeID string, epoch int, err error) {
	if keyID == "" {
		return "", 0, errors.New("secure: key id is required")
	}
	if strings.ContainsAny(keyID, " \t\r\n") {
		return "", 0, errors.New("secure: key id is malformed")
	}
	i := strings.LastIndexByte(keyID, '@')
	if i < 0 {
		return keyID, 1, nil
	}
	nodeID = keyID[:i]
	if nodeID == "" || strings.ContainsRune(nodeID, '@') {
		return "", 0, errors.New("secure: key id is malformed")
	}
	epoch, err = strconv.Atoi(keyID[i+1:])
	if err != nil || epoch < 1 {
		return "", 0, errors.New("secure: key id has an invalid epoch")
	}
	return nodeID, epoch, nil
}

// DeriveNodeKeyByID derives the end-to-end key named by a wire key id. The
// id may be a plain node id (epoch 1) or node-id@epoch for a rotated node.
func DeriveNodeKeyByID(master []byte, keyID string) ([]byte, error) {
	nodeID, epoch, err := ParseNodeKeyID(keyID)
	if err != nil {
		return nil, err
	}
	return DeriveNodeKeyEpoch(master, nodeID, epoch)
}
