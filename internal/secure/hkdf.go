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
