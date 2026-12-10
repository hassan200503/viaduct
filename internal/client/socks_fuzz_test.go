package client

import (
	"bufio"
	"bytes"
	"testing"
)

func FuzzSocksRequest(f *testing.F) {
	f.Add([]byte{5, 1, 0, 1, 127, 0, 0, 1, 0, 80})
	f.Add([]byte{5, 1, 0, 3, 11, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm', 1, 187})
	f.Add([]byte{5, 1, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 80})
	f.Add([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 53})
	f.Add([]byte{5, 1, 0, 3, 0, 0, 0})
	f.Add([]byte{4})

	f.Fuzz(func(t *testing.T, data []byte) {
		br := bufio.NewReader(bytes.NewReader(data))
		cmd, host, port, err := socksRequest(br)
		if err != nil {
			return
		}
		if port < 0 || port > 65535 {
			t.Fatalf("accepted invalid port %d", port)
		}
		if host == "" {
			t.Fatalf("accepted empty host for command %d", cmd)
		}
	})
}
