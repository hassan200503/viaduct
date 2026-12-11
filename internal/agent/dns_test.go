package agent

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

// fakeDNS starts a minimal UDP DNS server that answers every A query with
// 127.0.0.1 and every AAAA query with an empty answer. It backs the test for
// dnsResolver, the mechanism that lets a static agent resolve names on
// Android, where /etc/resolv.conf does not exist.
func fakeDNS(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q := make([]byte, n)
			copy(q, buf[:n])
			if n < 17 {
				continue
			}
			// walk the QNAME labels to the root
			i := 12
			for i < n && q[i] != 0 {
				i += int(q[i]) + 1
			}
			if i+5 > n {
				continue
			}
			qtype := binary.BigEndian.Uint16(q[i+1 : i+3])
			r := append([]byte{}, q[:i+5]...)
			if qtype == 1 { // A
				binary.BigEndian.PutUint16(r[2:4], 0x8180)
				binary.BigEndian.PutUint16(r[6:8], 1)
				ans := []byte{0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1}
				r = append(r, ans...)
			} else { // AAAA and others: authoritative empty answer
				binary.BigEndian.PutUint16(r[2:4], 0x8180)
				binary.BigEndian.PutUint16(r[6:8], 0)
			}
			_, _ = pc.WriteTo(r, addr)
		}
	}()
	return pc.LocalAddr().String()
}

func TestDNSResolverCustomServer(t *testing.T) {
	srv := fakeDNS(t)
	res := dnsResolver(srv)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	addrs, err := res.LookupIPAddr(ctx, "egress.test")
	if err != nil {
		t.Fatalf("LookupIPAddr: %v", err)
	}
	found := false
	for _, a := range addrs {
		if a.IP.Equal(net.IPv4(127, 0, 0, 1)) {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected 127.0.0.1 from fake DNS, got %v", addrs)
	}
}
