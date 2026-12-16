//go:build windows

package netif

import (
	"encoding/binary"
	"fmt"
	"net"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	ipUnicastIf   = 31 // IP_UNICAST_IF
	ipv6UnicastIf = 31 // IPV6_UNICAST_IF
)

// control binds the socket to the interface. Loopback destinations are left
// alone: IP_UNICAST_IF does not apply to them and binding can make loopback
// dials fail. Every other destination is bound, including private addresses,
// so packets can never be captured again by the TUN routes.
func (b *Binder) control(network, address string, c syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil // let the dialer report a malformed address
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
		return nil
	}

	v6 := ip.To4() == nil
	switch network {
	case "tcp6", "udp6":
		v6 = true
	case "tcp4", "udp4":
		v6 = false
	}

	var innerErr error
	err = c.Control(func(fd uintptr) {
		if v6 {
			innerErr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, ipv6UnicastIf, b.index)
			return
		}
		// IPv4 wants the interface index in network byte order.
		var raw [4]byte
		binary.BigEndian.PutUint32(raw[:], uint32(b.index))
		index := *(*uint32)(unsafe.Pointer(&raw[0]))
		innerErr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, ipUnicastIf, int(index))
	})
	if innerErr != nil {
		return fmt.Errorf("bind socket to %s: %w", b.name, innerErr)
	}
	return err
}
