// Package netif pins outbound sockets to a named network interface.
//
// A TUN device captures the default routes, so a process that shares the
// machine with the TUN (the local agent, or the TUN's own direct path) must
// bind its outbound sockets to the physical adapter; otherwise packets are
// routed back into the TUN and forwarded a second time, which for UDP is an
// endless loop through the tunnel.
package netif

import (
	"fmt"
	"net"
	"syscall"
)

// Binder pins new sockets to one interface.
type Binder struct {
	name  string
	index int
}

// New resolves an interface name. The interface must exist; being down is
// tolerated here and reported by the caller when it matters.
func New(name string) (*Binder, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, fmt.Errorf("interface %q: %w", name, err)
	}
	return &Binder{name: iface.Name, index: iface.Index}, nil
}

// Name returns the resolved interface name.
func (b *Binder) Name() string {
	if b == nil {
		return ""
	}
	return b.name
}

// Index returns the resolved interface index.
func (b *Binder) Index() int {
	if b == nil {
		return 0
	}
	return b.index
}

// Apply installs the binding control on d. d must be a fresh dialer. A nil
// binder or dialer is a no-op, so callers can use an optional binder without
// branch.
func (b *Binder) Apply(d *net.Dialer) {
	if b == nil || d == nil {
		return
	}
	prev := d.Control
	d.Control = func(network, address string, c syscall.RawConn) error {
		if prev != nil {
			if err := prev(network, address, c); err != nil {
				return err
			}
		}
		return b.control(network, address, c)
	}
}

// Dialer returns a dialer that binds to the interface.
func (b *Binder) Dialer() *net.Dialer {
	d := &net.Dialer{}
	b.Apply(d)
	return d
}
