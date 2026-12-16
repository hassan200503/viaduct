//go:build !windows

package netif

import "syscall"

// control is a no-op outside Windows; TUN mode is currently Windows-only and
// the binder is only set on hosts that run it.
func (b *Binder) control(network, address string, c syscall.RawConn) error {
	return nil
}
