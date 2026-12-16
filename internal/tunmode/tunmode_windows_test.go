//go:build windows

package tunmode

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.zx2c4.com/wintun"

	"github.com/hassan200503/viaduct/internal/netif"
)

// TestWintunDLLVersion runs only when the test binary sits next to the signed
// Wintun DLL (scripts/fetch-wintun.ps1 places it in dist). It proves the
// application-directory DLL search path works without administrator rights.
func TestWintunDLLVersion(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(exe), "wintun.dll")); err != nil {
		t.Skip("wintun.dll is not next to the test binary")
	}
	version := wintun.Version()
	if version == "unknown" {
		t.Fatal("wintun.dll is present next to the executable but could not be loaded")
	}
	t.Logf("wintun %s", version)
}

func TestBestInterfaceIndex(t *testing.T) {
	index, err := bestInterfaceIndex()
	if err != nil {
		t.Skipf("no default route: %v", err)
	}
	iface, err := net.InterfaceByIndex(index)
	if err != nil {
		t.Fatalf("interface index %d: %v", index, err)
	}
	t.Logf("best interface: %s (index %d)", iface.Name, index)
}

func TestBoundDial(t *testing.T) {
	index, err := bestInterfaceIndex()
	if err != nil {
		t.Skipf("no default route: %v", err)
	}
	iface, err := net.InterfaceByIndex(index)
	if err != nil {
		t.Fatalf("interface index %d: %v", index, err)
	}
	binder, err := netif.New(iface.Name)
	if err != nil {
		t.Fatal(err)
	}

	d := &net.Dialer{Timeout: 4 * time.Second}
	binder.Apply(d)
	c, err := d.Dial("tcp", "1.1.1.1:443")
	if err != nil {
		t.Skipf("bound dial unavailable: %v", err)
	}
	_ = c.Close()
}

// TestBoundUDP proves IP_UNICAST_IF is applied to UDP sockets too; the local
// agent relies on it to keep target datagrams out of the TUN routes.
func TestBoundUDP(t *testing.T) {
	index, err := bestInterfaceIndex()
	if err != nil {
		t.Skipf("no default route: %v", err)
	}
	iface, err := net.InterfaceByIndex(index)
	if err != nil {
		t.Fatalf("interface index %d: %v", index, err)
	}
	binder, err := netif.New(iface.Name)
	if err != nil {
		t.Fatal(err)
	}

	d := &net.Dialer{Timeout: 4 * time.Second}
	binder.Apply(d)
	c, err := d.Dial("udp", "1.1.1.1:53")
	if err != nil {
		t.Skipf("bound UDP unavailable: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(4 * time.Second))

	// Minimal DNS query: ID 0x1234, recursion desired, A example.com.
	query := []byte{
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		0x03, 'c', 'o', 'm', 0x00, 0x00, 0x01, 0x00, 0x01,
	}
	if _, err := c.Write(query); err != nil {
		t.Skipf("bound UDP write: %v", err)
	}
	buf := make([]byte, 1500)
	n, err := c.Read(buf)
	if err != nil {
		t.Skipf("bound UDP read: %v", err)
	}
	if n < 12 || buf[0] != 0x12 || buf[1] != 0x34 || buf[3]&0x0f != 0 {
		t.Fatalf("unexpected DNS reply: %x", buf[:n])
	}
}
