//go:build windows

// Package tunmode runs the optional Windows TUN front end. It captures the
// IPv4 default routes, forwards UDP through the paired Viaduct client, and
// dials TCP directly out of the physical adapter by default.
package tunmode

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os/exec"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/xjasonlyu/tun2socks/v2/core"
	t2tun "github.com/xjasonlyu/tun2socks/v2/core/device/tun"
	t2log "github.com/xjasonlyu/tun2socks/v2/log"
	"github.com/xjasonlyu/tun2socks/v2/metadata"
	t2proxy "github.com/xjasonlyu/tun2socks/v2/proxy"
	t2socks5 "github.com/xjasonlyu/tun2socks/v2/proxy/socks5"
	"github.com/xjasonlyu/tun2socks/v2/tunnel"
	"golang.org/x/sys/windows"
	wgtun "golang.zx2c4.com/wireguard/tun"

	"github.com/hassan200503/viaduct/internal/config"
	"github.com/hassan200503/viaduct/internal/netif"
)

const (
	wintunPool = "Viaduct"

	// The /1 pair overrides the physical default route without replacing it,
	// so removing the routes restores normal networking immediately.
	routeLow  = "0.0.0.0/1"
	routeHigh = "128.0.0.0/1"

	proxyProbeTimeout = 3 * time.Second
	netshTimeout      = 10 * time.Second
)

var splitRoutes = []string{routeLow, routeHigh}

// Run starts the TUN front end and blocks until ctx is canceled. It must run
// elevated; the adapter configuration and routes are removed on return.
func Run(ctx context.Context, cfg *config.TunConfig, logger *slog.Logger) error {
	if logger == nil {
		logger = slog.Default()
	}
	if err := requireAdmin(); err != nil {
		return err
	}

	proxyURL, err := url.Parse(cfg.Proxy)
	if err != nil {
		return fmt.Errorf("tun: proxy: %w", err)
	}
	proxyAddr := proxyURL.Host
	var proxyUser, proxyPass string
	if proxyURL.User != nil {
		proxyUser = proxyURL.User.Username()
		proxyPass, _ = proxyURL.User.Password()
	}
	if err := checkProxy(proxyAddr); err != nil {
		return err
	}

	// Remove split routes left behind by a crashed run before asking Windows
	// which adapter routes the internet; otherwise the stale TUN could be
	// detected as the physical interface.
	for _, prefix := range splitRoutes {
		deleteRoute(cfg.Name, prefix)
	}

	var binder *netif.Binder
	if cfg.SplitTCPEnabled() {
		binder, err = physicalBinder(cfg.PhysicalInterface, cfg.Name)
		if err != nil {
			return err
		}
		logger.Info("tun: direct TCP pinned", "interface", binder.Name())
	}

	t2log.SetLogger(t2log.Must(t2log.NewLeveled(t2log.WarnLevel)))

	t2proxyDialer, err := t2socks5.New(proxyAddr, proxyUser, proxyPass)
	if err != nil {
		return fmt.Errorf("tun: proxy: %w", err)
	}
	split := &splitDialer{tcp: binder, udp: t2proxyDialer}
	tunnel.T().SetProxy(split)
	tunnel.T().SetUDPTimeout(cfg.UDPTimeout())

	wgtun.WintunTunnelType = wintunPool
	dev, err := t2tun.Open(cfg.Name, uint32(cfg.MTU))
	if err != nil {
		return fmt.Errorf("tun: create %q: %w (wintun.dll must be next to viaduct.exe)", cfg.Name, err)
	}
	name := dev.Name()

	// Wintun can return an existing adapter under a suffixed name. Compare by
	// index too so TCP can never be pinned to the tunnel adapter itself.
	if binder != nil {
		if tunIface, err := net.InterfaceByName(name); err == nil && tunIface.Index == binder.Index() {
			dev.Close()
			return fmt.Errorf("tun: physical interface is the TUN adapter %q; set physical_interface to the real adapter", name)
		}
	}

	// Defers run LIFO: the device/route cleanup below runs first, closing dev
	// so stack.Wait() can finish. Waiting before dev.Close() deadlocks on the
	// TUN reader, which blocks until the device is closed.
	var stopStack func()
	defer func() {
		if stopStack != nil {
			stopStack()
		}
	}()

	routesAdded := false
	defer func() {
		if routesAdded {
			for _, prefix := range splitRoutes {
				deleteRoute(name, prefix)
			}
		}
		resetDNS(name)
		resetAddress(name)
		dev.Close()
	}()

	if err := setAddress(name, cfg.Address); err != nil {
		return err
	}
	if err := setDNS(name, cfg.DNS); err != nil {
		return err
	}

	stk, err := core.CreateStack(&core.Config{
		LinkEndpoint:     dev,
		TransportHandler: tunnel.T(),
	})
	if err != nil {
		return fmt.Errorf("tun: create stack: %w", err)
	}
	stopStack = func() {
		stk.Close()
		stk.Wait()
	}

	for _, prefix := range splitRoutes {
		if err := addRoute(name, prefix); err != nil {
			return err
		}
		routesAdded = true
	}

	logger.Info("tun active",
		"device", name,
		"address", cfg.Address,
		"mtu", cfg.MTU,
		"proxy", cfg.Proxy,
		"split_tcp", cfg.SplitTCPEnabled(),
		"udp_timeout", cfg.UDPTimeout())
	<-ctx.Done()
	logger.Info("tun stopping")
	return nil
}

// splitDialer sends UDP through the Viaduct client while TCP takes the
// physical adapter (when a binder is present). Keeping relay and zrok TCP off
// the tunnel avoids routing the front end's own traffic through itself.
type splitDialer struct {
	tcp *netif.Binder
	udp t2proxy.Proxy
}

func (d *splitDialer) DialContext(ctx context.Context, m *metadata.Metadata) (net.Conn, error) {
	if d.tcp == nil {
		return d.udp.DialContext(ctx, m)
	}
	dd := &net.Dialer{KeepAlive: 15 * time.Second}
	d.tcp.Apply(dd)
	return dd.DialContext(ctx, "tcp", m.DestinationAddress())
}

func (d *splitDialer) DialUDP(m *metadata.Metadata) (net.PacketConn, error) {
	return d.udp.DialUDP(m)
}

func requireAdmin() error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("tun: administrator rights are required; start an elevated terminal")
	}
	return nil
}

func checkProxy(addr string) error {
	c, err := net.DialTimeout("tcp", addr, proxyProbeTimeout)
	if err != nil {
		return fmt.Errorf("tun: client SOCKS %s is unreachable: %w (start the client first)", addr, err)
	}
	_ = c.Close()
	return nil
}

func physicalBinder(name, tunName string) (*netif.Binder, error) {
	if name == "" {
		index, err := bestInterfaceIndex()
		if err != nil {
			return nil, fmt.Errorf("tun: cannot detect the physical interface: %w (set physical_interface)", err)
		}
		iface, err := net.InterfaceByIndex(index)
		if err != nil {
			return nil, fmt.Errorf("tun: physical interface index %d: %w", index, err)
		}
		name = iface.Name
	}
	if strings.EqualFold(name, tunName) {
		return nil, fmt.Errorf("tun: physical_interface %q is the TUN adapter; set the real adapter name", name)
	}
	binder, err := netif.New(name)
	if err != nil {
		return nil, fmt.Errorf("tun: physical_interface: %w", err)
	}
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, fmt.Errorf("tun: physical_interface: %w", err)
	}
	if iface.Flags&net.FlagUp == 0 {
		return nil, fmt.Errorf("tun: physical_interface %q is down", name)
	}
	return binder, nil
}

var (
	iphlpapi             = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetBestInterface = iphlpapi.NewProc("GetBestInterface")
)

// bestInterfaceIndex asks Windows which adapter routes 1.1.1.1. It must be
// called before the TUN routes exist.
func bestInterfaceIndex() (int, error) {
	const dest = 0x01010101 // 1.1.1.1; byte order is symmetric
	var index uint32
	r, _, _ := procGetBestInterface.Call(uintptr(dest), uintptr(unsafe.Pointer(&index)))
	if r != 0 {
		return 0, fmt.Errorf("GetBestInterface: %w", syscall.Errno(r))
	}
	return int(index), nil
}

func setAddress(name, cidr string) error {
	ip, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return fmt.Errorf("tun: address %q: %w", cidr, err)
	}
	mask := net.IP(ipnet.Mask).String()
	if err := runNetsh("interface", "ipv4", "set", "address",
		"name="+name, "source=static", "address="+ip.String(), "mask="+mask, "store=active"); err != nil {
		return fmt.Errorf("tun: set address: %w", err)
	}
	return nil
}

func resetAddress(name string) {
	_ = runNetsh("interface", "ipv4", "set", "address",
		"name="+name, "source=dhcp", "store=active")
}

func setDNS(name string, servers []string) error {
	if err := runNetsh("interface", "ipv4", "set", "dnsservers",
		"name="+name, "source=static", "address="+servers[0], "register=primary", "validate=no"); err != nil {
		return fmt.Errorf("tun: set dns: %w", err)
	}
	for i, server := range servers[1:] {
		if err := runNetsh("interface", "ipv4", "add", "dnsservers",
			"name="+name, "address="+server, fmt.Sprintf("index=%d", i+2), "validate=no"); err != nil {
			return fmt.Errorf("tun: add dns: %w", err)
		}
	}
	return nil
}

func resetDNS(name string) {
	_ = runNetsh("interface", "ipv4", "set", "dnsservers", "name="+name, "source=dhcp")
}

func addRoute(name, prefix string) error {
	// A stale route from a crashed run would make add fail; deleting the same
	// prefix on our adapter first is harmless when it does not exist.
	deleteRoute(name, prefix)
	if err := runNetsh("interface", "ipv4", "add", "route",
		prefix, name, "metric=1", "store=active"); err != nil {
		return fmt.Errorf("tun: add route %s: %w", prefix, err)
	}
	return nil
}

func deleteRoute(name, prefix string) {
	_ = runNetsh("interface", "ipv4", "delete", "route",
		prefix, name, "store=active")
}

func runNetsh(args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), netshTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "netsh", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			return fmt.Errorf("netsh %s: %w", strings.Join(args, " "), err)
		}
		return fmt.Errorf("netsh %s: %w: %s", strings.Join(args, " "), err, msg)
	}
	return nil
}
