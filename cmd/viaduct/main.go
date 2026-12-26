// Command viaduct is the single binary for the relay, agent, client and setup
// wizard.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/hassan200503/viaduct/internal/agent"
	"github.com/hassan200503/viaduct/internal/androiddns"
	"github.com/hassan200503/viaduct/internal/client"
	"github.com/hassan200503/viaduct/internal/config"
	"github.com/hassan200503/viaduct/internal/logging"
	"github.com/hassan200503/viaduct/internal/relay"
	"github.com/hassan200503/viaduct/internal/tunmode"
	"github.com/hassan200503/viaduct/internal/version"
	"github.com/hassan200503/viaduct/internal/wizard"
)

func main() {
	if src := androiddns.Install(); src != "" {
		fmt.Fprintf(os.Stderr, "viaduct: android resolver: %s\n", src)
	}
	os.Exit(run(normalizeArgs(os.Args[1:], os.Args[0])))
}

// knownCommands is the set of first tokens run() dispatches on.
var knownCommands = map[string]bool{
	"relay": true, "agent": true, "client": true, "tun": true, "init": true,
	"node-init": true, "enroll": true, "ca": true, "audit": true, "admin": true, "version": true, "argv": true,
	"dns": true, "help": true, "-version": true, "--version": true,
	"-h": true, "--help": true,
}

// normalizeArgs compensates for exec layers that insert a token ahead of the
// real command line. Some Android devices hand a freshly downloaded binary an
// argv of [argv0, binaryPath, realArgs...] — the exec chain duplicates the
// program path into the first argument slot, so "viaduct version" arrives as
// if the user had typed the binary path as the subcommand. When the first
// token is not a known command, looks like a path, and the second token is a
// known command, the inserted token is dropped. On healthy systems the first
// token is always a command (or absent), so this is a no-op there; a typo
// like "viaduct agnet client" is still rejected because "agnet" is not a
// path.
func normalizeArgs(args []string, self string) []string {
	if len(args) >= 2 && !knownCommands[args[0]] && knownCommands[args[1]] &&
		(strings.ContainsAny(args[0], "/\\") || args[0] == self) {
		return args[1:]
	}
	return args
}

func run(args []string) int {
	if len(args) == 0 {
		usage()
		return 2
	}
	switch args[0] {
	case "relay":
		return runRelay(args[1:])
	case "agent":
		return runAgent(args[1:])
	case "client":
		return runClient(args[1:])
	case "tun":
		return runTun(args[1:])
	case "init":
		return runInit(args[1:])
	case "node-init":
		return runNodeInit(args[1:])
	case "enroll":
		return runEnroll(args[1:])
	case "ca":
		return runCA(args[1:])
	case "audit":
		return runAudit(args[1:])
	case "admin":
		return runAdmin(args[1:])
	case "version", "-version", "--version":
		return runVersion(args[1:])
	case "argv":
		return runArgv(args[1:])
	case "dns":
		return runDNS(args[1:])
	case "help", "-h", "--help":
		usage()
		return 0
	default:
		fmt.Fprintf(os.Stderr, "viaduct: unknown command %q\n", args[0])
		usage()
		return 2
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `viaduct — self-hosted zero-trust access and egress tunnel

Usage:
  viaduct relay    -config relay.json
  viaduct agent    -config agent.json
  viaduct client   -config client.json
  viaduct tun      -config tun.json            (Windows, elevated)
  viaduct init     --relay-host HOST [--relay-ip IP ...] [--out DIR]
  viaduct node-init -config node.json -dir DIR   (install scripts; writes agent config)
  viaduct enroll   -config relay.json [-n 3] [-list] [-revoke ID] [-rotate-node ID]
  viaduct ca       root | intermediate | leaf   (offline root and relay CA)
  viaduct audit    verify FILE                 (check the hash-chained audit log)
  viaduct admin    break-glass -config relay.json   (one-time local owner token)
  viaduct version  [-json]
  viaduct dns      [-json] HOST...

Roles:
  relay     rendezvous that pairs one active agent and one client; with the
            optional "enroll" section it also serves the Node Wizard and
            queues additional nodes with automatic failover
  agent     egress device that opens outbound TCP connections
  client    device with SOCKS5 proxy and dashboard
  tun       Windows TUN front end: UDP through the client, direct TCP
  init      generate the private CA, certificates, tokens and role configs
  enroll    mint single-use wizard links for additional nodes

Run "viaduct init -h" or "viaduct enroll -h" for flags.
`)
}

func runRelay(args []string) int {
	fs := flag.NewFlagSet("relay", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	cfgPath := fs.String("config", "", "path to relay.json")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *cfgPath == "" {
		fmt.Fprintln(os.Stderr, "viaduct relay: -config is required")
		return 2
	}
	cfg, err := config.LoadRelay(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "viaduct relay: %v\n", err)
		return 1
	}
	logger := logging.New(cfg.LogLevel, os.Stderr).With("service", "relay")
	srv, err := relay.New(cfg, logger)
	if err != nil {
		logger.Error("startup failed", "err", err)
		return 1
	}
	ctx, stop := signalContext()
	defer stop()
	if err := srv.Run(ctx); err != nil {
		logger.Error("relay exited", "err", err)
		return 1
	}
	return 0
}

func runAgent(args []string) int {
	fs := flag.NewFlagSet("agent", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	cfgPath := fs.String("config", "", "path to agent.json")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *cfgPath == "" {
		fmt.Fprintln(os.Stderr, "viaduct agent: -config is required")
		return 2
	}
	cfg, err := config.LoadAgent(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "viaduct agent: %v\n", err)
		return 1
	}
	logger := logging.New(cfg.LogLevel, os.Stderr).With("service", "agent")
	a, err := agent.New(cfg, logger)
	if err != nil {
		logger.Error("startup failed", "err", err)
		return 1
	}
	ctx, stop := signalContext()
	defer stop()
	if err := a.Run(ctx); err != nil {
		logger.Error("agent exited", "err", err)
		return 1
	}
	return 0
}

func runClient(args []string) int {
	fs := flag.NewFlagSet("client", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	cfgPath := fs.String("config", "", "path to client.json")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *cfgPath == "" {
		fmt.Fprintln(os.Stderr, "viaduct client: -config is required")
		return 2
	}
	cfg, err := config.LoadClient(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "viaduct client: %v\n", err)
		return 1
	}
	logger := logging.New(cfg.LogLevel, os.Stderr).With("service", "client")
	c, err := client.New(cfg, logger)
	if err != nil {
		logger.Error("startup failed", "err", err)
		return 1
	}
	ctx, stop := signalContext()
	defer stop()
	if err := c.Run(ctx); err != nil {
		logger.Error("client exited", "err", err)
		return 1
	}
	return 0
}

func runTun(args []string) int {
	fs := flag.NewFlagSet("tun", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	cfgPath := fs.String("config", "", "path to tun.json")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *cfgPath == "" {
		fmt.Fprintln(os.Stderr, "viaduct tun: -config is required")
		return 2
	}
	cfg, err := config.LoadTun(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "viaduct tun: %v\n", err)
		return 1
	}
	logger := logging.New(cfg.LogLevel, os.Stderr).With("service", "tun")
	ctx, stop := signalContext()
	defer stop()
	if err := tunmode.Run(ctx, cfg, logger); err != nil {
		logger.Error("tun exited", "err", err)
		return 1
	}
	return 0
}

func runInit(args []string) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	opts := wizard.Options{}
	var relayIPs stringList
	fs.StringVar(&opts.Out, "out", "secrets", "output directory for generated material")
	fs.StringVar(&opts.RelayHost, "relay-host", "", "relay DNS name or IP address (required, placed in the certificate)")
	fs.Var(&relayIPs, "relay-ip", "additional relay IP address for the certificate (repeatable)")
	fs.StringVar(&opts.RelayAddr, "relay-addr", "", "host:port the agent and client dial (default HOST:7443)")
	fs.StringVar(&opts.RelayListen, "relay-listen", "0.0.0.0:7443", "relay mTLS listen address")
	fs.StringVar(&opts.RelayHealthListen, "relay-health-listen", "127.0.0.1:8081", "relay health/status listen address")
	fs.StringVar(&opts.SocksListen, "socks-listen", "127.0.0.1:1080", "client SOCKS5 listen address")
	fs.StringVar(&opts.HTTPProxyListen, "http-proxy-listen", "", "optional client HTTP proxy listen address (empty disables)")
	fs.StringVar(&opts.DashboardListen, "dashboard-listen", "127.0.0.1:8787", "client dashboard listen address")
	fs.BoolVar(&opts.SystemProxy, "system-proxy", false, "automatically set the Windows per-user system proxy to the client HTTP proxy")
	fs.StringVar(&opts.AgentStatsListen, "agent-stats-listen", "127.0.0.1:8082", "agent stats listen address")
	fs.BoolVar(&opts.Force, "force", false, "overwrite an existing non-empty output directory")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if opts.RelayHost == "" {
		fmt.Fprintln(os.Stderr, "viaduct init: --relay-host is required")
		fs.Usage()
		return 2
	}
	opts.RelayIPs = relayIPs
	if err := wizard.Run(opts); err != nil {
		fmt.Fprintf(os.Stderr, "viaduct init: %v\n", err)
		return 1
	}
	return 0
}

func runVersion(args []string) int {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	asJSON := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *asJSON {
		fmt.Printf("{\"version\":%q,\"commit\":%q,\"build_date\":%q}\n",
			version.Version, version.Commit, version.BuildDate)
		return 0
	}
	fmt.Printf("viaduct %s (commit %s, built %s)\n", version.Version, version.Commit, version.BuildDate)
	return 0
}

// runArgv prints the process argv as JSON. It is a Node Wizard diagnostic:
// some Android exec layers insert the binary path into the argument list, and
// this command lets the install script report exactly what the device
// delivered before anything depends on argument parsing.
func runArgv(_ []string) int {
	b, err := json.Marshal(map[string]any{"argv": os.Args, "pid": os.Getpid()})
	if err != nil {
		fmt.Fprintf(os.Stderr, "viaduct: argv encode failed: %v\n", err)
		return 2
	}
	fmt.Println(string(b))
	return 0
}

// lookupHost is net.DefaultResolver.LookupHost, indirected so tests can
// substitute a resolver.
var lookupHost = func(ctx context.Context, host string) ([]string, error) {
	return net.DefaultResolver.LookupHost(ctx, host)
}

type dnsResult struct {
	Host  string   `json:"host"`
	Addrs []string `json:"addrs,omitempty"`
	Error string   `json:"error,omitempty"`
}

type dnsReport struct {
	Resolver string      `json:"resolver"`
	Results  []dnsResult `json:"results"`
}

// runDNS resolves each host with the process resolver and prints the
// addresses. It is the Node Wizard's preflight for devices whose
// resolver needs help: the bundled binary installs the Android
// dnsproxyd resolver at startup, and this command proves it works
// before the installer depends on zrok2.
func runDNS(args []string) int {
	fs := flag.NewFlagSet("dns", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	asJSON := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	hosts := fs.Args()
	if len(hosts) == 0 {
		fmt.Fprintln(os.Stderr, "viaduct dns: at least one host is required")
		return 2
	}
	resolver := androiddns.Source()
	if resolver == "" {
		resolver = "system"
	}
	if !*asJSON {
		fmt.Printf("resolver: %s\n", resolver)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	report := dnsReport{Resolver: resolver}
	rc := 0
	for _, host := range hosts {
		addrs, err := lookupHost(ctx, host)
		res := dnsResult{Host: host}
		if err != nil {
			res.Error = err.Error()
			rc = 1
		} else {
			sort.Strings(addrs)
			res.Addrs = addrs
		}
		report.Results = append(report.Results, res)
		if !*asJSON {
			if err != nil {
				fmt.Printf("%s: %v\n", host, err)
			} else {
				fmt.Printf("%s: %s\n", host, strings.Join(addrs, " "))
			}
		}
	}
	if *asJSON {
		b, err := json.Marshal(report)
		if err != nil {
			fmt.Fprintf(os.Stderr, "viaduct dns: encode failed: %v\n", err)
			return 2
		}
		fmt.Println(string(b))
	}
	return rc
}

func signalContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }

func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}
