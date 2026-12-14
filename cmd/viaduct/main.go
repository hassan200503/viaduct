// Command viaduct is the single binary for the relay, agent, client and setup
// wizard.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/hassan200503/viaduct/internal/agent"
	"github.com/hassan200503/viaduct/internal/client"
	"github.com/hassan200503/viaduct/internal/config"
	"github.com/hassan200503/viaduct/internal/logging"
	"github.com/hassan200503/viaduct/internal/relay"
	"github.com/hassan200503/viaduct/internal/version"
	"github.com/hassan200503/viaduct/internal/wizard"
)

func main() {
	os.Exit(run(normalizeArgs(os.Args[1:], os.Args[0])))
}

// knownCommands is the set of first tokens run() dispatches on.
var knownCommands = map[string]bool{
	"relay": true, "agent": true, "client": true, "init": true,
	"node-init": true, "enroll": true, "version": true, "argv": true,
	"help": true, "-version": true, "--version": true, "-h": true, "--help": true,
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
	case "init":
		return runInit(args[1:])
	case "node-init":
		return runNodeInit(args[1:])
	case "enroll":
		return runEnroll(args[1:])
	case "version", "-version", "--version":
		return runVersion(args[1:])
	case "argv":
		return runArgv(args[1:])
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
	fmt.Fprint(os.Stderr, `viaduct — a private span across the campus network

Usage:
  viaduct relay    -config relay.json
  viaduct agent    -config agent.json
  viaduct client   -config client.json
  viaduct init     --relay-host HOST [--relay-ip IP ...] [--out DIR]
  viaduct node-init -config node.json -dir DIR   (install scripts; writes agent config)
  viaduct enroll   -config relay.json [-n 3] [-list] [-revoke ID]
  viaduct version  [-json]

Roles:
  relay     rendezvous that pairs one active agent and one client; with the
            optional "enroll" section it also serves the Node Wizard and
            queues additional nodes with automatic failover
  agent     campus device that opens outbound TCP connections
  client    home device with SOCKS5 proxy and dashboard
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
	fs.StringVar(&opts.DashboardListen, "dashboard-listen", "127.0.0.1:8787", "client dashboard listen address")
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

func signalContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }

func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}
