package main

import (
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/hassan200503/viaduct/internal/admin"
	"github.com/hassan200503/viaduct/internal/config"
)

// runAdmin implements local emergency admin operations.
func runAdmin(args []string) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		adminUsage()
		return 2
	}
	switch args[0] {
	case "break-glass":
		fs := flag.NewFlagSet("admin break-glass", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		cfgPath := fs.String("config", "", "path to relay.json with an admin block (required)")
		ttl := fs.Duration("ttl", 15*time.Minute, "lifetime of the one-time token (1m to 1h)")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if *cfgPath == "" {
			fmt.Fprintln(os.Stderr, "viaduct admin break-glass: -config is required")
			return 2
		}
		cfg, err := config.LoadRelay(*cfgPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "viaduct admin break-glass: %v\n", err)
			return 1
		}
		if cfg.Admin == nil || cfg.Admin.BreakGlassFile == "" {
			fmt.Fprintln(os.Stderr, "viaduct admin break-glass: admin.break_glass_file is not configured in relay.json")
			return 1
		}
		token, expires, err := admin.IssueBreakGlass(cfg.Admin.BreakGlassFile, *ttl)
		if err != nil {
			fmt.Fprintf(os.Stderr, "viaduct admin break-glass: %v\n", err)
			return 1
		}
		fmt.Printf("Break-glass token (shown once, expires %s UTC):\n%s\n", expires.UTC().Format(time.RFC3339), token)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "viaduct admin: unknown subcommand %q\n", args[0])
		adminUsage()
		return 2
	}
}

func adminUsage() {
	fmt.Fprint(os.Stderr, `viaduct admin - local emergency admin operations

Usage:
  viaduct admin break-glass -config relay.json [-ttl 15m]
      Write a hashed, one-time owner token for the local admin console.
      The token is printed once. It expires after 1m to 1h.
`)
}
