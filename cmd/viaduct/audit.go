package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/hassan200503/viaduct/internal/audit"
)

// runAudit implements offline verification of the hash-chained audit log.
func runAudit(args []string) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		auditUsage()
		return 2
	}
	switch args[0] {
	case "verify":
		fs := flag.NewFlagSet("audit verify", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		asJSON := fs.Bool("json", false, "print the result as JSON")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if fs.NArg() != 1 {
			fmt.Fprintln(os.Stderr, "viaduct audit verify: exactly one log file is required")
			return 2
		}
		path := fs.Arg(0)
		rep, err := audit.Verify(path)
		if err != nil {
			if *asJSON {
				_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"ok": false, "file": path, "error": err.Error()})
			} else {
				fmt.Fprintf(os.Stderr, "audit verify FAILED: %v\n", err)
			}
			return 1
		}
		if *asJSON {
			_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
				"ok": true, "file": path, "entries": rep.Entries,
				"legacy_entries": rep.Legacy, "head": rep.Head,
			})
		} else {
			fmt.Printf("audit verify OK: %s\nentries: %d (legacy unchained prefix: %d)\nhead: %s\n",
				path, rep.Entries, rep.Legacy, rep.Head)
		}
		return 0
	default:
		fmt.Fprintf(os.Stderr, "viaduct audit: unknown subcommand %q\n", args[0])
		auditUsage()
		return 2
	}
}

func auditUsage() {
	fmt.Fprint(os.Stderr, `viaduct audit — offline tools for the hash-chained audit log

Usage:
  viaduct audit verify [-json] FILE   check a JSONL audit file for edits, gaps or reordering
`)
}
