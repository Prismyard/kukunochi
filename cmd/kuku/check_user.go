package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/prismyard/kukunochi/internal/checkuser"
	"github.com/prismyard/kukunochi/internal/kukupolicy"
)

func runCheckUser(args []string, out, diag io.Writer) int {
	return runCheckUserWithLookup(args, checkuser.DefaultSystemLookup(), out, diag)
}

func runCheckUserWithLookup(args []string, lookup checkuser.SystemLookup, out, diag io.Writer) int {
	if len(args) == 0 {
		return usageRefusal(diag, "check-user requires a subcommand: audit or render-units", "run `kuku help check-user`")
	}
	switch args[0] {
	case "audit":
		return runCheckUserAudit(args[1:], lookup, out, diag)
	case "render-units":
		return runCheckUserRenderUnits(args[1:], out, diag)
	default:
		return usageRefusal(diag, "unknown check-user subcommand: "+args[0], "use `kuku check-user audit` or `kuku check-user render-units`")
	}
}

func runCheckUserAudit(args []string, lookup checkuser.SystemLookup, out, diag io.Writer) int {
	policy := &kukupolicy.CheckUserPolicy{}
	asJSON := false
	seen := map[string]bool{}
	for len(args) != 0 {
		key := args[0]
		args = args[1:]
		if key == "--json" && !asJSON {
			asJSON = true
			continue
		}
		if len(args) == 0 || (key != "--user" && key != "--group" && key != "--home" && key != "--socket" && key != "--setuid-socket" && key != "--setuid-check") || (key != "--setuid-check" && seen[key]) {
			return usageRefusal(diag, "invalid, duplicate or incomplete check-user audit option: "+key, "run `kuku help check-user audit`")
		}
		value := args[0]
		args = args[1:]
		seen[key] = true
		if value == "" {
			return usageRefusal(diag, key+" cannot be empty", "supply a non-empty value for "+key)
		}
		switch key {
		case "--user":
			policy.User = value
		case "--group":
			policy.Group = value
		case "--home":
			policy.Home = value
		case "--socket":
			policy.Socket = value
		case "--setuid-socket":
			policy.SetuidSocket = value
		case "--setuid-check":
			policy.SetuidChecks = append(policy.SetuidChecks, value)
		}
	}
	if policy.User == "" {
		return usageRefusal(diag, "check-user audit requires --user NAME", "pass --user <dedicated-check-user>")
	}
	report := checkuser.AuditAccount(policy, lookup)
	if asJSON {
		if err := json.NewEncoder(out).Encode(report); err != nil {
			return reportWriteFailure(diag, err)
		}
	} else {
		if err := checkuser.WriteAuditText(out, report); err != nil {
			return reportWriteFailure(diag, err)
		}
	}
	if report.Outcome == "PASS" {
		return 0
	}
	return 1
}

func runCheckUserRenderUnits(args []string, out, diag io.Writer) int {
	spec := checkuser.UnitSpec{}
	asJSON := false
	seen := map[string]bool{}
	for len(args) != 0 {
		key := args[0]
		args = args[1:]
		if key == "--json" && !asJSON {
			asJSON = true
			continue
		}
		if len(args) == 0 || (key != "--user" && key != "--group" && key != "--caller-group" && key != "--home" && key != "--runner" && key != "--socket" && key != "--setuid-socket" && key != "--setuid-check" && key != "--memory-max" && key != "--runtime-max") || (key != "--setuid-check" && seen[key]) {
			return usageRefusal(diag, "invalid, duplicate or incomplete check-user render-units option: "+key, "run `kuku help check-user render-units`")
		}
		value := args[0]
		args = args[1:]
		seen[key] = true
		if value == "" {
			return usageRefusal(diag, key+" cannot be empty", "supply a non-empty value for "+key)
		}
		switch key {
		case "--user":
			spec.User = value
		case "--group":
			spec.Group = value
		case "--caller-group":
			spec.CallerGroup = value
		case "--home":
			spec.Home = value
		case "--runner":
			spec.RunnerPath = value
		case "--socket":
			spec.SocketPath = value
		case "--setuid-socket":
			spec.SetuidSocketPath = value
		case "--setuid-check":
			spec.SetuidChecks = append(spec.SetuidChecks, value)
		case "--memory-max":
			spec.MemoryMax = value
		case "--runtime-max":
			spec.RuntimeMaxSec = value
		}
	}
	bundle, err := checkuser.RenderSystemdUnits(spec)
	if err != nil {
		return usageRefusal(diag, err.Error(), "pass valid --user, --caller-group, --home, and --runner paths; see `kuku help check-user render-units`")
	}
	if asJSON {
		if err := json.NewEncoder(out).Encode(bundle); err != nil {
			return reportWriteFailure(diag, err)
		}
		return 0
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# Data-only render; no files were written and no system state was modified.\n")
	if len(bundle.SetuidChecks) == 0 {
		fmt.Fprintf(&b, "# Setuid exceptions: none (all checks NoNewPrivileges=yes, empty CapabilityBoundingSet)\n\n")
	} else {
		fmt.Fprintf(&b, "# Setuid exceptions: %s (isolated in separate scoped setuid unit)\n\n", strings.Join(bundle.SetuidChecks, ", "))
	}
	for _, u := range bundle.Units {
		fmt.Fprintf(&b, "=== %s ===\n%s\n", u.Name, u.Content)
	}
	b.WriteString("=== Install steps (explicit root review required) ===\n")
	for _, line := range bundle.InstallNotes {
		fmt.Fprintf(&b, "  %s\n", line)
	}
	b.WriteString("\n=== Undo steps ===\n")
	for _, line := range bundle.UndoNotes {
		fmt.Fprintf(&b, "  %s\n", line)
	}
	if _, err := io.WriteString(out, b.String()); err != nil {
		return reportWriteFailure(diag, err)
	}
	return 0
}

