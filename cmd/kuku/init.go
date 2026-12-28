package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/prismyard/kukunochi/internal/kukupolicy"
	"github.com/prismyard/kukunochi/internal/kukusetup"
	"github.com/prismyard/kukunochi/internal/linepolicy"
)

func runInit(ctx context.Context, args []string, out, diag io.Writer) int {
	return runInitInput(ctx, args, os.Stdin, initTerminal(os.Stdin), out, diag)
}

func runInitInput(ctx context.Context, args []string, input io.Reader, terminal bool, out, diag io.Writer) int {
	request := kukusetup.Request{JJGuards: true}
	var command string
	seen := map[string]bool{}
	asJSON := false
	allowBoughsHeld := false
	for len(args) != 0 {
		key := args[0]
		args = args[1:]
		if key == "--json" && !asJSON {
			asJSON = true
			continue
		}
		if key == "--allow-boughs-held" && !allowBoughsHeld {
			allowBoughsHeld = true
			continue
		}
		if (key == "--green-reuse" || key == "--no-green-reuse") && !seen["--green-reuse"] {
			seen["--green-reuse"] = true
			request.GreenReuse = key == "--green-reuse"
			continue
		}
		if (key == "--jj-guards" || key == "--no-jj-guards") && !seen["--jj-guards"] {
			seen["--jj-guards"] = true
			request.JJGuards = key == "--jj-guards"
			continue
		}
		if len(args) == 0 || key != "--repo" && key != "--home" && key != "--line" && key != "--jj" && key != "--git" && key != "--check" && key != "--check-tool" && key != "--check-arg" && key != "--direct-mode" && key != "--isolation" && key != "--check-user" || key != "--check-arg" && seen[key] {
			return usageRefusal(diag, "invalid, duplicate or incomplete init option: "+key, "run kuku --help and supply explicit repository, home, JJ and check tool")
		}
		value := args[0]
		args = args[1:]
		seen[key] = true
		if value == "" && key != "--check-arg" {
			return usageRefusal(diag, key+" cannot be empty", "supply a value or omit the setting to discover it")
		}
		switch key {
		case "--check":
			command = value
		case "--repo":
			request.Repository = value
		case "--home":
			request.Home = value
		case "--line":
			if err := (linepolicy.Lines{Primary: value, BoughPrefix: "bough/"}).Validate(); err != nil {
				return usageRefusal(diag, "invalid --line "+value+": "+err.Error(), "pass a valid primary bookmark name such as main, master, or trunk (not under bough/)")
			}
			request.PrimaryLine = value
		case "--jj":
			request.JJ = value
		case "--git":
			request.Git = value
		case "--check-tool":
			request.CheckTool = value
		case "--check-arg":
			request.CheckArgs = append(request.CheckArgs, value)
		case "--direct-mode":
			if value != "routed" && value != "shim" {
				return usageRefusal(diag, "--direct-mode must be routed or shim", "pass --direct-mode routed or --direct-mode shim")
			}
			request.DirectMode = value
		case "--isolation":
			iso := &kukupolicy.CheckIsolationPolicy{Mode: value}
			if err := iso.Validate(true); err != nil {
				return usageRefusal(diag, err.Error(), "pass --isolation off, env, unshare, or bwrap")
			}
			request.Isolation = iso
		case "--check-user":

		}
	}
	if seen["--check"] && (seen["--check-tool"] || seen["--check-arg"]) || seen["--check-arg"] && !seen["--check-tool"] {
		return usageRefusal(diag, "select --check or --check-tool with --check-arg", "use one form of the check command")
	}
	result, err := initializeProject(ctx, &request, command, seen, initInput(input), terminal, diag)
	if err != nil {
		var retained *retainedPublicBoughHold
		if errors.As(err, &retained) {
			return reportHeldProjectWithOptions(ctx, result, retained, asJSON, allowBoughsHeld, out, diag)
		}
		jsonFix, fix := "inspect the named repository/tool/custody condition and use a fresh private settings destination; initialization grants no authority", "inspect the named repository, tool and private custody paths; no existing profile is replaced"
		var known interface{ Remedy() string }
		if errors.As(err, &known) && known.Remedy() != "" {
			fix = known.Remedy() + ". No profile was written and no existing profile is replaced"
			jsonFix = fix
		}
		if asJSON {
			if writeErr := json.NewEncoder(out).Encode(map[string]any{"schema": "kuku.init-result.v1", "code": "INIT_REFUSED", "error": err.Error(), "fix": jsonFix}); writeErr != nil {
				return reportWriteFailure(diag, writeErr)
			}
		}
		humanText := func(value string) string {
			value = strings.ReplaceAll(value, "House policy", "project policy")
			return strings.ReplaceAll(value, "remove this setting", "use a dedicated Kuku home")
		}
		if _, writeErr := fmt.Fprintf(diag, "kuku: INIT_REFUSED: %s\nfix: %s\n", strconv.QuoteToGraphic(humanText(err.Error())), humanText(fix)); writeErr != nil {
			return reportWriteFailure(diag, writeErr)
		}
		return 1
	}
	if err := initSummary(diag, request, result); err != nil {
		return reportWriteFailure(diag, err)
	}
	if asJSON {
		if err := json.NewEncoder(out).Encode(result); err != nil {
			return reportWriteFailure(diag, err)
		}
	} else if _, err := fmt.Fprintln(out, result.ProfileReference); err != nil {
		return reportWriteFailure(diag, err)
	}
	return 0
}

func reportHeldProject(ctx context.Context, result kukusetup.Result, retained *retainedPublicBoughHold, asJSON bool, out, diag io.Writer) int {
	return reportHeldProjectWithOptions(ctx, result, retained, asJSON, false, out, diag)
}

func reportHeldProjectWithOptions(ctx context.Context, result kukusetup.Result, retained *retainedPublicBoughHold, asJSON, allowBoughsHeld bool, out, diag io.Writer) int {
	if retained == nil || retained.held == nil {
		return reportWriteFailure(diag, errors.New("held setup reporting result is unavailable"))
	}
	observed := observeHeldProject(ctx, result, retained.held)
	if err := writeHeldProjectDiagnostic(diag, retained, observed); err != nil {
		return reportWriteFailure(diag, err)
	}
	partialReady := observed.mainUsable && retained.saved && retained.persistenceErr == nil && observed.err == nil
	exitCode := 1
	if partialReady {
		if allowBoughsHeld {
			exitCode = 0
			note := "Exit status 0 (--allow-boughs-held): main is ready while Boughs remain held on this copy."
			if observed.finished {
				note = "Exit status 0 (--allow-boughs-held): main is ready while the last Boughs step did not finish."
			}
			if _, err := fmt.Fprintln(diag, note); err != nil {
				return reportWriteFailure(diag, err)
			}
		} else {
			exitCode = 2
			note := "Exit status 2: main is ready and Boughs are waiting. Pass --allow-boughs-held if a script (such as set -e) should exit 0 when main is ready."
			if observed.finished {
				note = "Exit status 2: main is ready (the last Boughs step did not finish). Pass --allow-boughs-held if a script (such as set -e) should exit 0 when main is ready."
			}
			if _, err := fmt.Fprintln(diag, note); err != nil {
				return reportWriteFailure(diag, err)
			}
		}
	}
	held := retained.held
	if asJSON {
		detail := ""
		if held.Cause != nil {
			detail = held.Cause.Error()
		}
		report := map[string]any{
			"schema": "kuku.init-result.v1", "code": "PUBLIC_BOUGHS_HELD",
			"profile": result.Profile, "profile_reference": result.ProfileReference,
			"boughs_held": true, "main_usable": observed.mainUsable,
			"setup_finished": observed.finished, "project_persistence_complete": retained.saved,
			"disposition": observed.disposition.Kind(),
			"path":        held.Path, "check": held.Check, "detail": detail,
		}
		if retained.persistenceErr != nil {
			report["persistence_error"] = retained.persistenceErr.Error()
		}
		if observed.err != nil {
			report["observation_error"] = observed.err.Error()
		}
		if now, ok := observed.disposition.Hold(); ok {
			report["observation_hold"] = now
		}
		err := json.NewEncoder(out).Encode(report)
		if err != nil {
			return reportWriteFailure(diag, err)
		}
	} else if _, err := fmt.Fprintln(out, result.ProfileReference); err != nil {
		return reportWriteFailure(diag, err)
	}
	return exitCode
}
