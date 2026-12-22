package main

import (
	"fmt"
	"io"
	"strings"
)

func writeHelp(out, diag io.Writer, text string) int {
	if _, err := fmt.Fprint(out, text); err != nil {
		return reportWriteFailure(diag, err)
	}
	return 0
}

func requestedHelp(args []string) (string, bool) {
	if len(args) == 0 {
		return "", false
	}
	var route []string
	switch {
	case args[0] == "help":
		route = args[1:]
		if len(route) == 0 || (len(route) == 1 && helpFlag(route[0])) {
			return helpText(), true
		}
		if len(route) == 1 && route[0] == "exits" {
			return exitGuide(), true
		}
	case len(args) >= 2 && helpFlag(args[len(args)-1]):
		route = args[:len(args)-1]
	default:
		return "", false
	}
	if len(route) == 1 && route[0] == "help" {
		return helpText(), true
	}
	if !knownCommand(route[0]) {
		return "", false
	}
	if len(route) == 1 {
		return commandHelp(route[0]), true
	}
	switch route[0] {
	case "config", "next", "branch", "workset", "leaf", "bough", "stones", "shim", "check-user", "receipt":
	default:
		return "", false
	}
	if len(route) != 2 && !(len(route) == 3 && route[0] == "bough" && route[1] == "wall" && route[2] == "new") {
		return "", false
	}

	if route[1] == "" || strings.Trim(route[1], "abcdefghijklmnopqrstuvwxyz-") != "" || route[1][0] == '-' {
		return "", false
	}
	body := usageLines(strings.Join(route, " "))
	if body == "" {
		return "", false
	}
	if route[0] == "next" {
		body += nextHelp(route[1])
	} else if route[0] == "bough" {
		body += boughHelp()
	}
	return "Usage:\n" + body + "\n" + exitHelp(route[0]), true
}

func usageLines(route string) string {
	var result strings.Builder
	prefix := "  kuku " + route
	for _, line := range strings.Split(usage, "\n") {
		if line == prefix || strings.HasPrefix(line, prefix+" ") {
			result.WriteString(line + "\n")
		}
	}
	return result.String()
}

func exitHelp(command string) string {
	var meaning string
	switch command {
	case "check":
		meaning = "0 green, 1 red, 4 unavailable, 130 interrupted. A Bough refusal exits 1."
	case "land", "rollback", "qualify":
		meaning = "0 completed, 1 refused or incomplete. Inspect the receipt before retrying."
	case "stones":
		meaning = "0 completed, 1 refused, 2 BLOCKED, 3 RECONCILED, 4 off, unavailable or UNCERTAIN."
	case "scan":
		meaning = "0 completed, 1 findings or failure, 2 review required, 4 scanner unavailable."
	case "version":
		meaning = "0 report complete, 4 requested identity unavailable."
	case "verify-release":
		meaning = "0 verified, 1 verification failed."
	case "doctor", "status":
		meaning = "0 healthy, 1 problem or unavailable observation."
	case "jj", "git", "shim":
		meaning = "0 completed, 1 refused, 4 unavailable. Launched tools can return their own status."
	case "next":
		meaning = "0 report written even on HOLD or RED, 1 invalid evidence or mismatch."
	case "bough":
		meaning = "0 completed, 1 refused or incomplete. Check retained state before retrying."
	case "check-user":
		meaning = "0 audit PASS or units rendered, 1 audit FAIL."
	case "receipt":
		meaning = "0 exported or verified, 1 export refusal or verification failed."
	default:
		meaning = "0 completed, 1 refused or failed."
	}
	return "Exits: " + meaning + " Usage errors exit 64.\n"
}

func exitGuide() string {
	var s strings.Builder
	s.WriteString("Exit codes by command\nA report write failure can return 4. Read the operation status before retrying.\n")
	for _, name := range commands {
		s.WriteString("  " + name + "  " + exitHelp(name))
	}
	return s.String()
}

func nextHelp(verb string) string {
	switch verb {
	case "example":
		return "Write a synthetic snapshot to standard output. Save it as JSON to try the reports.\n"
	case "capture":
		return "Use private copies of contiguous saved queue rows and their matching records.\nSelect up to 64 trains with --last or one with --train. --include-paths reveals project paths.\nExit 0 means snapshot written. A HOLD still applies.\n"
	case "attest":
		return "Emit one unsigned in-toto Statement v1. The recipe declares the platform and builder.\n"
	case "compare":
		return "Compare two unsigned claims without reading their artifacts. Differences exit 1.\n"
	case "verify":
		return "Match an unsigned statement against supplied files and declared recipe fields.\nA mismatch exits 1. A match does not authenticate the builder.\n"
	}
	detail := map[string]string{
		"explain":  "Read a snapshot or a private saved queue. Select up to 512 trains with --last or one with --train.\nA supplied plan explains only its own train.",
		"stack":    "Preview observed ancestry, prerequisites and path contacts. --before compares an earlier snapshot.\nSemantic compatibility remains UNKNOWN. --json includes counts for every pair.",
		"simulate": "Model fixed outcomes and costs. Compare each width with serial decisions and time.\nDeltas subtract width 1. Use --json --summary to omit detailed attempts.",
		"isolate":  "Propose one trial at a time. Record observed results externally and replay with --trials.\nDefaults are 16 trials and 600000 ms. Every trial includes prerequisites.\nWith five or more items, narrow one failing prefix. Other failures can go untested.",
	}
	return detail[verb] + "\nExit 0 means report written, even on HOLD or RED. No checks run and no refs move.\n"
}

var commands = []string{"init", "check", "check-user", "receipt", "land", "rollback", "qualify", "config", "doctor", "status", "version", "verify-release", "scan", "jj", "git", "shim", "workset", "branch", "leaf", "bough", "stones", "next"}

func knownCommand(command string) bool {
	for _, name := range commands {
		if command == name {
			return true
		}
	}
	return false
}

func helpFlag(value string) bool { return value == "--help" || value == "-h" }

func commandHelp(command string) string {
	var result strings.Builder
	result.WriteString("Usage:\n")
	result.WriteString(usageLines(command))
	switch command {
	case "next":
		result.WriteString("\nOffline, advisory reports. Start with kuku next example > queue.json and\nkuku next explain --input queue.json. Use --queue on a private queue copy.\nUse --last N or --train ID on either saved queue command.\nCapture reads a contiguous supplied range. --include-paths reveals project paths.\nStack compares inclusive line ranges. Isolate prints one request at a time\n(default 16 trials, 600000 ms). Simulate models prefixes at widths 1,2,4.\nNo checks, moves or network calls. Attest emits an unsigned in-toto statement.\nVerify and compare exit 1 on mismatch. Neither authenticates a builder.\nOther reports exit 0 even if the report describes a hold or failed check.\n")
	case "bough":
		result.WriteString(boughHelp())
	case "stones":
		result.WriteString("\nStones defaults to off (exit 4). The private client config selects the SSH host, key, executable and actor. Submit sends committed Git objects; only the host checks and moves its protected line. After transport loss, query the same request ID and replay only the exact submission. BLOCKED is a transient line hold (exit 2), never a refusal. Local reconcile reads the authenticated account's fixed host config; --list names unresolved requests, and --abandon applies only at the durably expected tip. RECONCILED (exit 3) clears that request's hold without claiming a landing or repeating a move. UNCERTAIN (exit 4) preserves the hold. Receive accepts no config path and uses that same authenticated account home.\n")
	case "check":
		result.WriteString("\nIn a configured project, omitted inputs use its object store, @- as the\ncandidate and main as the base. Names are resolved once and pinned. Explicit\n--git-dir, --commit and --base values take precedence; explicit commit and base\nvalues must be full lowercase IDs. Without a configured project, supply all three.\nA committed .kuku/policy.json on the base always governs (and --policy is refused).\nWhen the base has no committed policy and --policy is omitted, an inferred project\nsetup or explicit --profile uses the consented local profile's check command\n(policy: local-profile). Explicit --git-dir, --commit and --base without --profile\nnever load local settings. Checks run as you and do not move refs. Isolation\ndefaults to off. Use --isolation env, unshare or bwrap to strengthen the policy.\n")
		result.WriteString("For the separate wall policy see kuku help bough.\n")
		result.WriteString("--profile uses the local repository's frozen PATH and tool pins.\n--compare-check TREE@SHA256 compares a previous CHECK_IDENTITY for the same\ntree. Differences are diagnostic only. The check runs again.\n")
	case "init":
		result.WriteString("\n--repo selects the project; --home selects kuku's private settings folder.\n--jj selects Jujutsu. --check gives the check command; --check-tool and\nrepeatable --check-arg give it as explicit arguments. --green-reuse allows\nreuse of exact green results; --no-green-reuse disables it. --jj-guards enables\nexplicitly routed guards; --no-jj-guards disables those optional rails.\n--git selects the Git executable used to verify physical protected refs.\nOnly the portable command, line and choices enter project kuku.toml; resolved\ntool paths, hashes, execution home and trust remain private to this machine.\nBoth kuku check (when the base has no .kuku/policy.json) and kuku land use\nthe consented local profile created by kuku init.\n--check-user is not available in this release and is refused.\n--json writes machine-readable output.\n")
	case "land", "rollback", "qualify":
		result.WriteString("\n--profile selects an immutable FILE@SHA256 settings generation.\nWith a native local-byte-pin profile, land defaults to @- onto main and JJ names\nare resolved once, shown, and pinned. Signed profiles require full commit IDs\nand an explicit --profile for every command. Project kuku.toml supplies native\nsettings when --profile is omitted. --actor labels the operation. Repeat\n--check to add checks. --json preserves the full transaction report.\nChecks use the project's isolation policy. The default is off.\n")
		if command == "land" {
			result.WriteString("For exact Bough heads and recovery see kuku help bough.\n")
			result.WriteString("Local land requires the configured checks to cover the committed check list\nwhen present. --compare-check TREE@SHA256 reports drift from a previous local\nCHECK_IDENTITY on the same tree. Comparison never authorizes a move.\n")
		}
		if command == "rollback" {
			result.WriteString("--to GOOD is required; native profiles default --expected to main and accept\nJJ names. Signed profiles require both full IDs. Rollback checks a new restoring\ncommit; it never rewinds the protected line.\n")
		} else if command == "qualify" {
			result.WriteString("--expected defaults to main. Qualification checks that tip without moving it.\nQualify requires a native local-byte-pin profile. Signed installation profiles\nhave no qualify adapter; use full-ID checked forward rollback with the same\n--profile, then re-land normally. Unordered legacy receipt roots remain held;\nonly missing operations can be restored from a backup. Over-budget proofs and\nincomparable anchors have no in-product recovery; neither command guesses a base.\n")
		}
	case "config":
		result.WriteString("\nExport/import carries portable project kuku.toml, never machine tool pins,\nexecution-home paths, trust or guard history. check_args_private marks a command\nwhose arguments must be supplied and confirmed on each new machine. Review\nfree-form arguments for application secrets before sharing. Each machine\nresolves its tools and asks for terminal confirmation before use.\n")
	case "shim":
		result.WriteString("\nOpt-in multi-call PATH shim for jj and git. When invoked as jj or git inside a\nconfigured Kukunochi project, routes through kuku's command guards; outside\nconfigured projects, passes through to the next real executable on PATH.\nNever modifies ~/.zshrc, ~/.bashrc, or other shell startup files.\n")
	case "doctor", "status":
		if command == "doctor" {
			result.WriteString("\nUse --cargo-root alone to measure the local Cargo proxy and a concrete Rust installation.\nSupply both digests to check a previous measurement. No compiler is run.\n")
		}
		result.WriteString("\nProject inspection is read-only and requires --profile. No profile is selected implicitly.\n--json writes the observations as JSON. status prints a complete land command\nusing the protected tip and your finished commit at @-.\n")
	case "version":
		result.WriteString("\nInspect the running binary and compare its identity with an optional pinned BUILDINFO file. Use verify-release for publisher signatures.\n")
	case "branch", "workset":
		result.WriteString("\nCreate an exact-revision workset (alias: branch) with a purpose targeting trunk (default) or a public Bough (--destination bough/NAME or --bough NAME). List worksets with list, add commits with collect, remove or swap members with drop/replace, and retire with close (--force for unpromoted non-empty worksets). Compose supports --preview (a disposable composition that runs no checks, with zero persisted state and full commit cleanup). Promotion accepts --commit, --compose, or omits both to reuse an unchanged verified COMPOSED candidate; bough destinations promote strictly through public Bough custody (kukuland) and record the bough receipt. Omit --profile inside a trusted kuku init project for autodiscovery. JJ-friendly names (including '/') are mapped to collision-free storage keys while preserving legacy flat names. Reconcile uses the retained record digest.\n")
	case "leaf":
		result.WriteString("\nOpen a named workspace at a revision or attach it to a Bough. Inspect it before closing. Preserve any unfinished changes.\n")
	case "jj", "git":
		result.WriteString("\nPut tool arguments after --. An override records a reason and cannot authorize a protected move.\n")
	case "verify-release":
		result.WriteString("\nOffline verification of a packaged Kukunochi release directory.\nVerifies SHA256SUMS.sig.json with the trusted Ed25519 public key (64 lowercase\nhex characters or file path), checks every file listed in SHA256SUMS, and\ncross-checks BUILDINFO.json source_commit when present. Exit 0 if verified.\n")
	case "scan":
		result.WriteString("\nPre-publication secret and leak scanner gate using external adapters\n(kingfisher, betterleaks, titus, gitleaks, trufflehog) plus an optional\nopt-in built-in scanner (off by default). Run --detect to see installed\nscanners and install hints, or --init-config FILE to write a starter policy.\nHuman review defaults ON (exit 2). Keep the report digest for review. Turn it\noff with --human-review=false. Live API verification is opt-in (--api-verify).\n")
	case "check-user":
		result.WriteString("\nNot available in this release: no kuku command runs checks as a dedicated account yet,\nso every check_user setting is refused with CHECK_USER_UNAVAILABLE. audit and render-units\nonly help prepare such an account and change nothing.\naudit verifies account UID/GID separation, zero supplementary groups, nologin shell,\nprivate 0700 home, socket custody, and prints any per-check setuid exceptions.\nrender-units outputs deterministic systemd socket/service units (NoNewPrivileges=yes\nand empty CapabilityBoundingSet by default; a separate scoped setuid unit is rendered\nonly for explicitly named --setuid-check IDs) without writing to /etc or starting services.\n")
	case "receipt":
		result.WriteString("\nPortable path-scrubbed versioned receipts (kuku.portable-receipt.v1, unsigned content-addressed;\nno signature or SLSA build level is claimed in v1). export converts a local land, qualify,\nrollback, bough land, or bough fold receipt (and optional qualification report) into a path-free\nin-toto Statement v1 payload naming checks run and checks omitted. verify checks integrity,\npath hygiene, and caller expectations offline (candidate, tree, line, operation, platform,\npolicy digest, tool pins, terminal state, required/exact members, forbid-omitted) without the\nrepository or the rest of Kuku.\n\nWhere local receipt files live:\n  - Printed by kuku land, kuku rollback, kuku qualify and kuku workset promote as: Receipt: FILE@SHA256\n  - Stored under the project's local receipt directory (<receipt-root>/<tx>.terminal.json\n    alongside <tx>.intent.json; <receipt-root> is <kuku-home>/.local/state/kukunochi/<project-key>/receipts)\n  - Bough fold receipts: <receipt-root>/trunk-generation-native-<sha256>.terminal.json\n  - Bough land records: printed by kuku land --bough NAME as record=\"FILE@SHA256\" under\n    <base>/boughs/public-v1/requests/<intent_sha256>.json (verified against history and anchor)\n")
	}
	result.WriteString("\n" + exitHelp(command))
	return result.String()
}

