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
	if args[0] == "help" {
		if len(args) == 1 {
			return helpText(), true
		}
		if len(args) == 2 && knownCommand(args[1]) {
			return commandHelp(args[1]), true
		}
	}
	if len(args) == 2 && knownCommand(args[0]) && helpFlag(args[1]) {
		return commandHelp(args[0]), true
	}
	if len(args) == 3 && (args[0] == "branch" || args[0] == "leaf" || args[0] == "bough" || args[0] == "stones" || args[0] == "shim") && helpFlag(args[2]) ||
		len(args) == 4 && args[0] == "bough" && args[1] == "wall" && args[2] == "new" && helpFlag(args[3]) {
		prefix := "  kuku " + args[0] + " " + args[1] + " "
		for _, line := range strings.Split(usage, "\n") {
			if strings.HasPrefix(line, prefix) || strings.TrimSpace(line) == strings.TrimSpace(prefix) {
				return "Usage:\n" + line + "\n", true
			}
		}
	}
	return "", false
}

func knownCommand(command string) bool {
	switch command {
	case "init", "check", "land", "rollback", "qualify", "config", "doctor", "status", "version", "verify-release", "scan", "jj", "git", "shim", "branch", "leaf", "bough", "stones":
		return true
	}
	return false
}

func helpFlag(value string) bool { return value == "--help" || value == "-h" }

func commandHelp(command string) string {
	var result strings.Builder
	result.WriteString("Usage:\n")
	for _, line := range strings.Split(helpText(), "\n") {
		if strings.HasPrefix(line, "  kuku "+command+" ") {
			result.WriteString(line + "\n")
		}
	}
	switch command {
	case "bough":
		result.WriteString("\nUse an existing trusted project or pass --profile FILE@SHA256. Wall new writes a canonical wall in an existing private directory outside the repository. List and show inspect retained local state. Recover requires the exact retained request.\n")
	case "stones":
		result.WriteString("\nStones defaults to off (exit 4). The private client config selects the SSH host, key, executable and actor. Submit sends committed Git objects; only the host checks and moves its protected line. After transport loss, query the same request ID and replay only the exact submission. BLOCKED is a transient line hold (exit 2), never a refusal. Local reconcile reads the authenticated account's fixed host config; --list names unresolved requests, and --abandon applies only at the durably expected tip. RECONCILED (exit 3) clears that request's hold without claiming a landing or repeating a move. UNCERTAIN (exit 4) preserves the hold. Receive accepts no config path and uses that same authenticated account home.\n")
	case "check":
		result.WriteString("\nIn a configured project, omitted inputs use its object store, @- as the\ncandidate and main as the base. Names are resolved once and pinned. Explicit\n--git-dir, --commit and --base values take precedence; explicit commit and base\nvalues must be full lowercase IDs. Without a configured project, supply all three.\nChecks are advice, run as you without a sandbox, and do not move refs.\n")
	case "init":
		result.WriteString("\n--repo selects the project; --home selects kuku's private settings folder.\n--jj selects Jujutsu. --check gives the check command; --check-tool and\nrepeatable --check-arg give it as explicit arguments. --green-reuse allows\nreuse of exact green results; --no-green-reuse disables it. --jj-guards enables\nexplicitly routed guards; --no-jj-guards disables those optional rails.\n--git selects the Git executable used to verify physical protected refs.\nOnly the portable command, line and choices enter project kuku.toml; resolved\ntool paths, hashes, execution home and trust remain private to this machine.\n--json writes machine-readable output.\n")
	case "land", "rollback", "qualify":
		result.WriteString("\n--profile selects an immutable FILE@SHA256 settings generation.\nWith a native local-byte-pin profile, land defaults to @- onto main and JJ names\nare resolved once, shown, and pinned. Signed profiles require full commit IDs\nand an explicit --profile for every command. Project kuku.toml supplies native\nsettings when --profile is omitted. --actor labels the operation. Repeat\n--check to add checks. --json preserves the full transaction report.\nChecks run as you, with no sandbox.\n")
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
		result.WriteString("\nRead-only. --profile is required; no current profile is selected implicitly.\n--json writes the observations as JSON. status prints a complete land command\nusing the protected tip and your finished commit at @-.\n")
	case "verify-release":
		result.WriteString("\nOffline verification of a packaged Kukunochi release directory.\nVerifies SHA256SUMS.sig.json with the trusted Ed25519 public key (64 lowercase\nhex characters or file path), checks every file listed in SHA256SUMS, and\ncross-checks BUILDINFO.json source_commit when present. Exit 0 if verified.\n")
	case "scan":
		result.WriteString("\nPre-publication secret and leak scanner gate using external adapters\n(kingfisher, betterleaks, titus, gitleaks, trufflehog) plus an optional\nopt-in built-in scanner (off by default). Run --detect to see installed\nscanners and install hints, or --init-config FILE to write a starter policy.\nHuman review defaults ON (exit 2 with --review-ack digest) and can be toggled\noff with --human-review=false. Live API verification is opt-in (--api-verify).\n")
	}
	return result.String()
}

