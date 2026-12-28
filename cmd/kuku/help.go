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

// Only intercept command help, never arguments forwarded to jj/git after --
// or values supplied to options such as --check-arg.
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
	case "rescue", "local-git", "train", "config", "next", "branch", "workset", "leaf", "bough", "stones", "shim", "check-user", "receipt":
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
	body += nestedHelp(route[0], route[1])
	if route[0] == "workset" || route[0] == "branch" {
		body += worksetOutputHelp
	}
	return "Usage:\n" + body + "\n" + exitHelp(route[0]), true
}

const worksetOutputHelp = `
Use --json or --json=branch to keep the original schema. Use --json=workset
for the new schema with both code names in one result. Both command spellings
accept these options. Legacy output stays available through 0.5.
`

// requestedHelp supplies the literal command's synopsis and exit codes.
func nestedHelp(command, verb string) string {
	switch command {
	case "rescue":
		return rescueGuide(verb)
	case "local-git":
		return localGitGuide
	case "train":
		switch verb {
		case "status":
			return "\nRead the ticket as JSON without moving the line. Status exits 0 even on\nPLANNED, QUEUED or HOLD. Inspect each step before deciding what to do.\n"
		case "export":
			return "\nWrite the ticket evidence as unsigned JSON to standard output.\nCheck the recorded outcome before treating a step as landed.\n"
		case "recover":
			return "\nWait until the original process has stopped. Use ticket_id and head_sha256\nfrom the latest status as --ticket and --head. Recovery records a proven\noutcome without replaying a move. An uncertain copy or move stays held.\nExit 0 can record a refusal. Read the outcome of each step.\n"
		}
	case "workset", "branch":
		switch verb {
		case "list":
			return "\nList worksets, including closed ones, with their destination, member count,\nanchor status and saved candidate. Use --json for purposes and record digests.\n"
		case "create":
			return "\nStart an empty workset with a purpose. The destination defaults to trunk.\nUse --bough NAME as shorthand for --destination bough/NAME.\n"
		case "collect":
			return "\nAdd commits in the order given and anchor them with jj bookmarks. Put flags\nbefore the first commit. Collect up to 64 members. Local projects accept\njj names like @- and print the resolved IDs. Signed profiles require full\n40-character lowercase commit IDs.\n"
		case "drop":
			return "\nRemove one member and its anchor. Choose exactly one selector. --member\naccepts an unambiguous prefix of at least four hex digits. --commit takes\nthe full ID and --index starts at 1.\n"
		case "replace":
			return "\nKeep the member's position and clear the saved composition. Select OLD by ID\nor unambiguous prefix of at least four hex digits. For NEW use a full\n40-character lowercase commit ID.\n"
		case "compose":
			return "\nCompose ancestors before descendants on the tip given by --expected.\nLocal projects accept jj names like main. A stale trunk tip prints a warning\nand composition keeps the supplied base. A stale Bough tip refuses.\n--preview runs no checks and leaves the workset record unchanged. Cleanup\ncan retain referenced commits. The jj operation log records the preview.\n"
		case "show":
			return "\nInspect the purpose, anchors and full member IDs in --index order.\nUse --json for the record_sha256 needed by reconcile.\n"
		case "promote":
			return "\nLand through the destination's checks at the tip given by --expected.\nLocal projects accept jj names for --expected and --commit. Each resolves\nonce, and the command prints its full ID. Signed profiles need full IDs.\nSupply --commit, use --compose to build a candidate, or omit both to reuse an\nunchanged verified COMPOSED candidate. Extra --check flags are trunk-only.\n"
		case "close":
			return "\nRetire the workset and remove its anchors. Closing a nonempty unpromoted\nworkset requires --force. Resolve any unknown promotion first.\n"
		case "reconcile":
			return "\nResolve an UNKNOWN promotion from its retained result without repeating the move.\nPass record_sha256 from kuku " + command + " show NAME --json to --record.\n"
		}
	case "receipt":
		switch verb {
		case "export":
			return "\nConvert a local receipt or Bough land record to unsigned, path-free JSON.\nUse --state-dir for the Bough anchor directory. By default the receipt goes\nto stdout. With --out, --json prints a summary and the file holds the receipt.\nUse a fresh --out path. With --sign the signature file FILE.sig.json is written beside --out.\nBoth names must be unused.\n\n" + receiptLocationsNote + "\n" + receiptSigningNote
		case "verify":
			return "\nCheck an unsigned portable receipt offline against your expectations. Repeat\n--require-member for each required commit. Add --exact-members to reject extras.\n--forbid-omitted rejects skipped checks and missing or nonempty omission lists.\nWith --pubkey the receipt must carry a valid signature under that key: there is\nno fallback to an unsigned result. --signature names the signature file when it\nis not FILE.sig.json.\n\n" + receiptSigningNote
		case "keygen":
			return "\nMake a new receipt key of the suite you name and seal it under a passphrase.\nStandard input must hold the passphrase twice, one line each. The public key\nfile and its fingerprint are what a reader of your receipts needs.\n\n" + receiptSigningNote
		case "sign":
			return "\nSign an exported receipt with your receipt key. The command needs only the\nexported file and the key, so it runs on a machine that never ran the checks.\n\n" + receiptSigningNote
		}
	}
	return ""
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

// The exit number is meaningful only in the context of the selected operation.
func exitHelp(command string) string {
	var meaning string
	switch command {
	case "rescue":
		meaning = "0 completed, 1 refused or uncertain, 4 unsupported platform. Inspect retained records before any further action."
	case "init":
		meaning = "0 completed (or main ready with --allow-boughs-held), 2 main ready while Boughs held, 1 refused or failed."
	case "check":
		meaning = "0 green, 1 red, 4 unavailable, 130 interrupted. A Bough refusal exits 1."
	case "land", "rollback", "qualify":
		meaning = "0 completed, 1 refused or incomplete, 4 report write failure. Inspect the receipt before retrying."
	case "local-git":
		meaning = "0 completed, 1 refused, 2 blocked or unresolved, 3 reconciled, 4 deferred, uncertain or report incomplete."
	case "train":
		meaning = "0 landed, report written or recovery recorded, 1 refused or incomplete, 4 report write failure. Inspect the ticket before any further action."
	case "settle":
		meaning = "0 reobserved, 1 refused or held, 4 report write failure. Inspect the linked record before any further action."
	case "stones":
		meaning = "0 completed, 1 refused, 2 BLOCKED, 3 RECONCILED, 4 off, unavailable or UNCERTAIN."
	case "scan":
		meaning = "0 completed, 1 findings or failure, 2 review required, 4 scanner unavailable."
	case "version":
		meaning = "0 report complete, 4 requested identity unavailable."
	case "verify-release":
		meaning = "0 verified, 1 verification failed, 4 the two-signature check is unavailable in this build."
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
		meaning = "0 exported, signed or verified, 1 refusal or verification failed, 4 receipt signatures are unavailable in this build."
	default:
		meaning = "0 completed, 1 refused or failed."
	}
	return "Exits: " + meaning + " Usage errors exit 64.\n"
}

func exitGuide() string {
	var s strings.Builder
	s.WriteString("Exit codes by command\nA report write failure can return 4. Read the operation status before retrying.\n")
	for _, cmd := range commands {
		s.WriteString("  " + cmd.name + "  " + exitHelp(cmd.name))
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

var commands = []struct{ name, summary string }{
	{"init", "Set up a project"},
	{"check", "Run checks without moving the protected line"},
	{"land", "Check and land an exact commit"},
	{"rescue", "Save one file privately or recover it with explicit consent"},
	{"settle", "Reobserve one uncertain primary move without replay"},
	{"train", "Check and land one or two exact local commits in order"},
	{"rollback", "Restore an earlier tree with a new commit"},
	{"qualify", "Check an externally moved protected tip"},
	{"status", "Inspect the protected tip and finished change"},
	{"doctor", "Inspect a profile or a Rust installation"},
	{"config", "Export or import portable project settings"},
	{"workset", "Collect, compose and promote commits together"},
	{"branch", "Alias for workset"},
	{"leaf", "Open, inspect or close a workspace"},
	{"bough", "Manage project Boughs and inspect their state"},
	{"receipt", "Export, sign or verify a portable receipt"},
	{"check-user", "Audit an account or preview service units"},
	{"stones", "Submit to or query the designated Stones host"},
	{"next", "Explain, preview and replay evidence offline"},
	{"jj", "Run a guarded jj command"},
	{"git", "Run a guarded Git command"},
	{"local-git", "Check and advance a separate local bare Git line"},
	{"shim", "Manage optional jj and Git command wrappers"},
	{"scan", "Scan for secrets before publication"},
	{"verify-release", "Verify a release offline"},
	{"version", "Show the running binary's version and identity"},
}

func overview() string {
	var s strings.Builder
	for _, cmd := range commands {
		fmt.Fprintf(&s, "kuku %-15s %s\n", cmd.name, cmd.summary)
	}
	s.WriteString("kuku help            Show commands and options\n")
	return s.String()
}

// Only the explicit help command reaches here. Suggest the longest valid
// topic, so an extra word never falls through to command dispatch.
func invalidHelp(diag io.Writer, args []string) int {

	for n := min(len(args)-1, 4); n >= 2; n-- {
		if _, ok := requestedHelp(args[:n]); ok {
			topic := "kuku " + strings.Join(args[:n], " ")
			return usageRefusal(diag, "unexpected argument after "+topic+": "+args[n], "run "+topic+" to see the available options")
		}
	}
	return usageRefusal(diag, "unknown help topic: "+args[1], "run kuku help to list commands")
}

func knownCommand(command string) bool {
	for _, cmd := range commands {
		if command == cmd.name {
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
	case "rescue":
		result.WriteString(rescueGuide(""))
	case "local-git":
		result.WriteString(localGitGuide)
	case "train":
		result.WriteString("\nLocal jj only, width 1. Use full commit IDs. SECOND must directly follow FIRST.\nFor disjoint siblings only, explicitly authorize a detached copy with\n--copy-second-onto FIRST. A first landing stands if the second stops.\nKeep the printed ticket. Status is read-only. Export writes unsigned JSON.\nUse a pinned Git tool and a local files-backend primary reflog (up to 8 MiB).\nAn interrupted or held ticket cannot restart. Inspect train status first.\nAfter the original process has stopped, train recover takes ticket_id and\nhead_sha256 as --ticket and --head. It only closes a proven outcome.\nExit 0 means recovery recorded. Read each step for landing or refusal.\nAn uncertain copy or move stays held. Never replay it.\n")
	case "settle":
		result.WriteString("\nInspect both retained files first. Bind their exact digests and transaction.\nOnly a proven ordinary local move can gain a linked REOBSERVED record.\nUncertainty stays held. Older clients continue to hold this history.\n")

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
		result.WriteString("\n--repo selects the project; --home selects kuku's private settings folder.\n--line selects the protected primary bookmark name (default: main; e.g. trunk or master).\n--jj selects Jujutsu. --check gives the check command; --check-tool and\nrepeatable --check-arg give it as explicit arguments. --green-reuse allows\nreuse of exact green results; --no-green-reuse disables it. --jj-guards enables\nexplicitly routed guards; --no-jj-guards disables those optional rails.\n--git selects the Git executable used to verify physical protected refs.\n--allow-boughs-held exits 0 instead of 2 when main is ready while Boughs stay held.\nOnly the portable command, line and choices enter project kuku.toml; resolved\ntool paths, hashes, execution home and trust remain private to this machine.\nBoth kuku check (when the base has no .kuku/policy.json) and kuku land use\nthe consented local profile created by kuku init.\n--check-user is not available in this release and is refused.\n--json writes machine-readable output.\n")
	case "land", "rollback", "qualify":
		result.WriteString("\n--profile selects an immutable FILE@SHA256 settings generation.\nWith a native local-byte-pin profile, land defaults to @- onto main and JJ names\nare resolved once, shown, and pinned. Signed profiles require full commit IDs\nand an explicit --profile for every command. Project kuku.toml supplies native\nsettings when --profile is omitted. --actor labels the operation. Repeat\n--check to add checks. --json preserves the full transaction report.\nChecks use the project's isolation policy. The default is off.\n")
		if command == "land" {
			result.WriteString("--wait allows 30s for the native primary generation lock. Use --wait=2m to choose a positive duration up to 5m. Receipt holds still refuse.\n")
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
		result.WriteString("\nProject inspection is read-only. A trusted kuku init project supplies the\nsettings when --profile is omitted. Pass --profile FILE@SHA256 elsewhere.\n--json writes the observations as JSON. status prints a complete land command\nusing the protected tip and your finished commit at @-.\n")
	case "version":
		result.WriteString("\nInspect the running binary and compare its identity with an optional pinned BUILDINFO file. Use verify-release for publisher signatures.\n")
	case "branch", "workset":
		result.WriteString(`
A workset (alias: branch) groups exact commits for one landing. Create it
with a purpose. Target trunk by default, or select a public Bough with
--destination bough/NAME or --bough NAME. Use collect to add commits and
drop or replace to resolve conflicts in the same workset.

Use compose --preview to see the result without running checks or saving
a COMPOSED record. Kuku removes unreferenced temporary commits and reports
any it retains. The jj operation log keeps the preview operations.
Promote with --commit or --compose, or omit both to reuse an unchanged
verified COMPOSED candidate. Bough promotions record the Bough receipt.
Reconcile uses the retained record digest. Close retires the workset
and requires --force for an unpromoted workset with members.

Inside a trusted kuku init project, you can omit --profile. Workset names
like feat/auth use 1 to 128 ASCII bytes. Start each slash-separated part
with a letter or digit. Use letters, digits, dots, hyphens and underscores.
Avoid '..' and parts ending in '.' or '.lock'.

Local projects accept jj names for collect, compose --expected and promote
--expected or --commit. Each name must select one commit. Kuku resolves
them once together and prints the full IDs on stderr. Signed profiles
require full 40-character lowercase commit IDs.

Omit both destination flags to choose trunk. An empty --bough or
--destination is an error. For a literal starting with a dash, write
--option=VALUE (for example --actor=-test).
`)
		result.WriteString(worksetOutputHelp)
	case "leaf":
		result.WriteString("\nOpen a named workspace at a revision or attach it to a Bough. Inspect it before closing. Preserve any unfinished changes.\n")
	case "jj", "git":
		result.WriteString("\nPut tool arguments after --. An override records a reason and cannot authorize a protected move.\n")
	case "verify-release":
		result.WriteString("\nOffline verification of a packaged Kukunochi release directory.\nVerifies SHA256SUMS.sig.json with the trusted Ed25519 public key (64 lowercase\nhex characters or file path), checks every file listed in SHA256SUMS, and\ncross-checks BUILDINFO.json source_commit when present. Exit 0 if verified.\n\nWith --second-key (the second key's 64-character fingerprint, or its public key\nfile) the release must also carry SHA256SUMS.hybrid.sig.json, and the Ed25519\nsignature and the ML-DSA signature must both verify under the two trusted keys.\nThere is no fallback to one signature. Without --second-key one signature is\nchecked, as before.\n\nA RELEASE_KEYS.json that SHA256SUMS does not list is refused with or without\n--second-key: no signature covers it. Take a second key from the publisher's\nannouncement, not from a release; a listed RELEASE_KEYS.json is a cross-check.\n\nThe fingerprint of a second key is the SHA-256 of its one-line public key\nfile, the final line feed included: sha256sum prints it.\n")
	case "scan":
		result.WriteString("\nPre-publication secret and leak scanner gate using external adapters\n(kingfisher, betterleaks, titus, gitleaks, trufflehog) plus an optional\nopt-in built-in scanner (off by default). Run --detect to see installed\nscanners and install hints, or --init-config FILE to write a starter policy.\nHuman review defaults ON (exit 2). Keep the report digest for review. Turn it\noff with --human-review=false. Live API verification is opt-in (--api-verify).\n")
	case "check-user":
		result.WriteString("\nNot available in this release: no kuku command runs checks as a dedicated account yet,\nso every check_user setting is refused with CHECK_USER_UNAVAILABLE. audit and render-units\nonly help prepare such an account and change nothing.\naudit verifies account UID/GID separation, zero supplementary groups, nologin shell,\nprivate 0700 home, socket custody, and prints any per-check setuid exceptions.\nrender-units outputs deterministic systemd socket/service units (NoNewPrivileges=yes\nand empty CapabilityBoundingSet by default; a separate scoped setuid unit is rendered\nonly for explicitly named --setuid-check IDs) without writing to /etc or starting services.\n")
	case "receipt":
		result.WriteString(`
Export turns a local land, qualify, rollback, bough land or bough fold
receipt into a portable in-toto Statement v1 (kuku.portable-receipt.v1).
The file lists the checks run and names each configured check left out,
with its reason. Receipts from kuku 0.4.0 and earlier leave omissions
unrecorded, and so does a bough fold receipt exported without the
project's Bough store next to the receipt root.
Verify checks the digest, path hygiene and your expectations offline.
A matching digest cannot authenticate the author of an unsigned receipt.

`)
		result.WriteString(receiptSigningNote + "\n")
		result.WriteString(receiptLocationsNote)
	}
	result.WriteString("\n" + exitHelp(command))
	return result.String()
}

func rescueGuide(verb string) string {
	const common = "\nLinux, local jj only. Use the profile from kuku init with Stones off.\nPass the pinned --profile last, before optional --json. Capture, verify\nand copy-out require clear local receipts and no unresolved train records.\nKeep the capture pin private. A refusal never clears a hold. On\nRESCUE_RECHECK_REQUIRED preserve the evidence and inspect it. Do not retry.\n"
	var b strings.Builder
	b.WriteString(common)
	add := func(name, text string) {
		if verb == "" || verb == name {
			b.WriteString(text)
		}
	}
	add("capture", "\nCapture one present regular file up to 64 MiB by checkout-relative path.\nKeep the printed pin. No automatic expiry. Capture omits --json.\n")
	add("verify", "\nVerify the saved bytes and binding even if the original has changed.\n")
	add("copy-out", "\nCopy into a fresh rescue/export-NAME/files directory under private profile\nstate. The file is private (0600), even if the original was executable.\n")
	add("open-leaf", "\nUse an unchanged copy-out to open a new leaf. Repeat the pin to consent.\nJJ may retain these bytes permanently. The default checkout stays unchanged.\n")
	add("request", "\nRun outside all repositories. The committed repair owner must already be\ntrusted by your account. Print the custody digest for the grant issuer.\nThis issues no grant. Keep the result private. Request omits --json.\n")
	add("repair", "\nRun outside all repositories with no holders. Repair restores a committed\nfile or removes a captured extra. A missing or changed file refuses. Use\n--grant with the SHA-256 of the independently authorized grant.json. The\ncustody digest from request cannot authorize repair. Repeat the capture pin\nafter --confirm. Signed permission and a complete process check are required.\n")
	add("history", "\nShow whether open-leaf or repair has a linked outcome. An unfinished\noperation needs inspection even if the checkout looks clean.\n")
	add("erase", "\nErase only the named capture. Exports, leaves and history remain.\nThis cannot securely wipe storage.\n")
	return b.String()
}
