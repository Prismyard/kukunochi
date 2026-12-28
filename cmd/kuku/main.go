// kuku checks exact committed trees and exposes profile-bound guard operations.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"syscall"

	"github.com/prismyard/kukunochi/internal/helpers"
	"github.com/prismyard/kukunochi/internal/kukucheck"
	"github.com/prismyard/kukunochi/internal/kukulocal"
	"github.com/prismyard/kukunochi/internal/kukupolicy"
	"github.com/prismyard/kukunochi/internal/rescue"
)

const usage = `Usage:
  kuku init [--repo DIR] [--home DIR] [--line NAME] [--jj FILE] [--check COMMAND | --check-tool FILE [--check-arg ARG ...]] [--green-reuse | --no-green-reuse] [--jj-guards | --no-jj-guards] [--direct-mode routed|shim] [--isolation off|env|unshare|bwrap] [--check-user NAME] [--git FILE] [--allow-boughs-held] [--json]
  kuku check [--git-dir DIR] [--commit COMMIT] [--base BASE] [--profile FILE@SHA256] [--compare-check TREE@SHA256] [--policy FILE@SHA256] [--isolation off|env|unshare|bwrap] [--json]
  kuku check --bough NAME [--commit COMMIT] [--base TIP] [--profile PROFILE] [--json]
  kuku land [COMMIT_OR_JJ_NAME] --bough NAME --expected FULL_BOUGH_HEAD [--actor NAME] [--review-approval REF] [--profile PROFILE] [--json]
  kuku bough wall new NAME --scope PATH [--scope PATH ...] --check CHECK_SET [--check CHECK_SET ...] --output FILE [--profile PROFILE] [--json]
  kuku bough create NAME --wall WALL [--scope PATH ...] [--expected-main MAIN_TIP] [--profile PROFILE] [--json]
  kuku bough list [--profile PROFILE] [--json]
  kuku bough show NAME [--profile PROFILE] [--json]
  kuku bough fold NAME [--expected BOUGH_TIP] [--expected-main MAIN_TIP] [--profile PROFILE] [--json]
  kuku bough retire NAME --expected BOUGH_TIP [--cascade FORMATION_SHA256] [--profile PROFILE] [--json]
  kuku bough recover NAME --record RECORD [--profile PROFILE] [--json]
  kuku rescue capture PATH --profile FILE@SHA256
  kuku rescue verify PIN --profile FILE@SHA256 [--json]
  kuku rescue copy-out PIN --name NAME --profile FILE@SHA256 [--json]
  kuku rescue erase PIN --confirm PIN --profile FILE@SHA256 [--json]
  kuku rescue open-leaf PIN --from-export NAME --name LEAF --accept-jj-retention PIN --profile FILE@SHA256 [--json]
  kuku rescue request PIN --profile FILE@SHA256
  kuku rescue repair PIN --grant SHA256 --confirm PIN --profile FILE@SHA256 [--json]
  kuku rescue history PIN --profile FILE@SHA256 [--json]
  kuku settle --profile FILE@SHA256 --transaction ID --intent-sha SHA256 --terminal-sha SHA256
  kuku train FIRST [SECOND] --expected BASE --key ID --profile FILE@SHA256 [--actor NAME] [--width 1] [--copy-second-onto FIRST]
  kuku train status --ticket SHA256 --profile FILE@SHA256
  kuku train recover --ticket SHA256 --head SHA256 --profile FILE@SHA256
  kuku train export --ticket SHA256 --profile FILE@SHA256
  kuku land [COMMIT_OR_JJ_NAME] [--wait[=DURATION]] [--expected BASE_OR_JJ_NAME] [--profile FILE@SHA256] [--actor NAME] [--review-approval REF] [--check EXTRA ...] [--compare-check TREE@SHA256] [--json]
  kuku qualify [--profile FILE@SHA256] [--expected TIP_OR_JJ_NAME] [--actor NAME] [--check EXTRA ...] [--json]
  kuku config export
  kuku config import FILE
  kuku stones submit --repository NAME --git-dir DIR --candidate COMMIT --expected TIP [--line NAME] [--request-id ID] [--git FILE] [--config FILE] [--json]
  kuku stones query --repository NAME --request-id ID [--line NAME] [--config FILE] [--json]
  kuku stones reconcile --request-id ID [--abandon] [--json]
  kuku stones reconcile --list [--json]
  kuku stones receive
  kuku rollback --to GOOD_OR_JJ_NAME [--expected TIP_OR_JJ_NAME] [--profile FILE@SHA256] [--actor NAME] [--check EXTRA ...] [--json]
  kuku doctor [--profile FILE@SHA256] [--json]
  kuku doctor --cargo-root DIR [--proxy-sha256 HEX --closure-sha256 HEX] [--json]
  kuku status [--profile FILE@SHA256] [--json]
  kuku version [--json] [--buildinfo FILE@SHA256]
  kuku verify-release --dir DIR --pubkey HEX_OR_FILE [--second-key FINGERPRINT_OR_FILE] [--tag TAG] [--json]
  kuku scan --detect [--json]
  kuku scan --init-config FILE [--config FILE | --preset recommended|strict|offline] [--scanners LIST] [--human-review=true|false] [--api-verify=true|false] [--json]
  kuku scan [--dir DIR] [--config FILE | --preset recommended|strict|offline] [--scanners LIST] [--human-review=true|false] [--api-verify=true|false] [--out FILE] [--json]
  kuku check-user audit --user NAME [--group GROUP] [--home DIR] [--socket PATH] [--setuid-socket PATH] [--setuid-check ID ...] [--json]
  kuku check-user render-units --user NAME --caller-group GROUP --home DIR --runner FILE [--group GROUP] [--socket PATH] [--setuid-socket PATH] [--setuid-check ID ...] [--memory-max LIMIT] [--runtime-max DURATION] [--json]
  ` + receiptExportSynopsis + `
  ` + receiptVerifySynopsis + `
  ` + receiptKeygenSynopsis + `
  ` + receiptSignSynopsis + `
  kuku help [COMMAND [SUBCOMMAND ...]]
  kuku help exits

Advanced:
  kuku local-git review --setup FILE@SHA256
  kuku local-git init --setup FILE@SHA256 --git-sha256 HEX --generation HEX
  kuku local-git status --profile FILE@SHA256
  kuku local-git check --profile FILE@SHA256 --actor NAME --expected BASE --candidate COMMIT [--restore GOOD]
  kuku local-git land --profile FILE@SHA256 --actor NAME --expected BASE --candidate COMMIT
  kuku local-git rollback --profile FILE@SHA256 --actor NAME --expected BASE --candidate COMMIT --restore GOOD
  kuku local-git receipt --profile FILE@SHA256 --request ID
  kuku local-git verify --profile FILE@SHA256 --receipt FILE@SHA256 --actor NAME --expected BASE --candidate COMMIT --tree TREE [--restore GOOD]
  kuku local-git reconcile --profile FILE@SHA256 --request ID --operator NAME [--abandon]
  kuku jj [--profile FILE@SHA256] [--override REASON] -- ARGV
  kuku git [--profile FILE@SHA256] [--override REASON] -- ARGV
  kuku shim install [--dir DIR] [--json]
  kuku shim print-dir [--dir DIR]
  kuku shim status [--dir DIR] [--json]
  kuku shim exec (jj|git) -- ARGV
  kuku workset list [--profile FILE@SHA256] [--json]
  kuku workset create NAME [--profile FILE@SHA256] --purpose TEXT [--destination trunk|bough/NAME | --bough NAME] [--json]
  kuku workset collect NAME [--profile FILE@SHA256] [--json] COMMIT [COMMIT ...]
  kuku workset drop NAME [--profile FILE@SHA256] (--member ID | --commit COMMIT | --index N) [--json]
  kuku workset replace NAME [--profile FILE@SHA256] --member OLD --with NEW [--json]
  kuku workset compose NAME [--profile FILE@SHA256] --expected TIP [--preview] [--json]
  kuku workset show NAME [--profile FILE@SHA256] [--json]
  kuku workset promote NAME [--profile FILE@SHA256] [--commit COMMIT | --compose] --expected TIP [--actor NAME] [--check EXTRA ...] [--json]
  kuku workset close NAME [--profile FILE@SHA256] [--force] [--json]
  kuku workset reconcile NAME --record SHA256 [--profile FILE@SHA256] [--json]
  kuku branch list [--profile FILE@SHA256] [--json]
  kuku branch create NAME [--profile FILE@SHA256] --purpose TEXT [--destination trunk|bough/NAME | --bough NAME] [--json]
  kuku branch collect NAME [--profile FILE@SHA256] [--json] COMMIT [COMMIT ...]
  kuku branch drop NAME [--profile FILE@SHA256] (--member ID | --commit COMMIT | --index N) [--json]
  kuku branch replace NAME [--profile FILE@SHA256] --member OLD --with NEW [--json]
  kuku branch compose NAME [--profile FILE@SHA256] --expected TIP [--preview] [--json]
  kuku branch show NAME [--profile FILE@SHA256] [--json]
  kuku branch promote NAME [--profile FILE@SHA256] [--commit COMMIT | --compose] --expected TIP [--actor NAME] [--check EXTRA ...] [--json]
  kuku branch close NAME [--profile FILE@SHA256] [--force] [--json]
  kuku branch reconcile NAME --record SHA256 [--profile FILE@SHA256] [--json]
  kuku leaf open NAME --profile FILE@SHA256 --purpose TEXT [--revision COMMIT | --attach-bough NAME] [--json]
  kuku leaf inspect NAME --profile FILE@SHA256 [--json]
  kuku leaf close NAME --profile FILE@SHA256 [--json]
  kuku next example
  kuku next capture --queue DIR --plans DIR --qualifications DIR [--last N | --train ID] [--include-paths]
  kuku next explain (--input FILE | --queue DIR [--last N | --train ID] [--plan FILE [--qualification FILE]]) [--json]
  kuku next stack --input FILE [--before FILE] [--json]
  kuku next isolate --input FILE [--trials FILE] [--max-trials N] [--budget-ms N] [--json]
  kuku next simulate --input FILE [--widths 1,2,4] [--summary] [--json]
  kuku next attest --artifact FILE --manifest FILE --recipe FILE
  kuku next verify --statement FILE --artifact FILE --manifest FILE --recipe FILE [--json]
  kuku next compare --left FILE --right FILE [--json]

Checks run as the current user in private clean copies. Isolation defaults to off.
Policy comes from the exact base's .kuku/policy.json when present; otherwise
--policy applies for bootstrap, or a configured/selected local profile supplies
its consented check. Explicit Git inputs alone never load local settings.
Check defaults to @- against main in a configured project; explicit commit and
base inputs must be full lowercase SHA-1 IDs in a complete local store.
Land defaults to @- onto main; each jj name is resolved once, displayed and pinned.
The check result is advice, never a landing receipt. Check changes no refs or guard records.
Land uses a pinned settings generation and the source-owned guard engine. Local
mode runs all configured checks in private committed copies; --check only adds
checks. It preserves original workspaces, including dirty bytes, and moves only
the selected protected line. Rollback checks a new descendant restoring GOOD's
full tree; it never rewinds history. Use --isolation at setup to select a boundary.
Init retains explicit local executable byte pins, not package-signature claims.
No command activates another installation. Stones submit sends committed objects
to the configured host; LANDED requires that host's bound terminal receipt.
Exit codes depend on the command. Run kuku help exits for the full guide.
Stones exits: 0 completed, 1 REFUSED, 2 BLOCKED, 3 RECONCILED,
4 off, unavailable or UNCERTAIN. Usage errors exit 64.
Next reports exit 0 on successful output, even on HOLD or RED.
Next verify and compare exit 1 on mismatch. No Next result grants approval.
`

var version = unstampedVersion
var sourceCommit string

func helpText() string {
	return usage
}

func main() {
	ctx, stop := commandContext()
	defer stop()
	os.Exit(runInvocation(ctx, os.Args[0], os.Args[1:], os.Stdout, os.Stderr))
}

// commandContext is cancelled by an interrupt or termination signal. Because
// this process handles those signals itself, its guard-owned children leave
// the foreground process group and stop by this context alone.
func commandContext() (context.Context, context.CancelFunc) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	return helpers.WithOwnProcessGroup(ctx), stop
}

func run(ctx context.Context, args []string, out, stderr io.Writer) int {
	if len(args) == 0 {
		return writeHelp(out, stderr, overview())
	}
	if text, ok := requestedHelp(args); ok {
		return writeHelp(out, stderr, text)
	}
	if args[0] == "help" {
		return invalidHelp(stderr, args)
	}
	if args[0] == "rescue" {
		return rescue.RunLocal(ctx, args, out, stderr)
	}
	if args[0] == "train" || args[0] == "settle" {
		return runTrainCommand(ctx, args, out, stderr)
	}
	if args[0] == "next" {
		return runNext(ctx, args[1:], out, stderr)
	}
	if args[0] == "local-git" {
		return runLocalGit(ctx, args[1:], out, stderr)
	}
	if args[0] == "stones" {
		return runStones(ctx, args[1:], out, stderr)
	}
	if args[0] == "config" {
		return runConfig(args[1:], out, stderr)
	}
	if args[0] == "doctor" || args[0] == "status" {
		return runDiagnostics(ctx, args, out, stderr)
	}
	if len(args) > 0 && (args[0] == "jj" || args[0] == "git") {
		return runDirectCommand(ctx, args, out, stderr)
	}
	if len(args) > 0 && args[0] == "shim" {
		return runShim(ctx, args[1:], out, stderr)
	}
	if len(args) > 0 && (args[0] == "branch" || args[0] == "workset" || args[0] == "leaf") {
		return runWorkCommand(ctx, args, out, stderr)
	}
	if len(args) > 0 && args[0] == "init" {
		return runInit(ctx, args[1:], out, stderr)
	}
	if args[0] == "bough" || publicBoughTarget(args) {
		return runPublicBough(ctx, args, out, stderr)
	}
	if len(args) > 0 && (args[0] == "land" || args[0] == "rollback" || args[0] == "qualify") {
		return runProfileCommand(ctx, args, out, stderr)
	}
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		if _, err := fmt.Fprint(out, helpText()); err != nil {
			return reportWriteFailure(stderr, err)
		}
		return 0
	}
	if len(args) > 0 && args[0] == "version" {
		return runVersion(args[1:], out, stderr)
	}
	if len(args) > 0 && args[0] == "verify-release" {
		return runVerifyRelease(args[1:], out, stderr)
	}
	if len(args) > 0 && args[0] == "scan" {
		return runScan(ctx, args[1:], out, stderr)
	}
	if len(args) > 0 && args[0] == "check-user" {
		return runCheckUser(args[1:], out, stderr)
	}
	if len(args) > 0 && args[0] == "receipt" {
		return runReceipt(args[1:], out, stderr)
	}
	if args[0] != "check" {
		return usageRefusal(stderr, "unknown command: "+args[0], "run kuku help and use a documented command")
	}
	fs := flag.NewFlagSet("check", flag.ContinueOnError)

	fs.SetOutput(io.Discard)
	gitDir := fs.String("git-dir", "", "local Git directory")
	commit := fs.String("commit", "", "full candidate commit ID")
	base := fs.String("base", "", "full base commit ID")
	policy := fs.String("policy", "", "bootstrap policy FILE@SHA256")
	reference := fs.String("profile", "", "use the local profile's execution PATH and tool pins")
	compare := fs.String("compare-check", "", "compare with a previous check input identity TREE@SHA256")
	isolationFlag := fs.String("isolation", "", "check isolation boundary: off, env, unshare, or bwrap")
	asJSON := fs.Bool("json", false, "JSON advice report")
	if err := fs.Parse(args[1:]); err != nil {
		if err == flag.ErrHelp {
			return writeHelp(out, stderr, commandHelp("check"))
		}
		return usageRefusal(stderr, err.Error(), "run kuku check --help and use only the documented flags and values")
	}
	if fs.NArg() != 0 {
		return usageRefusal(stderr, "check does not accept positional arguments", "remove positional arguments and pass inputs through the documented flags")
	}
	var emptyExplicit bool
	fs.Visit(func(f *flag.Flag) {
		if (f.Name == "git-dir" && *gitDir == "") || (f.Name == "commit" && *commit == "") || (f.Name == "base" && *base == "") || (f.Name == "profile" && *reference == "") || (f.Name == "compare-check" && *compare == "") {
			emptyExplicit = true
		}
	})
	if emptyExplicit {
		return usageRefusal(stderr, "check inputs cannot be empty", "supply a value or omit the flag to use project defaults")
	}
	if *compare != "" && !kukucheck.ValidIdentity(*compare) {
		return usageRefusal(stderr, "invalid --compare-check", "pass an exact CHECK_IDENTITY value TREE@SHA256")
	}
	req := kukucheck.Request{GitDir: *gitDir, Commit: *commit, Base: *base, Policy: *policy, PATH: os.Getenv("PATH"), Compare: *compare}
	usedProjectInference := *gitDir == "" || *commit == "" || *base == ""
	if usedProjectInference || *reference != "" {
		err := inferCheckInputs(ctx, &req, *reference, stderr)
		if err != nil {
			if fix := kukulocal.ToolRemedy(err); fix != "" {
				report := kukucheck.NewReport()
				report.Code, report.Message, report.Fix = "TOOL_UNAVAILABLE", err.Error(), fix
				report.Issues = append(report.Issues, kukucheck.Issue{Code: report.Code, Message: report.Message, Fix: fix})
				return writeAdvice(ctx, report, *asJSON, out, stderr)
			}
			if errors.Is(err, errNoCheckProject) {
				return usageRefusal(stderr, "check needs a configured project or explicit --git-dir, --commit and --base", "run kuku init or supply the three inputs explicitly")
			}
			if _, writeErr := fmt.Fprintf(stderr, "kuku: CHECK_INFERENCE_REFUSED: %q\nfix: inspect the project setup and retry, or pass all three check inputs explicitly\n", diagnosticError(err)); writeErr != nil {
				return reportWriteFailure(stderr, writeErr)
			}
			return 4
		}
	}
	var checkIso *kukupolicy.CheckIsolationPolicy
	if *isolationFlag != "" {
		checkIso = &kukupolicy.CheckIsolationPolicy{Mode: *isolationFlag}
		if err := checkIso.Validate(true); err != nil {
			return usageRefusal(stderr, err.Error(), "pass --isolation off, env, unshare, or bwrap")
		}
	}
	req.Isolation = checkIso
	report := kukucheck.Run(ctx, req)
	return writeAdvice(ctx, report, *asJSON, out, stderr)
}

func writeAdvice(ctx context.Context, report kukucheck.Report, asJSON bool, out, stderr io.Writer) int {
	var err error
	if asJSON {
		err = json.NewEncoder(out).Encode(report)
	} else {

		if report.Code == "REVISION_INVALID" {
			report.Fix = `pass full IDs from jj log --no-graph -r main -T commit_id and jj log --no-graph -r @- -T commit_id; symbolic revisions are not accepted`
			for i := range report.Issues {
				if report.Issues[i].Code == report.Code {
					report.Issues[i].Fix = report.Fix
				}
			}
		}
		err = kukucheck.WriteText(out, report)
	}
	if err != nil {
		return reportWriteFailure(stderr, err)
	}
	if ctx.Err() != nil {
		return 130
	}
	return report.ExitCode()
}

func usageRefusal(stderr io.Writer, message, fix string) int {
	if _, err := fmt.Fprintf(stderr, "kuku: USAGE_INVALID: %s\nfix: %s\nRun kuku help for commands and options.\n", strconv.QuoteToGraphic(message), fix); err != nil {
		return reportWriteFailure(stderr, err)
	}
	return 64
}

func writeRefusal(stderr io.Writer, code string, err error, fix string) int {
	if _, writeErr := fmt.Fprintf(stderr, "kuku: %s: %q\nfix: %s\n", code, err.Error(), fix); writeErr != nil {
		return reportWriteFailure(stderr, writeErr)
	}
	return 1
}

func reportWriteFailure(stderr io.Writer, err error) int {
	fmt.Fprintln(stderr, "kuku: REPORT_WRITE_FAILED:", strconv.QuoteToGraphic(err.Error()), "\nfix: provide a writable output destination")
	return 4
}
