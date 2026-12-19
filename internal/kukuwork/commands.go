package kukuwork

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strconv"

	"github.com/prismyard/kukunochi/internal/kukubranch"
	"github.com/prismyard/kukunochi/internal/kukuleaf"
	"github.com/prismyard/kukunochi/internal/kukulocal"
	"github.com/prismyard/kukunochi/internal/roommaintenance"
	guardruntime "github.com/prismyard/kukunochi/internal/runtime"
)

const Usage = `Usage:
  kuku branch create NAME --profile FILE@SHA256 --purpose TEXT [--json]
  kuku branch collect NAME --profile FILE@SHA256 [--json] COMMIT [COMMIT ...]
  kuku branch show NAME --profile FILE@SHA256 [--json]
  kuku branch promote NAME --profile FILE@SHA256 --commit COMMIT --expected TIP [--actor NAME] [--check EXTRA ...] [--json]
  kuku branch reconcile NAME --record SHA256 --profile FILE@SHA256 [--json]
  kuku leaf open NAME --profile FILE@SHA256 --purpose TEXT [--revision COMMIT | --attach-bough NAME] [--json]
  kuku leaf inspect NAME --profile FILE@SHA256 [--json]
  kuku leaf close NAME --profile FILE@SHA256 [--ack-boot BOOT_ID --ack-uninspectable PID@START_TICKS ...] [--json]
`

type Hooks struct {
	Admit          kukulocal.AdmissionFactory
	Promote        kukubranch.Promote
	LandedRecovery roommaintenance.LandedRecovery
}

func Run(ctx context.Context, args []string, streams guardruntime.Streams, hooks Hooks) int {
	return run(ctx, args, nil, streams, hooks)
}

func RunLocked(ctx context.Context, reference string, args []string, streams guardruntime.Streams, hooks Hooks) int {
	return run(ctx, args, &reference, streams, hooks)
}

type checks []string

func (v *checks) String() string { return "" }
func (v *checks) Set(value string) error {
	*v = append(*v, value)
	return nil
}

type onceFlag struct {
	flag.Value
	name string
	set  bool
}

func (v *onceFlag) Set(value string) error {
	if v.set {
		return fmt.Errorf("duplicate --%s", v.name)
	}
	v.set = true
	return v.Value.Set(value)
}
func (v *onceFlag) IsBoolFlag() bool {
	boolean, ok := v.Value.(interface{ IsBoolFlag() bool })
	return ok && boolean.IsBoolFlag()
}

func run(ctx context.Context, args []string, locked *string, streams guardruntime.Streams, hooks Hooks) int {
	if streams.Stdout == nil {
		streams.Stdout = io.Discard
	}
	if streams.Stderr == nil {
		streams.Stderr = io.Discard
	}
	if locked != nil && *locked == "" {
		return usageRefusal(streams.Stderr, "installed work commands require a locked profile", "invoke the installed guard shim carrying its exact profile reference")
	}
	if len(args) == 2 && (args[1] == "--help" || args[1] == "-h") {
		if _, err := io.WriteString(streams.Stdout, Usage); err != nil {
			return reportWriteFailure(streams.Stderr, err)
		}
		return 0
	}
	if len(args) < 3 {
		return usageRefusal(streams.Stderr, "branch and leaf need an action and a neutral name", "run kuku --help")
	}
	kind, action, name := args[0], args[1], args[2]
	fs := flag.NewFlagSet(kind+" "+action, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	initialReference := ""
	if locked != nil {
		initialReference = *locked
	}
	reference := fs.String("profile", initialReference, "immutable settings reference")
	asJSON := fs.Bool("json", false, "JSON result")
	var attach, purpose, revision, candidate, expected, actor, ackBoot, record string
	var extraChecks checks
	var acknowledgments checks
	switch kind + "/" + action {
	case "branch/create":
		fs.StringVar(&purpose, "purpose", "", "purpose of the group")
	case "branch/collect", "branch/show", "leaf/inspect":
	case "leaf/close":
		fs.StringVar(&ackBoot, "ack-boot", "", "exact observed boot identity")
		fs.Var(&acknowledgments, "ack-uninspectable", "acknowledge only this uninspectable process generation for this close")
	case "branch/promote":
		fs.StringVar(&candidate, "commit", "", "exact candidate containing all collected work")
		fs.StringVar(&expected, "expected", "", "exact protected line tip")
		fs.StringVar(&actor, "actor", "local", "descriptive caller label")
		fs.Var(&extraChecks, "check", "additional check")
	case "branch/reconcile":
		fs.StringVar(&record, "record", "", "exact SHA-256 of the unresolved branch record")
	case "leaf/open":
		fs.StringVar(&attach, "attach-bough", "", "explicit Bough name for retirement membership")
		fs.StringVar(&revision, "revision", "", "exact source revision")
		fs.StringVar(&purpose, "purpose", "", "purpose of the workspace")
	default:
		return usageRefusal(streams.Stderr, "unsupported branch or leaf action", "run kuku --help")
	}
	fs.VisitAll(func(option *flag.Flag) {
		if option.Name != "check" && option.Name != "ack-uninspectable" {
			option.Value = &onceFlag{Value: option.Value, name: option.Name}
		}
	})
	if err := fs.Parse(args[3:]); err != nil {
		if err == flag.ErrHelp {
			if _, err := io.WriteString(streams.Stderr, Usage); err != nil {
				return reportWriteFailure(streams.Stderr, err)
			}
			return 0
		}
		return usageRefusal(streams.Stderr, err.Error(), "run kuku --help and put options before collected commit IDs")
	}
	if kind+"/"+action != "branch/collect" && fs.NArg() != 0 {
		return usageRefusal(streams.Stderr, "unexpected positional arguments", "run kuku --help")
	}
	if locked != nil && *reference != *locked {
		return usageRefusal(streams.Stderr, "--profile cannot override the installed handoff profile", "omit --profile or supply the exact installed profile reference")
	}
	if kind == "branch" {
		return kukubranch.Run(ctx, *reference, kukubranch.Request{Action: action, Name: name, Purpose: purpose, Candidate: candidate, Expected: expected, Actor: actor, RecordSHA256: record, Commits: fs.Args(), Checks: extraChecks}, *asJSON, streams, hooks.Admit, hooks.Promote)
	}
	return kukuleaf.Run(ctx, *reference, kukuleaf.Request{AttachBough: attach, Action: action, Name: name, Revision: revision, Purpose: purpose, AckBoot: ackBoot, Acknowledge: acknowledgments}, *asJSON, streams, hooks.Admit, hooks.LandedRecovery)
}

func usageRefusal(stderr io.Writer, message, fix string) int {
	if _, err := fmt.Fprintf(stderr, "kuku: USAGE_INVALID: %s\nfix: %s\n%s", strconv.QuoteToGraphic(message), fix, Usage); err != nil {
		return reportWriteFailure(stderr, err)
	}
	return 64
}

func reportWriteFailure(stderr io.Writer, err error) int {
	fmt.Fprintln(stderr, "kuku: REPORT_WRITE_FAILED:", strconv.QuoteToGraphic(err.Error()), "\nfix: provide a writable output destination")
	return 4
}

