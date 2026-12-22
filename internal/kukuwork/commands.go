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
  kuku leaf open NAME [--profile FILE@SHA256] --purpose TEXT [--revision COMMIT | --attach-bough NAME] [--json]
  kuku leaf inspect NAME [--profile FILE@SHA256] [--json]
  kuku leaf close NAME [--profile FILE@SHA256] [--ack-boot BOOT_ID --ack-uninspectable PID@START_TICKS ...] [--json]
`

type Hooks struct {
	Admit           kukulocal.AdmissionFactory
	Promote         kukubranch.Promote
	LandedRecovery  roommaintenance.LandedRecovery
	DiscoverProfile func() (string, error)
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
	if len(args) < 2 {
		return usageRefusal(streams.Stderr, "workset/branch and leaf need an action", "run kuku --help")
	}
	displayKind, action := args[0], args[1]
	kind := displayKind
	if kind == "workset" {
		kind = "branch"
	}
	isList := kind == "branch" && action == "list"
	var name string
	flagArgs := args[2:]
	if !isList {
		if len(args) < 3 {
			return usageRefusal(streams.Stderr, "workset/branch and leaf need an action and a neutral name", "run kuku --help")
		}
		name = args[2]
		flagArgs = args[3:]
	}
	fs := flag.NewFlagSet(displayKind+" "+action, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	initialReference := ""
	if locked != nil {
		initialReference = *locked
	}
	reference := fs.String("profile", initialReference, "immutable settings reference")
	asJSON := fs.Bool("json", false, "JSON result")
	var attach, purpose, destination, bough, member, withCommit, revision, candidate, expected, actor, ackBoot, record string
	var index int
	var compose, preview, force bool
	var extraChecks checks
	var acknowledgments checks
	switch kind + "/" + action {
	case "branch/list":
	case "branch/create":
		fs.StringVar(&purpose, "purpose", "", "purpose of the group")
		fs.StringVar(&destination, "destination", "", "destination (trunk or bough/NAME)")
		fs.StringVar(&bough, "bough", "", "destination bough name shorthand")
	case "branch/collect", "branch/show", "leaf/inspect":
	case "branch/drop":
		fs.StringVar(&member, "member", "", "member commit ID or unambiguous prefix")
		fs.StringVar(&candidate, "commit", "", "exact member commit ID")
		fs.IntVar(&index, "index", 0, "1-based member index")
	case "branch/replace":
		fs.StringVar(&member, "member", "", "existing member commit ID or unambiguous prefix")
		fs.StringVar(&withCommit, "with", "", "exact replacement commit ID")
	case "branch/compose":
		fs.StringVar(&expected, "expected", "", "exact protected line tip")
		fs.BoolVar(&preview, "preview", false, "compose and check survival without persisting state or keeping commits")
	case "branch/close":
		fs.BoolVar(&force, "force", false, "allow closing an unpromoted workset with collected members")
	case "leaf/close":
		fs.StringVar(&ackBoot, "ack-boot", "", "exact observed boot identity")
		fs.Var(&acknowledgments, "ack-uninspectable", "acknowledge only this uninspectable process generation for this close")
	case "branch/promote":
		fs.StringVar(&candidate, "commit", "", "exact candidate containing all collected work")
		fs.StringVar(&expected, "expected", "", "exact protected line tip")
		fs.StringVar(&actor, "actor", "local", "descriptive caller label")
		fs.BoolVar(&compose, "compose", false, "compose collected members onto --expected before promoting")
		fs.Var(&extraChecks, "check", "additional check")
	case "branch/reconcile":
		fs.StringVar(&record, "record", "", "exact SHA-256 of the unresolved branch record")
	case "leaf/open":
		fs.StringVar(&attach, "attach-bough", "", "explicit Bough name for retirement membership")
		fs.StringVar(&revision, "revision", "", "exact source revision")
		fs.StringVar(&purpose, "purpose", "", "purpose of the workspace")
	default:
		return usageRefusal(streams.Stderr, "unsupported workset/branch or leaf action", "run kuku --help")
	}
	fs.VisitAll(func(option *flag.Flag) {
		if option.Name != "check" && option.Name != "ack-uninspectable" {
			option.Value = &onceFlag{Value: option.Value, name: option.Name}
		}
	})
	if err := fs.Parse(flagArgs); err != nil {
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
	visited := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })
	if kind+"/"+action == "branch/create" && destination != "" && bough != "" && destination != "bough/"+bough {
		return usageRefusal(streams.Stderr, "--destination and --bough conflict", "supply either --destination trunk|bough/NAME or --bough NAME")
	}
	if kind+"/"+action == "branch/drop" {
		selectors := 0
		if visited["member"] {
			selectors++
		}
		if visited["commit"] {
			selectors++
		}
		if visited["index"] {
			selectors++
		}
		if selectors != 1 || (visited["index"] && index <= 0) {
			return usageRefusal(streams.Stderr, "drop requires exactly one of --member, --commit, or positive --index", "run kuku --help")
		}
	}
	if kind+"/"+action == "branch/replace" && (member == "" || withCommit == "") {
		return usageRefusal(streams.Stderr, "replace requires both --member and --with", "run kuku --help")
	}
	if kind+"/"+action == "branch/promote" && compose && candidate != "" {
		return usageRefusal(streams.Stderr, "--compose and --commit cannot both be set", "supply --compose to combine collected commits or --commit to promote an existing candidate")
	}
	if locked != nil && *reference != *locked {
		return usageRefusal(streams.Stderr, "--profile cannot override the installed handoff profile", "omit --profile or supply the exact installed profile reference")
	}
	if locked == nil && visited["profile"] && *reference == "" {
		return usageRefusal(streams.Stderr, "--profile cannot be empty", "omit --profile to discover the configured project or supply FILE@SHA256")
	}
	if locked == nil && !visited["profile"] && *reference == "" {
		if hooks.DiscoverProfile != nil {
			discovered, err := hooks.DiscoverProfile()
			if err != nil {
				fmt.Fprintf(streams.Stderr, "kuku: PROJECT_CONFIG_REFUSED: %q\nfix: run from a trusted kuku init project or pass --profile FILE@SHA256\n", err.Error())
				return 1
			}
			*reference = discovered
		}
	}
	if kind == "branch" {
		return kukubranch.Run(ctx, *reference, kukubranch.Request{
			Action:       action,
			Name:         name,
			Purpose:      purpose,
			Destination:  destination,
			Bough:        bough,
			Member:       member,
			With:         withCommit,
			Index:        index,
			Candidate:    candidate,
			Expected:     expected,
			Actor:        actor,
			RecordSHA256: record,
			Commits:      fs.Args(),
			Checks:       extraChecks,
			Compose:      compose,
			Preview:      preview,
			Force:        force,
		}, *asJSON, streams, hooks.Admit, hooks.Promote)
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

