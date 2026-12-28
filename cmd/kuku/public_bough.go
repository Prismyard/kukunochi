package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/prismyard/kukunochi/internal/boughpublic"
	"github.com/prismyard/kukunochi/internal/bundle"
	"github.com/prismyard/kukunochi/internal/kukufold"
	"github.com/prismyard/kukunochi/internal/kukulocal"
	"github.com/prismyard/kukunochi/internal/kukuproject"
	"github.com/prismyard/kukunochi/internal/plan"
	"github.com/prismyard/kukunochi/internal/qualification"
	guardruntime "github.com/prismyard/kukunochi/internal/runtime"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
)

var publicBoughName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)

func boughHelp() string {
	return `
Local Boughs require a trusted portable project or --profile FILE@SHA256.
Use an independent project with Stones off. The local lifecycle requires
proof that the project was never enrolled. A Stones host line is separate.

Write a wall in an existing private directory outside the repository. Pass
the printed FILE@SHA256 to create. List and show inspect retained state.
Use kuku check --bough NAME for the checks required by the wall and changes.
Local Bough checks require the fixed offline bubblewrap boundary with a
writable private copy. They accept no --isolation override.
Land with kuku land --bough NAME --expected HEAD. This moves only the Bough.
Fold integrates it into the primary line. Use full lowercase commit IDs for
--expected and --expected-main. Inspect the new Head with kuku bough show NAME.
Retire requires that head. Add --cascade with the exact Formation SHA256
from show to close eligible attached leaves. A held leaf blocks retirement.

An error can follow a change. Save the record even on failure. Recover with
the original --record FILE@SHA256 and the same profile. If the primary
bookmark may have moved, stop new landings and inspect kuku bough show NAME.
Do not repeat the fold. Recovery cannot rewrite a PARTIAL receipt.
If reporting fails, the command may exit 4.
`
}

type publicBoughArgs struct {
	action, name, profile, output, wall, record string
	cascade, commit, expected, main, base       string
	actor, reviewApproval                       string
	scopes, checks                              []string
	json                                        bool
}

// Option values in primary commands, including --check shell text, are data.
func publicBoughTarget(args []string) bool {
	switch args[0] {
	case "land", "check", "qualify", "rollback":
	default:
		return false
	}
	for i := 1; i < len(args); i++ {
		switch args[i] {
		case "--bough":
			return true
		case "--profile", "--expected", "--actor", "--review-approval", "--check", "--to", "--git-dir", "--commit", "--base", "--policy":
			i++
		}
	}
	return false
}

func parsePublicBough(args []string) (p publicBoughArgs, err error) {
	if len(args) == 0 || len(args) > 32768 {
		return p, errors.New("missing or excessive public Bough arguments")
	}
	p.action, args = args[0], args[1:]
	if p.action == "bough" {
		if len(args) < 1 {
			return p, errors.New("a Bough action is required")
		}
		p.action, args = args[0], args[1:]
		switch p.action {
		case "wall":
			if len(args) < 1 || args[0] != "new" {
				return p, errors.New("expected bough wall new NAME")
			}
			args = args[1:]
		case "list", "show", "create", "fold", "retire", "recover":
		default:
			return p, fmt.Errorf("BOUGH_UNSUPPORTED: %q", p.action)
		}
		if p.action != "list" {
			if len(args) == 0 || !publicBoughName.MatchString(args[0]) {
				return p, errors.New("a valid project-local Bough name is required")
			}
			p.name, args = args[0], args[1:]
		}
	} else if p.action != "land" && p.action != "check" {
		return p, fmt.Errorf("BOUGH_UNSUPPORTED: %q", p.action)
	}
	allowed := map[string]string{
		"wall": "--scope --check --output", "create": "--wall --scope --expected-main",
		"land": "--bough --expected --actor --review-approval", "check": "--bough --commit --base",
		"fold": "--expected --expected-main", "retire": "--expected --cascade", "recover": "--record",
	}
	options := strings.Fields(allowed[p.action] + " --profile --json")
	seen := make(map[string]bool)
	for len(args) > 0 {
		opt := args[0]
		args = args[1:]
		if p.action == "land" && opt != "" && opt[0] != '-' && p.commit == "" {
			p.commit = opt
			continue
		}
		if !slices.Contains(options, opt) || seen[opt] && opt != "--scope" && opt != "--check" {
			return p, fmt.Errorf("unexpected or repeated argument %q for %s", opt, p.action)
		}
		seen[opt] = true
		if opt == "--json" {
			p.json = true
			continue
		}
		if len(args) == 0 || args[0] == "" || strings.HasPrefix(args[0], "--") {
			return p, fmt.Errorf("missing value for %s", opt)
		}
		value := args[0]
		args = args[1:]
		if opt == "--wall" || opt == "--record" || opt == "--profile" {
			if _, err := state.ParseReference(value); err != nil {
				return p, fmt.Errorf("%s: %w", opt, err)
			}
		}
		switch opt {
		case "--profile":
			p.profile = value
		case "--output":
			p.output = value
		case "--wall":
			p.wall = value
		case "--record":
			p.record = value
		case "--cascade":
			if !state.Hex(value, 64) {
				return p, errors.New("cascade requires exact formation SHA256")
			}
			p.cascade = value
		case "--expected":
			p.expected = value
		case "--actor":
			p.actor = value
		case "--review-approval":
			if !kukulocal.ValidReviewApproval(value) {
				return p, errors.New("invalid --review-approval value")
			}
			p.reviewApproval = value
		case "--expected-main":
			p.main = value
		case "--commit":
			p.commit = value
		case "--base":
			p.base = value
		case "--bough":
			p.name = value
		case "--check":
			p.checks = append(p.checks, value)
		case "--scope":
			if p.action == "wall" {
				value = strings.TrimSuffix(value, "/")
			}
			p.scopes = append(p.scopes, value)
		}
	}
	if p.action != "list" && !publicBoughName.MatchString(p.name) {
		return p, errors.New("a valid Bough name is required")
	}
	if p.action == "wall" && (len(p.checks) == 0 || len(p.scopes) == 0 || !filepath.IsAbs(p.output) || filepath.Clean(p.output) != p.output || p.output == "/") {
		return p, errors.New("wall new requires --scope, --check and a canonical absolute --output")
	}
	if p.action == "create" && p.wall == "" || p.action == "retire" && p.expected == "" || p.action == "recover" && p.record == "" {
		return p, fmt.Errorf("missing required argument for %s", p.action)
	}
	slices.Sort(p.scopes)
	slices.Sort(p.checks)
	return p, nil
}

// Trusted reads the exact retained binding. When kuku.toml is absent from the
// workspace (for example after `kuku init --check` or before kuku.toml is
// committed), it falls back to the repository's custody-verified execution-home
// anchor. Creating or reconciling a project remains a separate user operation.
func publicBoughReference(reference string) (string, error) {
	if reference == "" {
		workspace, err := projectDirectory()
		if err != nil {
			return "", err
		}
		repo, err := kukulocal.ProjectRepository(workspace)
		if err != nil {
			return "", err
		}
		_, raw, err := kukuproject.Read(filepath.Join(workspace, kukuproject.Name))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				if anchored, anchorErr := kukuproject.AnchoredProfile(repo); anchorErr == nil {
					return anchored, nil
				}
				return "", &publicBoughDiagnosticError{
					code:  "PROJECT_CONFIG_REFUSED",
					cause: errors.New("kuku.toml is absent from this workspace and no retained project profile was found"),
					fix:   "pass --profile FILE@SHA256 from kuku init, or run kuku init here to write kuku.toml",
				}
			}
			return "", err
		}
		reference, err = kukuproject.Trusted(repo, raw)
		if err != nil {
			return "", &publicBoughDiagnosticError{
				code:  "PROJECT_CONFIG_REFUSED",
				cause: fmt.Errorf("existing project trust required: %w", err),
				fix:   "pass --profile FILE@SHA256, or run kuku land or kuku init here to review and trust kuku.toml",
			}
		}
	}
	return reference, nil
}

func publicBoughProfile(reference string) (settings.Configuration, error) {
	ref, err := state.ParseReference(reference)
	if err != nil {
		return settings.Configuration{}, err
	}
	cfg, err := settings.Load(ref)
	if err != nil {
		return settings.Configuration{}, err
	}
	d := cfg.View()
	if d.Policy != "wild" || d.Mode() != settings.LandingLocal || d.RepositoryIdentity == nil {
		return settings.Configuration{}, errors.New("public Boughs require a physical project binding and portable local policy")
	}
	return cfg, settings.VerifyRepositoryIdentity(d.Roots.Repository, *d.RepositoryIdentity)
}

func publicCheckSets(d settings.DTO) []string {
	sets := make([]string, 0, len(d.Qualification.CheckSets))
	for _, set := range d.Qualification.CheckSets {
		sets = append(sets, set.Name)
	}
	slices.Sort(sets)
	return sets
}

func validatePublicWall(w boughpublic.Wall, p publicBoughArgs, d settings.DTO) error {
	if w.Bough != p.name || p.name == d.Lines().Primary || len(p.scopes) > 0 && !slices.Equal(p.scopes, w.Scope) {
		return errors.New("Bough name or scope assertion differs from the selected wall")
	}
	sets := publicCheckSets(d)
	for _, check := range w.Checks {
		if _, found := slices.BinarySearch(sets, check); !found {
			return fmt.Errorf("unknown check set %q; available: %s", check, strings.Join(sets, ", "))
		}
	}
	return nil
}

func writePublicWall(p publicBoughArgs, d settings.DTO) (reference string, err error) {
	w := boughpublic.Wall{Bough: p.name, Checks: p.checks, Scope: p.scopes, Schema: "kukunochi.bough-wall.v1"}
	raw, err := boughpublic.EncodeWall(w)
	if err != nil {
		return "", err
	}
	if err := validatePublicWall(w, p, d); err != nil {
		return "", err
	}
	dir := filepath.Dir(p.output)
	if _, workspace, err := kukulocal.CallerDirectory(dir, ""); err != nil {
		return "", &publicBoughDiagnosticError{
			code:  "BOUGH_WALL_INCOMPLETE",
			cause: fmt.Errorf("wall output %q must be outside project workspaces: %w", p.output, err),
			fix:   "choose a private --output path outside any Git or Jujutsu repository (not under the enclosing repository named above)",
		}
	} else if workspace != "" {
		return "", &publicBoughDiagnosticError{
			code:  "BOUGH_WALL_INCOMPLETE",
			cause: fmt.Errorf("wall output %q (in %q) must be outside project workspace %q", p.output, dir, workspace),
			fix:   "choose a private --output path outside any Git or Jujutsu repository (not inside the workspace named above)",
		}
	}

	roots := d.Roots
	if err := state.ValidateRoot(p.output, []string{roots.Repository, roots.Boughs, roots.Receipts, roots.State, roots.Install, roots.Plans, roots.Workspaces}); err != nil {
		return "", err
	}
	store, err := state.OpenExistingWriter(dir, nil)
	if err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, store.Close()) }()
	if err := store.PublishPrivate(filepath.Base(p.output), raw); err != nil {
		return "", err
	}
	return p.output + "@" + state.Digest(raw), nil
}

func readPublicWall(p publicBoughArgs, d settings.DTO) (boughpublic.Wall, error) {
	ref, err := state.ParseReference(p.wall)
	if err != nil {
		return boughpublic.Wall{}, err
	}
	raw, err := state.ReadPrivate(filepath.Dir(ref.Path), filepath.Base(ref.Path), boughpublic.WallLimit)
	if err != nil {
		raw, err = ref.Read(boughpublic.WallLimit)
	}
	if err != nil || state.Digest(raw) != ref.SHA256 {
		return boughpublic.Wall{}, errors.Join(errors.New("pinned private wall unavailable or changed"), err)
	}
	w, err := boughpublic.DecodeWall(raw)
	if err != nil {
		return w, err
	}
	return w, validatePublicWall(w, p, d)
}

type publicBoughRow struct {
	Name       string                 `json:"name"`
	Generation boughpublic.Generation `json:"generation"`
	Scope      []string               `json:"scope"`
	WallSHA256 string                 `json:"wall_sha256"`
	Checks     []string               `json:"checks"`
	Phase      string                 `json:"phase"`
	Epoch      uint64                 `json:"epoch"`
	Head       string                 `json:"head,omitempty"`
	Operation  string                 `json:"operation"`
	Record     string                 `json:"record"`
	Recovery   string                 `json:"recovery,omitempty"`
}

func publicBoughInspection(row boughpublic.Live, roots boughpublic.Roots) publicBoughRow {
	sha := row.Event.IntentSHA256
	record := filepath.Join(roots.Boughs, "public-v1", "requests", sha+".json") + "@" + sha
	r := publicBoughRow{
		Name: row.Formation.Name, Generation: row.Key, Scope: row.Formation.Scope, WallSHA256: row.Formation.WallSHA256,
		Checks: row.Wall.Checks, Phase: row.Event.Phase, Epoch: row.Event.Epoch, Head: row.Event.Head,
		Operation: row.Intent.Kind, Record: record,
	}
	if r.Phase != "complete" {
		quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'" }
		r.Recovery = "kuku bough recover " + r.Name + " --record " + quote(record) + " --profile " + quote(row.Intent.ProfileReference)
	}
	return r
}

func renderPublicBoughs(p publicBoughArgs, snapshot boughpublic.Snapshot, roots boughpublic.Roots, out io.Writer) error {
	seq, anchor := snapshot.Version()
	if anchor == "" {
		return errors.New("a complete captured snapshot is required")
	}
	rows := []publicBoughRow{}
	for _, v := range snapshot.Generations() {
		if p.action == "list" || v.Formation.Name == p.name {
			rows = append(rows, publicBoughInspection(v, roots))
		}
	}
	if p.action == "show" && len(rows) != 1 {
		return fmt.Errorf("no current nonterminal generation named %q; historical recovery requires its exact retained record", p.name)
	}
	if p.json {
		return json.NewEncoder(out).Encode(struct {
			Sequence uint64           `json:"sequence"`
			Anchor   string           `json:"anchor_sha256"`
			Boughs   []publicBoughRow `json:"boughs"`
		}{seq, anchor, rows})
	}
	if len(rows) == 0 {
		_, err := fmt.Fprintln(out, "No nonterminal Boughs.")
		return err
	}
	for _, r := range rows {
		if _, err := fmt.Fprintf(out, "%s  %s  %s  epoch %d\n", r.Name, r.Generation.BoughID, r.Phase, r.Epoch); err != nil {
			return err
		}
		if p.action == "show" {
			if _, err := fmt.Fprintf(out, "Formation %s\nHead %s\nScope %q\nWall %s\nChecks %q\nOperation %s\nRecord %q\n", r.Generation.FormationSHA256, r.Head, r.Scope, r.WallSHA256, r.Checks, r.Operation, r.Record); err != nil {
				return err
			}
		}
		if r.Recovery != "" {
			if _, err := fmt.Fprintln(out, r.Recovery); err != nil {
				return err
			}
		}
	}
	return nil
}

var errPublicFoldHeld = errors.New("BOUGH_FOLD_HELD: public fold and fold recovery are held before initiation; native fold admission has not been accepted")

// Keep an explicit pre-runtime refusal for unavailable composition and tests.
func holdPublicFoldRuntime(context.Context, settings.Configuration, boughpublic.Roots) (kukufold.Engine, func() error, error) {
	return kukufold.Engine{}, nil, errPublicFoldHeld
}

var publicFoldRuntime = kukufold.OpenRuntime

// The observer binds both inputs, the native Bough head and the admitted
// execution policy to one operation without snapshotting the caller. OFF
// requires containment for the observer's own children as well as the checks.
type publicCheckObservation struct {
	Operation, Head, ExecutionSHA256 string
	Base, Candidate                  *bundle.PortableTree
}

var observePublicCheck = observePublicCheckRuntime

func runPublicCheck(ctx context.Context, p publicBoughArgs, cfg settings.Configuration, row boughpublic.Live, streams guardruntime.Streams) error {
	if observePublicCheck == nil {
		return errors.New("check held: a single admitted operation covering the Bough head, both inputs and execution policy is required")
	}
	commit := p.commit
	if commit == "" {
		commit = "@-"
	}
	base := p.base
	if base == "" {
		base = row.Event.Head
	}
	observation, err := observePublicCheck(ctx, cfg, row, commit, base)
	if err != nil {
		return err
	}
	if !state.Hex(observation.Operation, 128) || !state.Hex(observation.Head, 40) || observation.Base == nil || observation.Candidate == nil {
		return errors.New("incomplete Bough check observation")
	}
	if observation.Head != row.Event.Head {
		return errors.New("BOUGH_TIP_CHANGED: observed head differs from the captured generation")
	}
	policy, err := plan.ProfileDigest(cfg.View().Qualification)
	if err != nil || policy != row.Formation.QualificationPolicySHA256 || observation.ExecutionSHA256 != row.Formation.ExecutionSHA256 {
		return errors.New("selected check policy differs from the formation")
	}
	if state.Hex(base, 40) && observation.Base.Commit() != base || state.Hex(commit, 40) && observation.Candidate.Commit() != commit {
		return errors.New("substituted Bough check inputs")
	}
	if _, err := fmt.Fprintf(streams.Stderr, "kuku: pinned candidate=%s base=%s operation=%s\n", observation.Candidate.Commit(), observation.Base.Commit(), observation.Operation); err != nil {
		return err
	}
	candidate := observation.Candidate
	run, outcome := kukulocal.RunPublicBoughChecks(ctx, cfg, kukulocal.BoughCheckRequest{
		Bases: []*bundle.PortableTree{observation.Base}, Candidate: candidate,
		Expected: kukulocal.BoughCheckTree{Commit: candidate.Commit(), Tree: candidate.Tree(), ManifestSHA256: candidate.Digest()},
		WallSets: [][]string{row.Wall.Checks},
	}, guardruntime.Streams{Stderr: streams.Stderr, Stdout: streams.Stderr})
	if p.json {
		err = json.NewEncoder(streams.Stdout).Encode(run)
	} else if outcome == nil {
		_, err = fmt.Fprintf(streams.Stdout, "All %d selected checks passed for %s.\n", len(run.Results), candidate.Commit())
	}
	return errors.Join(outcome, err)
}

func runPublicFold(ctx context.Context, p publicBoughArgs, cfg settings.Configuration, roots boughpublic.Roots, key boughpublic.Generation, streams guardruntime.Streams) error {
	if publicFoldRuntime == nil {
		return errPublicFoldHeld
	}
	engine, closeRuntime, err := publicFoldRuntime(ctx, cfg, roots)
	if err != nil {
		if closeRuntime != nil {
			err = errors.Join(err, closeRuntime())
		}
		return err
	}
	if closeRuntime == nil {
		return errors.New("fold runtime has no owned close operation")
	}
	engine.Configuration, engine.Roots, engine.ProfileReference, engine.Streams = cfg, roots, p.profile, streams
	var result kukufold.FoldResult
	if p.action == "recover" {
		ref, parseErr := state.ParseReference(p.record)
		if parseErr != nil {
			return errors.Join(parseErr, closeRuntime())
		}
		result, err = engine.Recover(ctx, p.name, key, ref)
	} else {
		result, err = engine.Fold(ctx, kukufold.FoldRequest{Name: p.name, ExpectedBough: p.expected, ExpectedMain: p.main})
	}
	if closeErr := closeRuntime(); closeErr != nil {
		err = errors.Join(err, closeErr)
		result.State = "HELD"
	}
	return writeFoldResult(p, result, streams.Stdout, err)
}

func writeFoldResult(p publicBoughArgs, result kukufold.FoldResult, out io.Writer, outcome error) error {

	if result.State == "" && result.Record == "" && outcome != nil {
		return outcome
	}
	if outcome != nil && (result.State == "COMPLETE" || result.State == "NO_OP") {
		result.State = "HELD"
	}
	var err error
	if p.json {
		err = json.NewEncoder(out).Encode(result)
	} else {
		_, err = fmt.Fprintf(out, "%s %s  phase=%s primary=%q primary_proven=%t record=%q\n", p.name, result.State, result.Phase, result.Primary, result.PrimaryProven, result.Record)
		if err == nil && result.Receipt != "" {
			_, err = fmt.Fprintf(out, "Receipt: %s\n", result.Receipt)
		}
	}
	err = errors.Join(outcome, err)

	held := errors.Is(outcome, kukufold.ErrPrimaryReceiptHeld)
	if held || errors.Is(outcome, kukufold.ErrPrimaryMoveUncertain) {
		fix := "Stop new landings. Do not rerun the fold or move bookmarks by hand. Keep the exact record, profile and receipts. Inspect kuku bough show " + p.name + " using the original profile. "
		if held {
			fix += "Repeating kuku bough recover cannot rewrite a PARTIAL receipt or supply a missing one. Ask a maintainer to review the record."
		} else {
			fix += "Once the original command exits, use kuku bough recover only with the original record and profile. It cannot rewrite a PARTIAL receipt."
		}
		return &publicBoughDiagnosticError{code: "BOUGH_INCOMPLETE", cause: err, fix: fix}
	}
	return err
}

func retainedPublicOperation(ctx context.Context, p publicBoughArgs, roots boughpublic.Roots, snapshot boughpublic.Snapshot) (boughpublic.Live, error) {
	ref, err := state.ParseReference(p.record)
	if err != nil || ref.Path != filepath.Join(roots.Boughs, "public-v1", "requests", ref.SHA256+".json") {
		return boughpublic.Live{}, errors.New("recover requires the original private request reference")
	}
	data, err := ref.Read(boughpublic.RecordLimit)
	if err != nil {
		return boughpublic.Live{}, err
	}
	var i boughpublic.Intent
	if err := json.Unmarshal(data, &i); err != nil {
		return boughpublic.Live{}, err
	}
	row, _, fault := boughpublic.ReadRetainedOperation(ctx, roots, snapshot, i.Bough, ref.SHA256)
	if fault != nil {
		return boughpublic.Live{}, fault
	}
	if row.Key != i.Bough || row.Intent != i || row.Formation.Name != p.name || row.Event.IntentSHA256 != ref.SHA256 || row.Intent.ProfileReference != p.profile {
		return boughpublic.Live{}, errors.New("retained operation differs from selected generation, profile or name")
	}
	return row, nil
}

func runPublicBoughAction(ctx context.Context, p publicBoughArgs, cfg settings.Configuration, streams guardruntime.Streams) error {
	d := cfg.View()
	if d.StonesMode() == settings.StonesOff {
		ctx = qualification.RequireOffDescendantContainment(ctx)
	}
	if p.name == d.Lines().Primary {
		return errors.New("the primary line cannot be selected as a Bough")
	}
	var wall boughpublic.Wall
	var err error
	if p.action == "create" {
		if wall, err = readPublicWall(p, d); err != nil {
			return err
		}
	}
	roots, snapshot, err := kukulocal.PublicBoughSnapshot(ctx, cfg)
	if err != nil {
		if uninit := diagnoseUninitializedPublicBoughs(ctx, cfg, p.profile, p.action, err); uninit != nil {
			return uninit
		}
		return err
	}
	switch p.action {
	case "list", "show":
		return renderPublicBoughs(p, snapshot, roots, streams.Stdout)
	case "fold":

		return runPublicFold(ctx, p, cfg, roots, boughpublic.Generation{}, streams)
	case "land":

		return runPublicBoughLand(ctx, p, cfg, roots, boughpublic.Generation{}, streams)
	case "retire":
		return runPublicBoughRetire(ctx, p, cfg, roots, boughpublic.Generation{}, streams)
	case "create":
		if err := boughpublic.CheckCreate(snapshot, p.name, wall.Scope); err != nil {
			return err
		}
		return runPublicCreate(ctx, p, cfg, roots, wall, boughpublic.Generation{}, streams)
	case "recover":
		row, err := retainedPublicOperation(ctx, p, roots, snapshot)
		if err != nil {
			return err
		}
		if row.Intent.Kind == "fold" {
			return runPublicFold(ctx, p, cfg, roots, row.Key, streams)
		}
		if row.Intent.Kind == "create" {
			return runPublicCreate(ctx, p, cfg, roots, boughpublic.Wall{}, row.Key, streams)
		}
		if row.Intent.Kind == "land" {
			return runPublicBoughLand(ctx, p, cfg, roots, row.Key, streams)
		}
		if row.Intent.Kind == "retire" {
			return runPublicBoughRetire(ctx, p, cfg, roots, row.Key, streams)
		}
		return fmt.Errorf("original %s operation retained at phase %s; native chronology required for recovery", row.Intent.Kind, row.Event.Phase)
	}
	var selected *boughpublic.Live
	for _, v := range snapshot.Generations() {
		if v.Formation.Name == p.name {
			selected = &v
			break
		}
	}
	if selected == nil {
		return fmt.Errorf("no current nonterminal generation named %q", p.name)
	}
	if selected.Event.Phase != "complete" {
		return fmt.Errorf("original operation incomplete; %s", publicBoughInspection(*selected, roots).Recovery)
	}
	switch p.action {
	case "check":
		return runPublicCheck(ctx, p, cfg, *selected, streams)
	default:
		return errors.New("unsupported public Bough action")
	}
}

func boughFailure(diag io.Writer, code string, err error, fix string) int {
	if _, writeErr := fmt.Fprintf(diag, "kuku: %s: %q\nfix: %s\n", code, err.Error(), fix); writeErr != nil {
		return reportWriteFailure(diag, writeErr)
	}
	return 1
}

func runPublicBough(ctx context.Context, args []string, out, diag io.Writer) int {
	p, err := parsePublicBough(args)
	if err != nil {
		return usageRefusal(diag, err.Error(), "run kuku help bough, kuku help check or kuku help land")
	}

	if (p.action == "land" || p.expected != "") && !state.Hex(p.expected, 40) {
		return boughFailure(diag, "BOUGH_TIP_REQUIRED", fmt.Errorf("%s requires an exact expected Bough head", p.action),
			"pass --expected with the full lowercase Head from kuku bough show "+p.name+" for the same profile")
	}
	if p.main != "" && !state.Hex(p.main, 40) {
		return boughFailure(diag, "BOUGH_TIP_REQUIRED", errors.New("--expected-main requires an exact primary head"),
			"inspect kuku status --profile FILE@SHA256 and pass the full lowercase primary commit ID")
	}
	p.profile, err = publicBoughReference(p.profile)
	var cfg settings.Configuration
	if err == nil {
		cfg, err = publicBoughProfile(p.profile)
	}
	if err != nil {
		var diagErr *publicBoughDiagnosticError
		if errors.As(err, &diagErr) {
			return boughFailure(diag, diagErr.code, diagErr.cause, diagErr.fix)
		}
		return boughFailure(diag, "PROJECT_CONFIG_REFUSED", err, "pass --profile FILE@SHA256 from kuku init, or run kuku init here")
	}
	d := cfg.View()

	if d.StonesMode() != settings.StonesOff {
		return boughFailure(diag, "BOUGH_STONES_HELD", errors.New("local Boughs require Stones off"),
			"use an independent, never-enrolled project for local Boughs. Keep the existing enrollment intact")
	}
	if p.action == "wall" {
		var ref string
		ref, err = writePublicWall(p, d)
		if err == nil {
			sets := publicCheckSets(d)
			if p.json {
				err = json.NewEncoder(out).Encode(struct {
					Wall   string   `json:"wall"`
					Checks []string `json:"available_check_sets"`
				}{ref, sets})
			} else {
				_, err = fmt.Fprintf(out, "%s\nAvailable check sets: %s\n", ref, strings.Join(sets, ", "))
			}
			if err != nil {
				return reportWriteFailure(diag, err)
			}
			return 0
		}
	} else {
		err = runPublicBoughAction(ctx, p, cfg, guardruntime.Streams{Stdout: out, Stderr: diag})
		if err == nil {
			return 0
		}
	}
	var diagErr *publicBoughDiagnosticError
	if errors.As(err, &diagErr) {
		return boughFailure(diag, diagErr.code, diagErr.cause, diagErr.fix)
	}
	if errors.Is(err, qualification.ErrOffDescendantContainmentUnavailable) || strings.Contains(err.Error(), "OFF_DESCENDANT_CONTAINMENT_UNAVAILABLE") {
		code := "BOUGH_INCOMPLETE"
		if p.action == "check" || p.action == "list" || p.action == "show" {
			code = "BOUGH_REFUSED"
		}
		return boughFailure(diag, code, err, "local Bough checks require Linux with bubblewrap (bwrap) installed at a root-owned path; install bubblewrap and run the command again")
	}

	switch p.action {
	case "list", "show":
		return boughFailure(diag, "BOUGH_REFUSED", err, "verify the original profile and its retained Bough records")
	case "check":
		return boughFailure(diag, "BOUGH_REFUSED", err, "inspect the head, scope and checks with kuku bough show "+p.name+" using the same profile")
	case "wall":
		return boughFailure(diag, "BOUGH_WALL_INCOMPLETE", err, "inspect the output path and check sets before writing a new wall")
	case "retire":
		return boughFailure(diag, "BOUGH_INCOMPLETE", err, "inspect the Bough and its attached leaves. Recover only with the original record and profile")
	default:
		return boughFailure(diag, "BOUGH_INCOMPLETE", err, "inspect kuku bough show "+p.name+" using the original profile. Recover only with the original record")
	}
}
