package kukulocal

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/prismyard/kukunochi/internal/boughpublic"
	"github.com/prismyard/kukunochi/internal/bundle"
	"github.com/prismyard/kukunochi/internal/jj"
	"github.com/prismyard/kukunochi/internal/land"
	"github.com/prismyard/kukunochi/internal/plan"
	"github.com/prismyard/kukunochi/internal/qualification"
	"github.com/prismyard/kukunochi/internal/rawtree"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/refcas"
	guardruntime "github.com/prismyard/kukunochi/internal/runtime"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
)

var ErrPublicBoughObservation = errors.New("PUBLIC_BOUGH_OBSERVATION_HELD")

func RunPublicBoughChecks(ctx context.Context, cfg settings.Configuration, req BoughCheckRequest, streams guardruntime.Streams) (BoughCheckRun, error) {
	if ctx == nil {
		return BoughCheckRun{}, ErrBoughCheckInput
	}
	if cfg.View().StonesMode() == settings.StonesOff {
		ctx = qualification.RequireOffDescendantContainment(ctx)
	}
	run, err := RunBoughChecks(ctx, cfg, req, streams)
	if err != nil {
		return run, err
	}
	return run, ValidatePublicBoughChecks(ctx, cfg, req, run)
}

func ValidatePublicBoughChecks(ctx context.Context, cfg settings.Configuration, req BoughCheckRequest, run BoughCheckRun) error {
	if ctx == nil {
		return ErrBoughCheckInput
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	d := cfg.View()
	candidate, valid := boughCheckTree(req.Candidate)
	policy, err := plan.ProfileDigest(d.Qualification)
	if err != nil || !valid || req.Expected != candidate || run.Candidate != candidate || run.ProfileSHA256 != cfg.Digest() || run.CheckProfileSHA256 != policy || len(req.Bases) < 1 || len(req.Bases) > MaxBoughCheckBases || len(req.WallSets) < 1 || len(req.WallSets) > MaxBoughCheckWalls {
		return errors.Join(ErrBoughCheckInput, errors.New("complete original qualification input binding differs"), err)
	}
	var bases []BoughCheckTree
	seen := map[BoughCheckTree]bool{}
	paths := map[string]bool{}
	for _, base := range req.Bases {
		id, ok := boughCheckTree(base)
		if !ok {
			return ErrBoughCheckInput
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		bases = append(bases, id)
		changed, err := localChangedPaths(base, req.Candidate)
		if err != nil {
			return err
		}
		for _, p := range changed {
			paths[p] = true
			if len(paths) > MaxBoughCheckChangedPaths {
				return ErrBoughCheckInput
			}
		}
	}
	if !reflect.DeepEqual(bases, run.Bases) {
		return errors.Join(ErrBoughCheckInput, errors.New("qualification comparison bases differ"))
	}
	ordered := make([]string, 0, len(paths))
	for p := range paths {
		ordered = append(ordered, p)
	}
	sort.Strings(ordered)
	references := 0
	knownSets := map[string]bool{}
	for _, set := range d.Qualification.CheckSets {
		knownSets[set.Name] = true
	}
	for _, sets := range req.WallSets {
		if len(sets) < 1 || len(sets) > MaxBoughCheckSetReferences-references {
			return ErrBoughCheckInput
		}
		references += len(sets)
		seenSets := map[string]bool{}
		for _, name := range sets {
			if !knownSets[name] || seenSets[name] {
				return ErrBoughCheckInput
			}
			seenSets[name] = true
		}
	}
	checks, err := qualification.SelectWallChecks(d.Qualification, req.WallSets, ordered)
	if err != nil {
		return err
	}
	if len(checks) < 1 || len(checks) > MaxBoughChecks {
		return ErrBoughCheckInput
	}
	environmentBound := map[string]bool{}
	for _, set := range d.Qualification.CheckSets {
		for _, check := range set.Checks {
			environmentBound[check.ID] = set.RequiresEnvironment
		}
	}
	want := make([]land.LocalCheckSpec, 0, len(checks))
	for _, check := range checks {
		if check.Execution != "local-static" || environmentBound[check.ID] {
			return ErrBoughCheckInput
		}
		want = append(want, land.LocalCheckSpec{ID: check.ID, Argv: append([]string(nil), check.Argv...), SHA256: check.SHA256})
	}
	if !reflect.DeepEqual(want, run.Specs) {
		return errors.Join(ErrBoughCheckInput, errors.New("qualification omitted or substituted a mandatory check"))
	}
	wallOmitted, err := qualification.OmittedWallChecks(d.Qualification, req.WallSets, ordered, checks)
	if err != nil {
		return err
	}
	var wantOmitted []receipt.LocalCheckOmitted
	if len(wallOmitted) > 0 {
		wantOmitted = make([]receipt.LocalCheckOmitted, 0, len(wallOmitted))
		for _, o := range wallOmitted {
			wantOmitted = append(wantOmitted, receipt.LocalCheckOmitted{ID: o.ID, Class: o.Class, Reason: o.Reason})
		}
	}
	if run.OmissionsStatus != receipt.PortableOmissionsRecorded || !reflect.DeepEqual(wantOmitted, run.ChecksOmitted) {
		return errors.Join(ErrBoughCheckInput, errors.New("qualification omitted-check record differs from complete selection"))
	}
	if err := receipt.ValidateLocalChecks(run.Specs, run.Results); err != nil {
		return err
	}
	for _, result := range run.Results {
		if result.Reuse != nil {
			return errors.Join(ErrBoughCheckInput, errors.New("public checks require fresh execution"))
		}
	}
	return verifyCheckInterpreters(ctx, d, run.Specs, run.Results)
}

type PublicBoughCheckObservation struct {
	Operation, Head, ExecutionSHA256 string
	Base, Candidate                  *bundle.PortableTree
}
type PublicBoughFoldObservation struct{ Operation, Main, Head string }

type PublicBoughInterpreter struct {
	ID     string `json:"id"`
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type PublicBoughExecution struct {
	CheckInterpreters         []PublicBoughInterpreter `json:"check_interpreters"`
	JJSHA256                  string                   `json:"jj_sha256"`
	JJVersion                 string                   `json:"jj_version"`
	LandingMode               string                   `json:"landing_mode"`
	QualificationPolicySHA256 string                   `json:"qualification_policy_sha256"`
	RunnerContract            string                   `json:"runner_contract"`
}

func PublicBoughExecutionDigest(cfg settings.Configuration) (string, error) {
	d := cfg.View()
	if !state.Hex(cfg.Digest(), 64) || d.Policy != "wild" || d.Mode() != settings.LandingLocal || d.JJ.Provenance != settings.LocalBytePin || d.Qualification.Qualification == nil || !d.Qualification.Qualification.Local {
		return "", errors.New("public execution requires the exact local profile")
	}
	if err := settings.VerifyLocalToolchain(cfg); err != nil {
		return "", err
	}
	policy, err := plan.ProfileDigest(d.Qualification)
	if err != nil {
		return "", err
	}
	path, err := cfg.ExecutionPath()
	if err != nil {
		return "", err
	}
	interpreters := map[string]PublicBoughInterpreter{}
	seen := map[string]land.LocalCheckSpec{}
	for _, set := range d.Qualification.CheckSets {
		for _, check := range set.Checks {
			spec := land.LocalCheckSpec{ID: check.ID, Argv: check.Argv, SHA256: check.SHA256}
			if old, ok := seen[check.ID]; ok {
				if !reflect.DeepEqual(old, spec) {
					return "", errors.New("check ID has conflicting execution inputs")
				}
				continue
			}
			seen[check.ID] = spec
			if err := toolDigestsFrom(context.Background()).verify(spec.Argv, spec.SHA256); err != nil {
				return "", err
			}
			argv, _, err := CheckCommand(check.Argv, []string{"PATH=" + path})
			if err != nil {
				return "", err
			}
			_, interpreter, code := qualification.AdviceCommand(argv)
			if code != "" {
				return "", errors.New("check interpreter cannot be resolved: " + code)
			}
			if pin, ok := d.CheckInterpreters[check.ID]; ok && pin.Path != interpreter {
				return "", errors.New("consented check interpreter path changed")
			}
			if interpreter != "" {
				sha, err := qualification.ExecutableDigest(interpreter)
				if err != nil {
					return "", err
				}
				if pin, ok := d.CheckInterpreters[check.ID]; ok && (pin.Path != interpreter || pin.SHA256 != sha) {
					return "", errors.New("consented check interpreter changed")
				}
				interpreters[check.ID] = PublicBoughInterpreter{ID: check.ID, Path: interpreter, SHA256: sha}
			}
		}
	}
	rows := make([]PublicBoughInterpreter, 0, len(interpreters))
	for _, row := range interpreters {
		rows = append(rows, row)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].ID < rows[j].ID })
	execution := PublicBoughExecution{CheckInterpreters: rows, JJSHA256: d.JJ.BinarySHA256, JJVersion: d.JJ.Version, LandingMode: string(d.Mode()), QualificationPolicySHA256: policy, RunnerContract: "public-committed-v1"}
	raw, err := state.Encode(execution)
	if err != nil {
		return "", err
	}
	return state.Digest(raw), nil
}

type PublicBoughObservation struct {
	mu            sync.RWMutex
	foldPrimaries sync.Map
	configuration settings.Configuration
	roots         boughpublic.Roots
	duties        boughpublic.DutyVerifier
	binding       *Binding
	native        *qualification.OffNative
	caller        string
	closed        bool
}

func NewPublicBoughObservation(ctx context.Context, cfg settings.Configuration, roots boughpublic.Roots, duties boughpublic.DutyVerifier) (_ *PublicBoughObservation, err error) {
	if ctx == nil || duties == nil || !state.Hex(cfg.Digest(), 64) {
		return nil, errors.Join(ErrPublicBoughObservation, errors.New("context, immutable configuration and independent duties required"))
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	d := cfg.View()
	if d.Policy != "wild" || d.Mode() != settings.LandingLocal || d.JJ.Provenance != settings.LocalBytePin || d.RepositoryIdentity == nil || d.JJGuards == nil || d.JJGuards.Git == nil || roots.State != d.Roots.State || roots.Boughs != d.Roots.Boughs {
		return nil, errors.Join(ErrPublicBoughObservation, errors.New("exact public local-byte-pin profile and roots required"))
	}
	raw, e := state.Encode(*d.RepositoryIdentity)
	if e != nil || roots.RepositorySHA256 != state.Digest(raw) {
		return nil, errors.Join(ErrPublicBoughObservation, errors.New("repository root identity differs"))
	}

	var native *qualification.OffNative
	if d.StonesMode() == settings.StonesOff {
		native, err = qualification.OpenOffNative(ctx, cfg)
		if err != nil {
			return nil, errors.Join(ErrPublicBoughObservation, err)
		}
		defer func() {
			if err != nil {
				err = errors.Join(err, native.Close())
			}
		}()
		ctx, err = native.Context(ctx)
		if err != nil {
			return nil, err
		}
	}
	binding, err := OpenConfiguration(ctx, cfg)
	if err != nil {
		return nil, errors.Join(ErrPublicBoughObservation, err)
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, binding.Close())
		}
	}()
	cwd, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	_, caller, err := CallerDirectory(cwd, d.Roots.Repository)
	if err != nil {
		return nil, err
	}
	if caller == "" {
		caller = d.Roots.Repository
	}
	return &PublicBoughObservation{configuration: cfg, roots: roots, duties: duties, binding: binding, native: native, caller: caller}, nil
}

func (o *PublicBoughObservation) Context(ctx context.Context) (context.Context, error) {
	if o == nil || ctx == nil {
		return nil, ErrPublicBoughObservation
	}
	o.mu.RLock()
	defer o.mu.RUnlock()
	if o.closed || o.binding == nil {
		return nil, ErrPublicBoughObservation
	}
	if o.native != nil {
		return o.native.Context(ctx)
	}
	return ctx, ctx.Err()
}
func (o *PublicBoughObservation) MutationContext(ctx context.Context, store *receipt.Store) (context.Context, error) {
	if o == nil || ctx == nil {
		return nil, ErrPublicBoughObservation
	}
	o.mu.RLock()
	defer o.mu.RUnlock()
	if o.closed || o.native == nil || o.binding == nil || store == nil || store.Root() != o.configuration.View().Roots.Receipts {
		return nil, ErrPublicBoughObservation
	}
	return o.native.MutationContext(ctx, store)
}
func (o *PublicBoughObservation) NativeExecution() *qualification.OffNative {
	if o == nil {
		return nil
	}
	o.mu.RLock()
	defer o.mu.RUnlock()
	if o.closed {
		return nil
	}
	return o.native
}
func (o *PublicBoughObservation) ConfigurationSHA256() string {
	if o == nil {
		return ""
	}
	o.mu.RLock()
	defer o.mu.RUnlock()
	if o.closed {
		return ""
	}
	return o.configuration.Digest()
}
func (o *PublicBoughObservation) Close() error {
	if o == nil {
		return nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed {
		return nil
	}
	o.closed = true
	if o.binding == nil {
		return nil
	}
	err := o.binding.Close()
	if o.native != nil {
		err = errors.Join(err, o.native.Close())
	}
	return err
}
func (o *PublicBoughObservation) ready(ctx context.Context) error {
	if o == nil || o.closed || o.binding == nil || ctx == nil {
		return errors.Join(ErrPublicBoughObservation, errors.New("public observation lifetime unavailable"))
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if o.native != nil {
		var err error
		ctx, err = o.native.Context(ctx)
		if err != nil {
			return err
		}
	}
	return o.binding.Recheck(ctx)
}

func publicBoughSelected(snapshot boughpublic.Snapshot, row boughpublic.Live) error {
	if _, digest := snapshot.Version(); digest == "" {
		return errors.New("complete independent public checkpoint required")
	}
	for _, actual := range snapshot.Generations() {
		if actual.Key == row.Key {
			if reflect.DeepEqual(actual, row) {
				return nil
			}
			return errors.New("exact generation event, policy or identity changed")
		}
	}
	return errors.New("exact public generation absent")
}
func (o *PublicBoughObservation) snapshot(ctx context.Context, row boughpublic.Live) (boughpublic.Snapshot, error) {
	s, f := boughpublic.ReadSnapshot(ctx, o.roots, o.duties)
	if f != nil {
		return boughpublic.Snapshot{}, f
	}
	return s, publicBoughSelected(s, row)
}

func (o *PublicBoughObservation) nativeSnapshot(ctx context.Context, row boughpublic.Live) error {
	s, f := boughpublic.ReadSnapshot(ctx, o.roots, o.duties)
	if f != nil {
		return f
	}
	raw, err := state.Encode(row.Intent)
	if err != nil {
		return err
	}
	actual, _, fault := boughpublic.ReadRetainedOperation(ctx, o.roots, s, row.Key, state.Digest(raw))
	if fault != nil {
		return fault
	}
	if actual.Intent != row.Intent || !reflect.DeepEqual(actual.Formation, row.Formation) || !reflect.DeepEqual(actual.Wall, row.Wall) {
		return errors.New("native original generation, intent or policy changed")
	}
	return nil
}
func (o *PublicBoughObservation) policy(row boughpublic.Live) error {
	d := o.configuration.View()
	p, e := plan.ProfileDigest(d.Qualification)
	execution, executionErr := PublicBoughExecutionDigest(o.configuration)
	if e != nil || executionErr != nil || row.Formation.QualificationPolicySHA256 != p || row.Formation.ExecutionSHA256 != execution || row.Formation.Primary != d.Lines().Primary || row.Formation.Bookmark != d.Lines().BoughPrefix+row.Formation.Name {
		return errors.Join(errors.New("formation execution, qualification or protected names differ from the admitted profile"), e, executionErr)
	}
	return nil
}
func (o *PublicBoughObservation) resolve(ctx context.Context, root, operation, expression string) (string, error) {
	raw, diagnostic, err := o.binding.Reader.QueryWithDiagnostics(ctx, root, operation, "log", "--no-graph", "-r", expression, "-T", `commit_id ++ "\n"`)
	if err != nil {
		return "", err
	}
	if len(diagnostic) != 0 {
		return "", &jj.ReadDiagnostics{Message: "public input read emitted diagnostics", Stderr: diagnostic}
	}
	if len(raw) != 41 || raw[40] != '\n' || !state.Hex(string(raw[:40]), 40) {
		return "", errors.New("public input must resolve to one exact clean commit")
	}
	return string(raw[:40]), nil
}
func publicBoughExpression(input string) (string, error) {
	if state.Hex(input, 40) {
		return "commit_id(" + input + ")", nil
	}
	if input == "@-" {
		return "@-", nil
	}
	return "", errors.New("public check input must be a full commit ID or @-")
}
func (o *PublicBoughObservation) immutable(ctx context.Context, operation string, ids []string, rooms []jj.RegisteredRoom) error {
	seen := map[string]bool{}
	for _, id := range ids {
		if !state.Hex(id, 40) {
			return errors.New("immutable input ID required")
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		for _, room := range rooms {
			if room.Target == id {
				return errors.New("a live workspace target cannot be an immutable public input")
			}
		}
		got, err := o.resolve(ctx, o.configuration.View().Roots.Repository, operation, "commit_id("+id+") & ~conflicts()")
		if err != nil || got != id {
			return errors.Join(errors.New("public input is mutable, conflicted or unavailable"), err)
		}
	}
	return nil
}

func (o *PublicBoughObservation) rooms(ctx context.Context, operation string) ([]jj.RegisteredRoom, error) {
	d := o.configuration.View()
	rooms, err := o.publicRooms(ctx, operation)
	if err != nil {
		return nil, err
	}
	if len(rooms) < 1 || len(rooms) > 1024 {
		return nil, errors.New("complete bounded workspace registry required")
	}
	defaultFound, callerFound := false, false
	for _, room := range rooms {
		if room.Root == nil || room.Conflict {
			return nil, errors.New("workspace root missing or a registered workspace is conflicted")
		}
		physical, err := ProjectRepository(*room.Root)
		if err != nil || physical != d.Roots.Repository {
			return nil, errors.Join(errors.New("workspace belongs to a different or unavailable physical store"), err)
		}
		defaultFound = defaultFound || room.Name == "default" && *room.Root == d.Roots.Repository
		if *room.Root == o.caller {
			callerFound = true
			if !room.Empty {
				return nil, errors.New("public caller must have a clean empty working-copy commit")
			}
			if err := o.physicalClean(ctx, operation, room); err != nil {
				return nil, err
			}
		}
	}
	if !defaultFound || !callerFound {
		return nil, errors.New("registered actual caller/default relation unavailable")
	}
	return rooms, nil
}
func (o *PublicBoughObservation) physicalClean(ctx context.Context, operation string, room jj.RegisteredRoom) error {
	if room.Root == nil {
		return errors.New("physical workspace root required")
	}
	d := o.configuration.View()
	facts, err := o.binding.Reader.RoomWorkingCopy(ctx, *room.Root, operation)
	if err != nil {
		return err
	}
	treeID, err := rawtree.ResolveTree(ctx, filepath.Join(d.Roots.Repository, ".git"), room.Target)
	if err != nil {
		return err
	}
	if facts.Tree != treeID {
		return errors.Join(errors.New("recorded workspace tree does not match its operation-pinned target"), err)
	}
	if err = checkBoughWorkspace(ctx, filepath.Join(d.Roots.Repository, ".git"), *room.Root, room.Target, facts.Patterns, o.binding.Reader.Env); err != nil {
		return err
	}
	after, err := o.binding.Reader.RoomWorkingCopy(ctx, *room.Root, operation)
	if err != nil || !reflect.DeepEqual(facts, after) {
		return errors.Join(errors.New("workspace recorded tree or sparse patterns changed during physical comparison"), err)
	}
	return nil
}

func checkBoughWorkspace(ctx context.Context, gitDir, workspace, commit string, patterns, env []string) error {
	_, err := rawtree.Check(ctx, rawtree.Options{
		GitDir: gitDir, Commit: commit, Workspace: workspace,
		ExcludeRoots: []string{".jj", ".git"}, Environment: env,
		SparsePaths: patterns, AllowTrackedIgnoreExtras: false,
	})
	return err
}

func (o *PublicBoughObservation) paired(ctx context.Context, operation, name string) (string, error) {
	root := o.configuration.View().Roots.Repository
	local, err := o.resolve(ctx, root, operation, "bookmarks(exact:"+strconv.Quote(name)+")")
	if err != nil {
		return "", err
	}
	git, err := o.resolve(ctx, root, operation, "remote_bookmarks(exact:"+strconv.Quote(name)+", exact:\"git\")")
	if err != nil || git != local {
		return "", errors.Join(errors.New("public protected JJ/Git pair differs"), err)
	}
	d := o.configuration.View()
	if d.JJGuards == nil || d.JJGuards.Git == nil {
		return "", errors.New("pinned physical Git observation required")
	}
	physical, err := refcas.ObservePhysicalGitRef(ctx, d.JJGuards.Git.Path, root, name)
	if err != nil || physical != local {
		return "", errors.Join(errors.New("physical protected Git reference differs from operation-pinned JJ pair"), err)
	}
	return local, nil
}

func publicBoughChanges(base, candidate *bundle.PortableTree) ([]boughpublic.Change, error) {
	return primaryStructuralDelta(base, candidate)
}
func publicBoughOwned(scope []string, changes []boughpublic.Change) error {
	for _, change := range changes {
		found := false
		for _, prefix := range scope {
			within := change.Path == prefix || strings.HasPrefix(change.Path, prefix+"/")
			ancestor := (change.BeforeType == "tree" || change.BeforeType == "absent") && (change.AfterType == "tree" || change.AfterType == "absent") && strings.HasPrefix(prefix, change.Path+"/")
			if within || ancestor {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("Bough input changes unowned path %q", change.Path)
		}
	}
	return nil
}
func (o *PublicBoughObservation) scopes(ctx context.Context, s boughpublic.Snapshot, row boughpublic.Live, main, bough string) error {
	git := filepath.Join(o.configuration.View().Roots.Repository, ".git")
	base, err := bundle.BuildPortable(ctx, git, row.Event.Base, 0)
	if err != nil {
		return err
	}
	head, err := bundle.BuildPortable(ctx, git, bough, 0)
	if err != nil {
		return err
	}
	delta, err := publicBoughChanges(base, head)
	if err != nil {
		return err
	}
	if err = publicBoughOwned(row.Formation.Scope, delta); err != nil {
		return err
	}
	if main != "" {
		primary, err := bundle.BuildPortable(ctx, git, main, 0)
		if err != nil {
			return err
		}
		delta, err = publicBoughChanges(base, primary)
		if err != nil {
			return err
		}
		return boughpublic.CheckPrimary(s, delta)
	}
	return nil
}

func (o *PublicBoughObservation) Check(ctx context.Context, row boughpublic.Live, commit, base string) (result PublicBoughCheckObservation, err error) {
	ctx, err = o.Context(ctx)
	if err != nil {
		return result, err
	}
	if o == nil {
		return result, ErrPublicBoughObservation
	}
	o.mu.RLock()
	defer o.mu.RUnlock()
	if err = o.ready(ctx); err != nil {
		return result, err
	}
	if err = o.policy(row); err != nil {
		return result, err
	}
	s, err := o.snapshot(ctx, row)
	if err != nil {
		return result, err
	}
	if row.Event.Phase != "complete" {
		return result, errors.New("public check requires a completed current generation")
	}
	ce, err := publicBoughExpression(commit)
	if err != nil {
		return result, err
	}
	be, err := publicBoughExpression(base)
	if err != nil {
		return result, err
	}
	reader := o.binding.Reader
	root := o.configuration.View().Roots.Repository
	op, err := reader.CaptureOperation(ctx, root)
	if err != nil {
		return result, err
	}
	rooms, err := o.rooms(ctx, op)
	if err != nil {
		return result, err
	}
	head, err := o.paired(ctx, op, row.Formation.Bookmark)
	if err != nil || head != row.Event.Head {
		return result, errors.Join(errors.New("Bough native head differs from current generation"), err)
	}
	candidate, err := o.resolve(ctx, o.caller, op, ce)
	if err != nil {
		return result, err
	}
	baseID, err := o.resolve(ctx, o.caller, op, be)
	if err != nil {
		return result, err
	}
	if err = o.immutable(ctx, op, []string{candidate, baseID, row.Event.Base, head}, rooms); err != nil {
		return result, err
	}
	git := filepath.Join(root, ".git")
	result.Candidate, err = bundle.BuildPortable(ctx, git, candidate, 0)
	if err != nil {
		return PublicBoughCheckObservation{}, err
	}
	result.Base, err = bundle.BuildPortable(ctx, git, baseID, 0)
	if err != nil {
		return PublicBoughCheckObservation{}, err
	}
	delta, err := publicBoughChanges(result.Base, result.Candidate)
	if err != nil {
		return PublicBoughCheckObservation{}, err
	}
	if err = publicBoughOwned(row.Formation.Scope, delta); err != nil {
		return PublicBoughCheckObservation{}, err
	}
	if err = o.finish(ctx, op, rooms, s, row); err != nil {
		return PublicBoughCheckObservation{}, err
	}
	result.Operation, result.Head = op, head
	result.ExecutionSHA256, err = PublicBoughExecutionDigest(o.configuration)
	if err != nil {
		return PublicBoughCheckObservation{}, err
	}
	return result, nil
}

func (o *PublicBoughObservation) preflightFoldDefault(ctx context.Context, operation string, rooms []jj.RegisteredRoom) error {
	for _, room := range rooms {
		if room.Name != "default" || room.Root == nil || *room.Root != o.configuration.View().Roots.Repository {
			continue
		}
		if *room.Root == o.caller {
			return nil
		}
		if err := o.physicalClean(ctx, operation, room); err != nil {
			return fmt.Errorf("could not verify a clean default workspace before fold reservation: %w. If a service writes here, move its output outside registered workspaces", err)
		}
		return nil
	}
	return errors.New("registered default workspace unavailable before fold reservation")
}

func (o *PublicBoughObservation) Capture(ctx context.Context, s boughpublic.Snapshot, row boughpublic.Live) (result PublicBoughFoldObservation, err error) {
	ctx, err = o.Context(ctx)
	if err != nil {
		return result, err
	}
	if o == nil {
		return result, ErrPublicBoughObservation
	}
	o.mu.RLock()
	defer o.mu.RUnlock()
	if err = o.ready(ctx); err != nil {
		return result, err
	}
	if err = publicBoughSelected(s, row); err != nil {
		return result, err
	}
	if err = o.policy(row); err != nil {
		return result, err
	}
	current, err := o.snapshot(ctx, row)
	if err != nil {
		return result, err
	}
	root := o.configuration.View().Roots.Repository
	reader := o.binding.Reader
	op, err := reader.CaptureOperation(ctx, root)
	if err != nil {
		return result, err
	}
	rooms, err := o.rooms(ctx, op)
	if err != nil {
		return result, err
	}
	main, err := o.paired(ctx, op, row.Formation.Primary)
	if err != nil {
		return result, err
	}
	head, err := o.paired(ctx, op, row.Formation.Bookmark)
	if err != nil || head != row.Event.Head {
		return result, errors.Join(errors.New("native Bough tip differs from exact generation"), err)
	}
	physical := ReadOnlyObserver(o.configuration, reader)
	p, err := physical.ObserveTip(ctx)
	if err != nil || p.Operation != op || p.Primary != main || p.Git != main {
		return result, errors.Join(errors.New("primary physical/operation observation changed"), err)
	}
	if err = o.immutable(ctx, op, []string{row.Event.Base, main, head}, rooms); err != nil {
		return result, err
	}
	if err = o.scopes(ctx, current, row, main, head); err != nil {
		return result, err
	}
	if err = o.preflightFoldDefault(ctx, op, rooms); err != nil {
		return result, err
	}
	if err = o.finish(ctx, op, rooms, current, row); err != nil {
		return result, err
	}
	return PublicBoughFoldObservation{Operation: op, Main: main, Head: head}, nil
}
func (o *PublicBoughObservation) finish(ctx context.Context, op string, rooms []jj.RegisteredRoom, s boughpublic.Snapshot, row boughpublic.Live) error {
	if err := o.binding.Recheck(ctx); err != nil {
		return err
	}
	now, err := o.binding.Reader.CaptureOperation(ctx, o.configuration.View().Roots.Repository)
	if err != nil || now != op {
		return errors.Join(errors.New("native operation changed during public capture"), err)
	}
	after, err := o.rooms(ctx, op)
	if err != nil || !reflect.DeepEqual(rooms, after) {
		return errors.Join(errors.New("workspace census changed during public capture"), err)
	}
	fresh, err := o.snapshot(ctx, row)
	if err != nil {
		return err
	}
	a, ah := s.Version()
	b, bh := fresh.Version()
	if a != b || ah != bh {
		return errors.New("public checkpoint changed during capture")
	}
	final, err := o.binding.Reader.CaptureOperation(ctx, o.configuration.View().Roots.Repository)
	if err != nil || final != op {
		return errors.Join(errors.New("native operation changed before public observation completed"), err)
	}
	return nil
}

func (o *PublicBoughObservation) Recheck(ctx context.Context, s boughpublic.Snapshot, row boughpublic.Live, i boughpublic.Intent, phase string) (bool, error) {
	var contextErr error
	ctx, contextErr = o.Context(ctx)
	if contextErr != nil {
		return false, contextErr
	}
	if o == nil {
		return false, ErrPublicBoughObservation
	}
	o.mu.RLock()
	defer o.mu.RUnlock()
	if err := o.ready(ctx); err != nil {
		return false, err
	}
	if err := publicBoughSelected(s, row); err != nil {
		return false, err
	}
	if err := o.policy(row); err != nil {
		return false, err
	}
	current, err := o.snapshot(ctx, row)
	if err != nil {
		return false, err
	}
	rotated := i.Epoch != ^uint64(0) && row.Event.Epoch == i.Epoch+1 && row.Event.Base == i.Candidate && row.Event.Head == i.Candidate && (row.Event.Phase == "successor_proven" || row.Event.Phase == "complete" || row.Event.Phase == "hold")
	if i.Kind != "fold" || i.Bough != row.Key || i.ProjectID != row.Formation.ProjectID || i.ProfileSHA256 != o.configuration.Digest() || !state.Hex(i.Observation, 128) || i.Epoch != row.Event.Epoch && !rotated {
		return false, errors.New("fold original identity, profile or epoch differs")
	}
	profileRef, refErr := state.ParseReference(i.ProfileReference)
	if refErr != nil || profileRef.SHA256 != o.configuration.Digest() {
		return false, errors.New("fold immutable profile reference differs")
	}
	retainedProfile, profileErr := settings.Load(profileRef)
	if profileErr != nil || retainedProfile.Digest() != o.configuration.Digest() {
		return false, errors.Join(profileErr, errors.New("original fold profile is missing or changed"))
	}
	if phase == "begin" {
		raw, err := state.Encode(row.Event)
		if err != nil || row.Event.Phase != "complete" || i.PreviousEvent != state.Digest(raw) {
			return false, errors.New("fold begin does not bind the exact completed predecessor")
		}
	} else if row.Intent != i {
		return false, errors.New("fold recheck cannot substitute another original intent")
	}
	switch phase {
	case "begin", "primary", "primary_initiated", "primary_proven", "epoch_closed", "successor", "successor_initiated", "successor_proven", "complete":
	default:
		return false, errors.New("unknown fold recheck phase")
	}
	root := o.configuration.View().Roots.Repository
	reader := o.binding.Reader
	op, err := reader.CaptureOperation(ctx, root)
	if err != nil {
		return false, err
	}
	rooms, err := o.rooms(ctx, op)
	if err != nil {
		return false, err
	}
	for _, target := range []struct{ name, before, after string }{{row.Formation.Primary, i.ExpectedMain, i.Candidate}, {row.Formation.Bookmark, i.ExpectedBough, i.Candidate}} {
		steps, err := reader.ProtectedTransitions(ctx, root, i.Observation, op, target.name)
		if err != nil {
			return false, err
		}
		tip, err := o.paired(ctx, op, target.name)
		if err != nil {
			return false, err
		}
		allow := phase != "begin" && phase != "primary_initiated" && (target.name == row.Formation.Primary || phase == "successor" || phase == "successor_proven" || phase == "complete")
		if len(steps) > 1 || len(steps) == 0 && tip != target.before || len(steps) == 1 && (!allow || steps[0].LocalTrunk != target.after || steps[0].GitTrunk != target.after || tip != target.after) {
			return false, errors.New("fold protected history has a third, ABA or unexpected phase movement")
		}
	}
	if err = o.immutable(ctx, op, []string{row.Event.Base, i.ExpectedMain, i.ExpectedBough}, rooms); err != nil {
		return false, err
	}
	scopeMain, scopeHead := i.ExpectedMain, i.ExpectedBough
	if rotated {
		scopeMain, scopeHead = i.Candidate, i.Candidate
	}
	if err = o.scopes(ctx, current, row, scopeMain, scopeHead); err != nil {
		return false, err
	}
	if phase == "begin" {
		if err = o.preflightFoldDefault(ctx, op, rooms); err != nil {
			return false, err
		}
	}
	if err = o.finish(ctx, op, rooms, current, row); err != nil {
		return false, err
	}

	return o.configuration.View().StonesMode() != settings.StonesOff, nil
}

func (o *PublicBoughObservation) NativeObserver(ctx context.Context, row boughpublic.Live) (land.Observer, error) {
	var contextErr error
	ctx, contextErr = o.Context(ctx)
	if contextErr != nil {
		return land.Observer{}, contextErr
	}
	if o == nil {
		return land.Observer{}, ErrPublicBoughObservation
	}
	o.mu.RLock()
	defer o.mu.RUnlock()
	return o.nativeObserver(ctx, row)
}

func (o *PublicBoughObservation) nativeObserver(ctx context.Context, row boughpublic.Live) (land.Observer, error) {
	if err := o.ready(ctx); err != nil {
		return land.Observer{}, err
	}
	if err := o.policy(row); err != nil {
		return land.Observer{}, err
	}
	if err := o.nativeSnapshot(ctx, row); err != nil {
		return land.Observer{}, err
	}
	d := o.configuration.View()
	_, alias, err := (receipt.ValidationPolicy{PrimaryReference: d.Lines().Primary}).PrimaryBinding()
	if err != nil {
		return land.Observer{}, err
	}
	query := func(ctx context.Context, op string, args ...string) ([]byte, error) {
		raw, diagnostic, err := o.binding.Reader.QueryWithDiagnostics(ctx, d.Roots.Repository, op, args...)
		if err != nil {
			return nil, err
		}
		if len(diagnostic) != 0 {
			return nil, &jj.ReadDiagnostics{Message: "public native observation emitted diagnostics", Stderr: diagnostic}
		}
		return raw, nil
	}
	observer := land.Observer{Reader: o.binding.Reader, Repository: d.Roots.Repository, InvokingRoot: o.caller, Env: append([]string(nil), o.binding.Reader.Env...), MaxFileBytes: "1048576", PrimaryReference: d.Lines().Primary, PrimaryAliasConfig: alias, SkipHistoricalMain: !d.ObservesHistoricalMain()}
	observer.Physical = func(ctx context.Context, path string) (string, error) {
		if ctx == nil {
			return "", errors.New("physical observation context required")
		}
		if err := ctx.Err(); err != nil {
			return "", err
		}
		path = strings.TrimSuffix(path, "\n")
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return "", errors.New("noncanonical native workspace path")
		}
		root, _, err := state.OpenReadRoot(path)
		if err != nil {
			return "", err
		}
		return path, root.Close()
	}
	observer.Hooks.VerifyJJ = func(ctx context.Context) error {
		if ctx == nil {
			return ErrPublicBoughObservation
		}
		return settings.VerifyLocalToolchain(o.configuration)
	}
	observer.Hooks.RecheckConfig = func(ctx context.Context, stage, op string) error {
		o.mu.RLock()
		defer o.mu.RUnlock()
		if err := o.ready(ctx); err != nil {
			return err
		}
		return o.nativeSnapshot(ctx, row)
	}
	observer.Hooks.PublicCallerClean = func(ctx context.Context, observed land.Observation) error {
		o.mu.RLock()
		defer o.mu.RUnlock()
		if err := o.ready(ctx); err != nil {
			return err
		}
		if observed.Repository != d.Roots.Repository || observed.CallerRoot != o.caller || !state.Hex(observed.Operation, 128) {
			return errors.New("native observer substituted caller, operation or repository")
		}
		rooms, err := o.rooms(ctx, observed.Operation)
		if err != nil {
			return err
		}
		if err = o.immutable(ctx, observed.Operation, []string{observed.Candidate}, rooms); err != nil {
			return err
		}
		for _, room := range rooms {
			if room.Root != nil && *room.Root == o.caller && room.Target != observed.CallerTarget {
				return errors.New("native caller target differs from complete registry")
			}
		}
		return nil
	}
	observer.Hooks.DefaultClean = func(ctx context.Context, op, expected string) error {
		o.mu.RLock()
		defer o.mu.RUnlock()
		if err := o.ready(ctx); err != nil {
			return err
		}
		rooms, err := o.rooms(ctx, op)
		if err != nil {
			return err
		}
		for _, room := range rooms {
			if room.Name == "default" {
				if strings.Join(room.Parents, ",") != expected {
					return errors.New("default recorded parent differs from native expectation")
				}
				return o.physicalClean(ctx, op, room)
			}
		}
		return errors.New("default workspace absent")
	}
	observer.Hooks.PublicWorkspaceInputs = func(ctx context.Context, op string, supplied []receipt.GenerationWorkspace) error {
		o.mu.RLock()
		defer o.mu.RUnlock()
		if err := o.ready(ctx); err != nil {
			return err
		}
		rooms, err := o.rooms(ctx, op)
		if err != nil {
			return err
		}
		actual := make([]receipt.GenerationWorkspace, 0, len(rooms))
		for _, room := range rooms {
			actual = append(actual, receipt.GenerationWorkspace{Name: room.Name, Root: *room.Root, Target: room.Target, Parents: append([]string{}, room.Parents...), Empty: room.Empty, Conflict: room.Conflict})
		}
		sort.Slice(actual, func(i, j int) bool { return actual[i].Name < actual[j].Name })
		if !reflect.DeepEqual(actual, supplied) {
			return errors.New("native complete workspace census differs")
		}
		return o.immutable(ctx, op, []string{row.Event.Base, row.Intent.ExpectedMain, row.Intent.ExpectedBough}, rooms)
	}
	observer.Hooks.ConfiguredTrunk = func(ctx context.Context, op string) (string, error) {
		raw, err := query(ctx, op, "config", "get", `revset-aliases."trunk()"`)
		if err != nil {
			return "", err
		}
		if string(raw) != alias+"\n" {
			return "", errors.New("protected primary alias differs")
		}
		return alias, nil
	}
	observer.Hooks.NoNetworkTracking = func(ctx context.Context, op string) error {
		rows, err := o.binding.Reader.BookmarkBindings(ctx, d.Roots.Repository, op)
		if err != nil {
			return err
		}
		for _, row := range rows {
			if row.Remote != nil && *row.Remote != "git" && row.Tracked {
				return errors.New("network-tracked bookmark is not admitted for the native public transaction")
			}
		}
		return jj.RequireSettledGitBookmarks(rows)
	}
	observer.Hooks.HistoricalMainMarker = func(ctx context.Context, op, main string) error {
		if !d.ObservesHistoricalMain() {
			if main != "none" {
				return errors.New("unexpected historical main")
			}
			return nil
		}
		if main != d.HistoricalMain {
			return errors.New("historical main differs from immutable profile")
		}
		return nil
	}
	observer.Hooks.TreeID = func(ctx context.Context, op, id string) (string, error) {
		if !state.Hex(op, 128) {
			return "", errors.New("exact tree observation operation required")
		}
		return rawtree.ResolveTree(ctx, filepath.Join(d.Roots.Repository, ".git"), id)
	}
	return observer, nil
}
