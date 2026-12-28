package land

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"reflect"
	"sort"
	"strings"

	"github.com/prismyard/kukunochi/internal/boughpublic"
	"github.com/prismyard/kukunochi/internal/jj"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/state"
	"github.com/prismyard/kukunochi/internal/timing"
	"github.com/prismyard/kukunochi/internal/zshcompat"
)

const (
	commitTemplate  = `commit_id ++ "\n"`
	recordTemplate  = `commit_id ++ "\x1f" ++ parents.map(|p| p.commit_id()).join(",") ++ "\x1f" ++ if(empty, "empty", "changes") ++ "\x1f" ++ if(conflict, "conflict", "clean") ++ "\x1f" ++ local_bookmarks.map(|b| b.name()).join(",") ++ "\n"`
	parentsTemplate = `parents.map(|p| p.commit_id()).join("\n")`
)

// ReadOnly is satisfied by jj.Reader. No mutation or general process callback
// is available to the engine; tests can supply a closed observation transcript.
type ReadOnly interface {
	Query(context.Context, string, string, ...string) ([]byte, error)
	CaptureOperation(context.Context, string) (string, error)
	ManifestDiffTo(context.Context, string, string, string, string, io.Writer) error
	Fingerprint(context.Context, string, string, string, string) (jj.FileFingerprint, error)
}

type Hooks struct {
	VerifyJJ             func(context.Context) error
	RecheckConfig        func(context.Context, string, string) error
	CallerClean          func(context.Context, Observation) error
	DefaultClean         func(context.Context, string, string) error
	ConfiguredTrunk      func(context.Context, string) (string, error)
	NoNetworkTracking    func(context.Context, string) error
	HistoricalMainMarker func(context.Context, string, string) error
	TreeID               func(context.Context, string, string) (string, error)
	// PublicCallerClean compares the actual caller with its own exact target,
	// without snapshotting. PublicWorkspaceInputs admits the complete immutable,
	// conflict-free input census under the public profile/reservation policy.
	// Neither hook may fabricate the legacy stepped-off candidate child.
	PublicCallerClean     func(context.Context, Observation) error
	PublicWorkspaceInputs func(context.Context, string, []receipt.GenerationWorkspace) error
}

type Observer struct {
	Reader             ReadOnly
	Repository         string
	InvokingRoot       string
	Env                []string
	MaxFileBytes       string
	TextLength         func(string) (int, error)
	QuoteWord          func(string) (string, error)
	Physical           func(context.Context, string) (string, error)
	Hooks              Hooks
	PrimaryReference   string
	PrimaryAliasConfig string
	SkipHistoricalMain bool
	// DirectRouteRestricted is supplied by the effective qualification profile.
	// ObservePlan keeps typed admission; ordinary Observe refuses before effects.
	DirectRouteRestricted func(string) bool

	DirectRouteRemedy string
	// A queued plan observes the physical canonical base separately from the
	// future composition base. It never substitutes a working-copy or op view.
	PhysicalBase string
}

const OrdinaryTrainRemedy = "this release has no train to land these paths: leave them out of the candidate, or remove direct_route ordinary-train-only from their path class in the profile's qualification section"

func (o Observer) directRouteRemedy() string {
	if o.DirectRouteRemedy != "" {
		return o.DirectRouteRemedy
	}
	return OrdinaryTrainRemedy
}

type Observation struct {
	Repository         string
	InvokingRoot       string
	CallerRoot         string
	CallerTarget       string
	Candidate          string
	ExpectedTrunk      string
	ExpectedGit        string
	ExpectedDefault    string
	Operation          string
	CandidateTree      string
	BaseTree           string
	CandidateParents   []string
	BuriedMerges       []string
	MergeClosure       []string
	MergeAdmissionMode string
	MergeTopHead       string
	DefaultTarget      string
	Main               string
	MainGit            string
	public             *publicObservation
}

type publicObservation struct {
	caller         workspaceRecord
	workspaces     []receipt.GenerationWorkspace
	preparedSHA256 string
	primary        string
	alias          string
	fold           *foldCustody
}

// foldCustody is the typed, source-owned authority for one composed fold
// candidate that carries no bookmark. Only PublicBoughBackend.PrepareFold
// builds it, from a *PreparedFold, and only observeFold accepts it. It is
// sealed into the private public observation and the prepared digest. It is
// never decoded from persisted bytes, so recovery cannot mint it.
type foldCustody struct {
	Intent         boughpublic.Intent
	Record         state.Reference
	Repository     string
	Candidate      string
	Tree           string
	ManifestSHA256 string
	Parents        [2]string
	ProfileSHA256  string
	Correlation    string
}

func (f *foldCustody) complete() bool {
	return f != nil && f.Intent.Kind == "fold" && state.Hex(f.Candidate, 40) && f.Intent.Candidate == f.Candidate &&
		state.Hex(f.Tree, 40) && f.Intent.CheckedTree == f.Tree && state.Hex(f.ManifestSHA256, 64) &&
		state.Hex(f.Parents[0], 40) && state.Hex(f.Parents[1], 40) && f.Parents[0] != f.Parents[1] &&
		f.Intent.ExpectedMain == f.Parents[0] && f.Intent.ExpectedBough == f.Parents[1] &&
		state.Hex(f.ProfileSHA256, 64) && f.Intent.ProfileSHA256 == f.ProfileSHA256 &&
		state.Hex(f.Correlation, 64) && f.Record.SHA256 == f.Correlation && f.Record.Path != "" &&
		filepath.IsAbs(f.Repository) && filepath.Clean(f.Repository) == f.Repository
}

func (f *foldCustody) clone() *foldCustody {
	if f == nil {
		return nil
	}
	value := *f
	return &value
}

type ChangeRow struct {
	Status     string `json:"status"`
	Path       string `json:"path"`
	Source     string `json:"source,omitempty"`
	TargetType string `json:"target_type"`
}

type Prepared struct {
	Request               Request
	Observation           Observation
	Changes               []ChangeRow
	ChangedPaths          []string
	HashablePaths         []string
	ActualDeletes         []string
	UsedResolutions       []string
	SHA256Rows            []HashRow
	SHA256VectorJSON      []byte
	SHA256VectorDigest    string
	ReviewedDigestsSHA256 string
}

type Result struct {
	Stdout   []byte
	Stderr   []byte
	Prepared Prepared
}

type engine struct {
	o                Observer
	ctx              context.Context
	p                Prepared
	stdout           bytes.Buffer
	stderr           bytes.Buffer
	literalOperation string
	plan             bool
	changes          []rawChange
	public           bool
	fold             *foldCustody
}

// Observe runs land's full read-only qualification, in oracle order, through
// its preflight endpoint. A non-preflight request can be prepared for a typed
// plan, but this API never grants landing authority or enters the lock half.
func (o Observer) Observe(ctx context.Context, request Request) (Result, error) {
	return o.observe(ctx, request, false)
}

// ObservePlan leaves check-set selection to the typed Profile layer. Only this
// new-form entry admits zero explicit checks; legacy Observe never does.
func (o Observer) ObservePlan(ctx context.Context, request Request) (Result, error) {
	return o.observe(ctx, request, true)
}

func (o Observer) observe(ctx context.Context, request Request, plan bool) (Result, error) {
	return o.observeMode(ctx, request, plan, false, nil)
}

// ObserveNonProjecting is a separate public clean-caller admission path. Its
// private seal is required by the native non-projecting transaction; ordinary
// Observe/ObservePlan retain the stepped-off caller and projection laws.
func (o Observer) ObserveNonProjecting(ctx context.Context, request Request) (Result, error) {
	if o.Hooks.PublicCallerClean == nil || o.Hooks.PublicWorkspaceInputs == nil {
		return Result{}, refused("public caller and workspace admission owners required")
	}
	return o.observeMode(ctx, request, false, true, nil)
}

// observeFold is the only route that may admit a carrier-free candidate. It is
// unexported and takes the typed custody PublicBoughBackend.PrepareFold builds
// from a source-owned *PreparedFold; the candidate must then carry no local
// bookmark at all. Every other route keeps the namespaced carrier law.
func (o Observer) observeFold(ctx context.Context, request Request, fold *foldCustody) (Result, error) {
	if !fold.complete() {
		return Result{}, refused("complete typed fold custody required")
	}
	if o.Hooks.PublicCallerClean == nil || o.Hooks.PublicWorkspaceInputs == nil || o.Hooks.TreeID == nil {
		return Result{}, refused("public caller, workspace and tree owners required for a typed fold")
	}
	if o.Repository != fold.Repository || request.Candidate != fold.Candidate || request.ExpectedTrunk != fold.Parents[0] || request.ExpectedGit != fold.Parents[0] || !equalStrings(request.Admits, []string{fold.Parents[1]}) || len(request.AdmitMerges) != 0 {
		return Result{}, refused("fold request differs from its typed custody")
	}
	return o.observeMode(ctx, request, false, true, fold.clone())
}

func (o Observer) observeMode(ctx context.Context, request Request, plan, public bool, fold *foldCustody) (Result, error) {
	defer timing.Start(ctx, "land.observe")()
	primary, alias, err := (receipt.ValidationPolicy{PrimaryReference: o.PrimaryReference, PrimaryAliasConfig: o.PrimaryAliasConfig}).PrimaryBinding()
	if err != nil {
		return Result{}, refused("invalid protected primary line binding")
	}
	o.PrimaryReference, o.PrimaryAliasConfig = primary, alias
	e := engine{o: o, ctx: ctx, p: Prepared{Request: cloneRequest(request), Observation: Observation{
		Repository: o.Repository, InvokingRoot: o.InvokingRoot, Candidate: request.Candidate,
		ExpectedTrunk: request.ExpectedTrunk, ExpectedGit: request.ExpectedGit, ExpectedDefault: request.ExpectedDefault,
		MergeAdmissionMode: "DIRECT_HEADS_V1", MergeTopHead: "none",
	}}, plan: plan, public: public, fold: fold}
	if err := e.run(); err != nil {
		return Result{Stdout: append([]byte(nil), e.stdout.Bytes()...), Stderr: append([]byte(nil), e.stderr.Bytes()...), Prepared: e.p}, err
	}
	if public {
		digest, err := computeNativePreparedDigest(e.p)
		if err != nil {
			return Result{}, err
		}
		e.p.Observation.public.preparedSHA256 = digest
	}
	if request.Preflight {
		fmt.Fprintf(&e.stdout, "PREFLIGHT_OK\nCANDIDATE=%s\nEXPECTED_TRUNK=%s\nCHANGED_PATHS=%d\nSHA256_ROWS=%d\nSHA256_VECTOR_DIGEST=%s\nDELETIONS=%d\nCHECKS_DECLARED_NOT_RUN=%d\nAUTHORITY=false\nPreflight took no lock, wrote no receipt, and ran no check; land repeats every check under its lock, after its receipt-root intent scan.\n",
			request.Candidate, request.ExpectedTrunk, len(e.p.ChangedPaths), request.SHA256Count, e.p.SHA256VectorDigest, len(e.p.ActualDeletes), len(request.Checks))
	}
	return Result{Stdout: append([]byte(nil), e.stdout.Bytes()...), Stderr: append([]byte(nil), e.stderr.Bytes()...), Prepared: e.p}, nil
}

func (e *engine) run() error {
	r := e.p.Request
	if err := validateTypedRequest(r, e.o.TextLength, e.plan); err != nil {
		return err
	}
	if e.public && contains(r.Admits, r.ExpectedTrunk) {
		return refused("public primary parent cannot be an admitted side head")
	}
	if e.o.Reader == nil {
		return refused("native land observer has no admitted Jujutsu reader")
	}

	for _, group := range []struct {
		label  string
		values []string
	}{{"admit", r.Admits}, {"admit-merge", r.AdmitMerges}} {
		for _, value := range group.values {
			if _, err := e.resolveExact(group.label, value); err != nil {
				return err
			}
		}
	}
	paths := make([]string, len(r.SHA256Rows))
	for index, row := range r.SHA256Rows {
		paths[index] = row.Path
	}
	for _, group := range []struct {
		label  string
		values []string
	}{{"scope", r.Scopes}, {"delete", r.Deletes}, {"artifact", r.Artifacts}, {"admit", r.Admits}, {"admit-merge", r.AdmitMerges}, {"resolve", r.Resolutions}, {"sha256-path", paths}} {
		if err := unique(group.label, group.values); err != nil {
			return err
		}
	}
	for _, item := range []struct{ label, value string }{{"candidate", r.Candidate}, {"expected-trunk", r.ExpectedTrunk}, {"expected-git", r.ExpectedGit}, {"expected-default", r.ExpectedDefault}} {
		if _, err := e.resolveExact(item.label, item.value); err != nil {
			return err
		}
	}
	if r.ExpectedTrunk != r.ExpectedGit || !e.public && r.ExpectedTrunk != r.ExpectedDefault {
		return refused("land requires equal expected trunk, Git projection, and default parent; repair or reconcile first")
	}
	if r.Candidate == r.ExpectedTrunk {
		return refused("candidate is already the expected trunk")
	}
	ancestry := []struct{ ancestor, message string }{{r.ExpectedTrunk, "candidate does not descend from expected local trunk"}, {r.ExpectedGit, "candidate does not reconcile expected Git trunk"}}
	if !e.public {
		ancestry = append(ancestry, struct{ ancestor, message string }{r.ExpectedDefault, "candidate does not reconcile expected default base"})
	}
	for _, item := range ancestry {
		yes, err := e.ancestor(item.ancestor, r.Candidate)
		if err != nil {
			return err
		}
		if !yes {
			return refused(item.message)
		}
	}
	if err := e.caller(); err != nil {
		return err
	}
	if err := e.recheck("after land caller qualification"); err != nil {
		return err
	}
	if err := e.candidate(); err != nil {
		return err
	}
	if err := e.topology(); err != nil {
		return err
	}
	if err := e.incomingNamespaceCensus(); err != nil {
		return err
	}
	if err := e.changedPaths(); err != nil {
		return err
	}
	if err := e.preserveAdmissions(); err != nil {
		return err
	}
	live := e.live
	if e.public {
		live = e.publicLive
	}
	if err := live(); err != nil {
		return err
	}
	if err := e.hashes(); err != nil {
		return err
	}

	if e.o.Hooks.TreeID != nil {
		for _, item := range []struct {
			commit      string
			destination *string
		}{{r.Candidate, &e.p.Observation.CandidateTree}, {r.ExpectedTrunk, &e.p.Observation.BaseTree}} {
			value, err := e.o.Hooks.TreeID(e.ctx, e.p.Observation.Operation, item.commit)
			if err != nil {
				return err
			}
			if err := validateID("tree-id", value); err != nil {
				return err
			}
			*item.destination = value
		}
	}
	if e.fold != nil {
		if err := e.foldBinding(); err != nil {
			return err
		}
	}
	return e.recheck("before successful preflight result")
}

// foldBinding proves the observed candidate is exactly its sealed typed fold
// custody: repository, candidate, ordered parents [main, Bough] and tree.
func (e *engine) foldBinding() error {
	f, o, r := e.fold, e.p.Observation, e.p.Request
	if !e.public || o.public == nil || o.public.fold == nil || *o.public.fold != *f {
		return refused("typed fold custody is not sealed into the public observation")
	}
	if o.Repository != f.Repository || r.Candidate != f.Candidate || o.Candidate != f.Candidate || r.ExpectedTrunk != f.Parents[0] ||
		!equalStrings(o.CandidateParents, f.Parents[:]) || o.CandidateTree == "" || o.CandidateTree != f.Tree {
		return refused("observed candidate differs from its typed fold custody")
	}
	return nil
}

func validateTypedRequest(r Request, length func(string) (int, error), plan bool) error {
	if err := validateText("actor", r.Actor, 128, length); err != nil {
		return err
	}
	if r.ExpectedTrunk == "" || r.ExpectedGit == "" || r.ExpectedDefault == "" {
		return refused("all three expected pointer commits are required")
	}
	if len(r.Scopes) == 0 {
		return refused("at least one --scope is required")
	}
	if len(r.Checks) == 0 && !plan {
		return refused("at least one --check is required")
	}
	if r.SHA256Count < 0 {
		return refused("--sha256-count must be canonical non-negative decimal")
	}
	if r.SHA256Count > 1000000 {
		return refused("--sha256-count exceeds the 1000000-row safety bound")
	}
	if r.SHA256Count != len(r.SHA256Rows) {
		return refused(fmt.Sprintf("--sha256-count does not match supplied --sha256 rows: expected=%d observed=%d", r.SHA256Count, len(r.SHA256Rows)))
	}
	return validateDeclarations(r, length)
}

func cloneRequest(r Request) Request {
	r.Scopes = append([]string(nil), r.Scopes...)
	r.Checks = append([]string(nil), r.Checks...)
	r.Deletes = append([]string(nil), r.Deletes...)
	r.Artifacts = append([]string(nil), r.Artifacts...)
	r.Admits = append([]string(nil), r.Admits...)
	r.AdmitMerges = append([]string(nil), r.AdmitMerges...)
	r.Resolutions = append([]string(nil), r.Resolutions...)
	r.SHA256Rows = append([]HashRow(nil), r.SHA256Rows...)
	return r
}

func substitution(raw []byte) string { return string(bytes.TrimRight(raw, "\n")) }
func lines(raw []byte) []string {
	if value := substitution(raw); value != "" {
		return strings.Split(value, "\n")
	}
	return nil
}
func (e *engine) query(root string, args ...string) ([]byte, error) {
	return e.o.Reader.Query(e.ctx, root, "@", args...)
}
func (e *engine) log(revset, template string) ([]byte, error) {
	return e.query(e.o.Repository, "log", "--no-graph", "-r", revset, "-T", template)
}
func (e *engine) resolveExact(label, value string) (string, error) {
	if err := validateID(label, value); err != nil {
		return "", err
	}
	raw, err := e.log("commit_id("+value+")", commitTemplate)
	if err != nil {
		return "", refused(label + " does not resolve: " + value)
	}
	if substitution(raw) != value {
		return "", refused(label + " did not resolve to itself: " + value)
	}
	return value, nil
}
func (e *engine) resolve(revision string) (string, error) {
	raw, err := e.log(revision, commitTemplate)
	if err != nil {
		return "", refused("revision does not resolve: " + revision)
	}
	value := substitution(raw)
	if value == "" || strings.Contains(value, "\n") {
		return "", refused("revision must resolve to exactly one commit: " + revision)
	}
	return value, nil
}
func (e *engine) ancestor(ancestor, descendant string) (bool, error) {
	raw, err := e.log("commit_id("+ancestor+") & ancestors(commit_id("+descendant+"))", "commit_id")
	if err != nil {
		return false, diagnostics(err, "could not establish ancestry: ancestor="+ancestor+" descendant="+descendant)
	}
	return substitution(raw) != "", nil
}
func (e *engine) empty(message, revset, template string) error {
	raw, err := e.log(revset, template)
	if err != nil {
		return diagnostics(err, "could not establish an empty result: "+message)
	}
	if substitution(raw) != "" {
		return refused(message)
	}
	return nil
}
func diagnostics(err error, message string) error {
	f := refused(message).(*Failure)
	f.observationDiagnostic = captureFailureDiagnostic(err)
	if f.observationDiagnostic.stage == DiagnosticStageUnknown {
		f.observationDiagnostic.stage = DiagnosticStageLandRead
	}
	var query *jj.QueryFailure
	var fingerprint *jj.FingerprintError
	if errors.As(err, &query) {
		f.Diagnostic = append([]byte(nil), query.Stderr...)
	}
	if errors.As(err, &fingerprint) {
		f.Diagnostic = append([]byte(nil), fingerprint.Stderr...)
	}
	return f
}
func exposed(err error) error { return diagnostics(err, "native land observation failed closed") }

func (e *engine) operation() (string, error) {
	op, err := e.o.Reader.CaptureOperation(e.ctx, e.o.Repository)
	if errors.Is(err, jj.ErrOperationAmbiguous) {
		return "", refused("Jujutsu operation snapshot is empty or ambiguous")
	}
	if err != nil {
		return "", refused("could not capture a non-integrating Jujutsu operation snapshot")
	}
	return op, nil
}
func (e *engine) recheck(stage string) error {
	if e.o.Hooks.VerifyJJ != nil {
		if err := e.o.Hooks.VerifyJJ(e.ctx); err != nil {
			return err
		}
	}
	op, err := e.operation()
	if err != nil {
		return err
	}
	if e.o.Hooks.RecheckConfig == nil {
		return refused("native land requires retained config binding recheck: " + stage)
	}
	return e.o.Hooks.RecheckConfig(e.ctx, stage, op)
}

type workspaceRecord struct{ target, parents, state, conflict, bookmarks string }

func parseRecord(raw []byte) (workspaceRecord, error) {
	value := substitution(raw)
	fields := strings.Split(value, "\x1f")
	if len(fields) != 5 || strings.Contains(value, "\n") {
		return workspaceRecord{}, refused("native land workspace record is malformed")
	}
	return workspaceRecord{fields[0], fields[1], fields[2], fields[3], fields[4]}, nil
}

func (e *engine) caller() error {
	r := e.p.Request
	raw, err := e.query(e.o.InvokingRoot, "workspace", "root")
	if err != nil {
		return refusedFix("invoking directory is not a Jujutsu workspace: "+e.o.InvokingRoot, Fix{Kind: "caller", Reason: GuidanceCallerNotWorkspace, Candidate: r.Candidate, Command: "use a registered isolated workspace of the selected profile repository " + diagnosticQuote(e.o.Repository) + " whose checkout is a clean empty child of " + r.Candidate + ", then retry kuku land"})
	}
	physical := e.o.Physical
	if physical == nil {
		physical = func(ctx context.Context, value string) (string, error) {
			return zshcompat.Physical(ctx, e.o.InvokingRoot, value, e.o.Env)
		}
	}
	root, err := physical(e.ctx, substitution(raw))
	if err != nil {
		return refused("could not resolve physical invoking workspace root")
	}
	if root == e.o.Repository && !e.public {
		return refusedFix("land must run from a stepped-off isolated workspace, not default", Fix{Kind: "caller", Reason: GuidanceCallerDefault, Candidate: r.Candidate, Command: "prepare a registered isolated workspace as a clean empty child of candidate " + r.Candidate + ", then retry kuku land from that workspace"})
	}
	raw, err = e.query(root, "workspace", "list", "-T", `if(name == "default", root ++ "\n", "")`)
	if err != nil {
		return exposed(err)
	}
	if substitution(raw) != e.o.Repository {
		return refusedFix("land invoking workspace does not belong to the profile repository: "+diagnosticQuote(e.o.Repository), Fix{Kind: "caller", Reason: GuidanceCallerForeignRepository, Repository: e.o.Repository, Command: "use a registered isolated workspace of the selected profile repository " + diagnosticQuote(e.o.Repository) + " whose checkout is a clean empty child of the reviewed candidate, then retry kuku land"})
	}
	raw, err = e.query(root, "log", "--no-graph", "-r", "@", "-T", recordTemplate)
	if err != nil {
		return exposed(err)
	}
	record, err := parseRecord(raw)
	if err != nil {
		return err
	}
	if e.public {
		if validateID("public-caller", record.target) != nil || record.conflict != "clean" || record.state != "empty" {
			return refused("public caller must have a clean empty working-copy commit")
		}
		e.p.Observation.public = &publicObservation{caller: record, primary: e.o.PrimaryReference, alias: e.o.PrimaryAliasConfig, fold: e.fold.clone()}
	} else if record.state != "empty" || record.conflict != "clean" || record.bookmarks != "" || record.parents != r.Candidate {
		return refusedFix("caller must be a clean empty unbookmarked child of candidate="+r.Candidate, Fix{Kind: "caller", Reason: GuidanceCallerPosture, Candidate: r.Candidate, Workspace: root, Command: "prepare this workspace as a clean empty unbookmarked child of candidate " + r.Candidate + ", then retry kuku land from it"})
	}
	e.p.Observation.CallerRoot, e.p.Observation.CallerTarget = root, record.target
	return nil
}

func (e *engine) publicWorkspaces(op string) ([]receipt.GenerationWorkspace, error) {
	raw, err := e.o.Reader.Query(e.ctx, e.o.Repository, op, "workspace", "list", "-T", jj.RegisteredRoomsTemplate)
	if err != nil {
		return nil, exposed(err)
	}
	rows := []receipt.GenerationWorkspace{}
	for _, line := range bytes.Split(bytes.TrimSuffix(raw, []byte{'\n'}), []byte{'\n'}) {
		var room jj.RegisteredRoom
		if err := state.Decode(line, &room); err != nil || room.Root == nil {
			return nil, refused("complete public workspace registry required")
		}
		rows = append(rows, receipt.GenerationWorkspace{Name: room.Name, Root: *room.Root, Target: room.Target, Parents: append([]string{}, room.Parents...), Empty: room.Empty, Conflict: room.Conflict})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Name < rows[j].Name })
	if err := receipt.ValidateGenerationWorkspaces(rows); err != nil {
		return nil, err
	}
	return rows, nil
}

func (e *engine) publicLive() error {
	r, o := e.p.Request, e.p.Observation
	if o.public == nil {
		return refused("public caller observation absent")
	}
	op, err := e.operation()
	if err != nil {
		return err
	}
	e.p.Observation.Operation = op
	if err := e.o.Hooks.PublicCallerClean(e.ctx, e.p.Observation); err != nil {
		return err
	}
	raw, err := e.query(o.CallerRoot, "log", "--no-graph", "-r", "@", "-T", recordTemplate)
	if err != nil {
		return exposed(err)
	}
	caller, err := parseRecord(raw)
	if err != nil || caller != o.public.caller {
		return refused("public caller changed during qualification")
	}
	if e.o.Hooks.DefaultClean == nil {
		return refused("public default physical comparison owner required")
	}
	if err := e.o.Hooks.DefaultClean(e.ctx, op, r.ExpectedDefault); err != nil {
		return err
	}
	raw, err = e.log("default@", recordTemplate)
	if err != nil {
		return exposed(err)
	}
	def, err := parseRecord(raw)
	if err != nil || def.conflict != "clean" || def.parents != r.ExpectedDefault {
		return refused("public default differs from captured parent")
	}
	e.p.Observation.DefaultTarget = def.target
	rows, err := e.publicWorkspaces(op)
	if err != nil {
		return err
	}
	foundDefault, foundCaller := false, false
	for _, row := range rows {
		if row.Name == "default" {
			foundDefault = row.Root == e.o.Repository && row.Target == def.target && strings.Join(row.Parents, ",") == def.parents && row.Empty == (def.state == "empty")
		}
		if row.Root == o.CallerRoot {
			foundCaller = row.Target == caller.target && strings.Join(row.Parents, ",") == caller.parents && row.Empty == (caller.state == "empty")
		}
	}
	if !foundDefault || !foundCaller {
		return refused("public default/caller do not join complete registry")
	}
	if err := e.o.Hooks.PublicWorkspaceInputs(e.ctx, op, cloneGenerationWorkspaces(rows)); err != nil {
		return err
	}
	e.p.Observation.public.workspaces = cloneGenerationWorkspaces(rows)
	for _, item := range []struct{ rev, want string }{{e.o.PrimaryReference, r.ExpectedTrunk}, {e.o.PrimaryReference + "@git", r.ExpectedGit}, {"trunk()", r.ExpectedTrunk}} {
		got, err := e.resolve(item.rev)
		if err != nil || got != item.want {
			return refused("public protected pointer changed")
		}
	}
	if e.o.Hooks.ConfiguredTrunk == nil || e.o.Hooks.NoNetworkTracking == nil {
		return refused("public configuration and tracking owners required")
	}
	configured, err := e.o.Hooks.ConfiguredTrunk(e.ctx, op)
	if err != nil || configured != e.o.PrimaryAliasConfig {
		return refused("public protected alias differs")
	}
	if err := e.o.Hooks.NoNetworkTracking(e.ctx, op); err != nil {
		return err
	}
	if e.o.SkipHistoricalMain {
		e.p.Observation.Main, e.p.Observation.MainGit = "none", "none"
	} else {
		main, err := e.optional("main")
		if err != nil {
			return err
		}
		git, err := e.optional("main@git")
		if err != nil {
			return err
		}
		if main == "conflict" || git == "conflict" || e.o.Hooks.HistoricalMainMarker == nil {
			return refused("public historical-main observation unavailable")
		}
		if err := e.o.Hooks.HistoricalMainMarker(e.ctx, op, main); err != nil {
			return err
		}
		e.p.Observation.Main, e.p.Observation.MainGit = main, git
	}

	if err := e.o.Hooks.PublicCallerClean(e.ctx, e.p.Observation); err != nil {
		return err
	}
	end, err := e.operation()
	if err != nil {
		return err
	}
	final, err := e.publicWorkspaces(end)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(rows, final) {
		return refused("public workspace census changed")
	}
	raw, err = e.query(o.CallerRoot, "log", "--no-graph", "-r", "@", "-T", recordTemplate)
	if err != nil {
		return exposed(err)
	}
	caller, err = parseRecord(raw)
	if err != nil || caller != o.public.caller {
		return refused("public caller changed after census")
	}
	return nil
}

func (e *engine) candidate() error {
	r := e.p.Request
	raw, err := e.log("commit_id("+r.Candidate+")", `if(conflict, "conflict", "clean")`)
	if err != nil {
		return exposed(err)
	}
	if substitution(raw) != "clean" {
		return refused("candidate contains conflicts")
	}
	raw, err = e.log("commit_id("+r.Candidate+")", `local_bookmarks.map(|b| b.name()).join("\n")`)
	if err != nil {
		return exposed(err)
	}
	if e.fold != nil {

		if len(lines(raw)) != 0 {
			return refused("typed fold candidate must carry no local bookmark")
		}
	} else {
		lane := false
		for _, name := range lines(raw) {
			lane = lane || name != e.o.PrimaryReference && strings.Contains(name, "/")
		}
		if !lane {
			return refused("candidate needs an exact namespaced local carrier bookmark")
		}
	}
	if err := e.empty("candidate range contains a conflict-bearing revision", "commit_id("+r.ExpectedTrunk+")..commit_id("+r.Candidate+") & conflicts()", "commit_id"); err != nil {
		return err
	}
	op, err := e.operation()
	if err != nil {
		return err
	}
	names, err := jj.WorkspaceNamesAt(e.ctx, e.o.Reader, e.o.Repository, op, r.Candidate)
	if err != nil {
		return exposed(err)
	}
	if len(names) != 0 {
		return refused("a workspace still points directly at the candidate; step it off first")
	}
	return nil
}

func (e *engine) topology() error {
	r := e.p.Request
	raw, err := e.log("commit_id("+r.Candidate+")", parentsTemplate)
	if err != nil {
		return exposed(err)
	}
	parents := lines(raw)
	e.p.Observation.CandidateParents = parents
	if len(parents) == 0 {
		return refused("root commit cannot be a trunk candidate")
	}
	if len(parents) == 1 {
		if len(r.Admits) != 0 {
			return refused("linear candidate cannot declare side-head admissions")
		}
		yes, err := e.ancestor(r.ExpectedTrunk, parents[0])
		if err != nil {
			return err
		}
		if !yes {
			return refused("linear candidate parent does not descend from expected trunk")
		}
	} else {
		if !contains(parents, r.ExpectedTrunk) {
			return refused("merge candidate must carry expected local trunk as a direct parent")
		}
		for _, parent := range parents {
			canonical := parent == r.ExpectedTrunk
			if !e.public {
				canonical = canonical || parent == r.ExpectedGit || parent == r.ExpectedDefault
			}

			if !canonical && !contains(r.Admits, parent) {
				return refused("undeclared merge parent: " + parent)
			}
		}
		for _, head := range r.Admits {
			if !contains(parents, head) {
				return refused("admitted head is not a direct candidate parent: " + head)
			}
		}
	}
	raw, err = e.log("(commit_id("+r.ExpectedTrunk+")..commit_id("+r.Candidate+") & merges()) ~ commit_id("+r.Candidate+")", commitTemplate)
	if err != nil {
		return exposed(err)
	}
	buried := lines(raw)
	e.p.Observation.BuriedMerges = buried
	raw, err = e.log("commit_id("+r.Candidate+")", `if(empty, "none", "present")`)
	if err != nil {
		return exposed(err)
	}
	if len(r.AdmitMerges) == 0 {
		if len(buried) != 0 {
			return refused("candidate range buries a merge; use exact --admit-merge closure mode")
		}
		return nil
	}
	e.p.Observation.MergeAdmissionMode = "EXACT_MERGE_CLOSURE_V1"
	if len(parents) != 2 {
		return refused("exact merge-closure mode requires exactly two candidate parents")
	}
	if len(r.Admits) != 1 {
		return refused("exact merge-closure mode requires exactly one direct admitted head")
	}
	if len(r.Resolutions) != 0 {
		return refused("exact merge-closure mode forbids --resolve")
	}
	if substitution(raw) != "none" {
		return refused("exact merge-closure mode forbids candidate-owned tree changes")
	}
	top := r.Admits[0]
	e.p.Observation.MergeTopHead = top
	if !contains(buried, top) {
		return refused("exact merge-closure top head is not a buried merge in the candidate range")
	}
	var tail []string
	for _, merge := range buried {
		if merge != top {
			tail = append(tail, merge)
		}
	}
	sort.Strings(tail)
	closure := append([]string{top}, tail...)
	e.p.Observation.MergeClosure = closure
	for _, merge := range r.AdmitMerges {
		yes, err := e.ancestor(merge, top)
		if err != nil {
			return err
		}
		if !yes {
			return refused("declared merge is not an ancestor of the direct admitted head: " + merge)
		}
		raw, err = e.log("commit_id("+merge+")", `if(conflict, "conflict", "clean")`)
		if err != nil {
			return exposed(err)
		}
		if substitution(raw) != "clean" {
			return refused("declared merge contains conflicts: " + merge)
		}
		raw, err = e.log("commit_id("+merge+")", parentsTemplate)
		if err != nil {
			return exposed(err)
		}
		if len(lines(raw)) < 2 {
			return refused("declared --admit-merge commit is not a merge: " + merge)
		}
	}
	if !equalStrings(r.AdmitMerges, closure) {
		return refused("declared --admit-merge closure must equal the actual set in top-head then commit-id order")
	}
	return nil
}

// This named divergence is an ancestor bookmark census, never a path check:
// docs/evidence/notes is legal, an evidence/x ancestor is not. Already-landed
// ancestry is excluded so the refusal concerns only commits being introduced.
func (e *engine) incomingNamespaceCensus() error {
	r := e.p.Request
	raw, err := e.log("ancestors(commit_id("+r.Candidate+")) ~ ancestors(commit_id("+r.ExpectedTrunk+"))", `json(local_bookmarks.map(|b| b.name())) ++ "\n"`)
	if err != nil {
		return diagnostics(err, "could not inspect evidence/graveyard ancestor bookmarks")
	}
	for _, row := range lines(raw) {
		var names []string
		if json.Unmarshal([]byte(row), &names) != nil {
			return refused("could not parse evidence/graveyard ancestor bookmarks")
		}
		for _, name := range names {
			if strings.HasPrefix(name, "evidence/") || strings.HasPrefix(name, "graveyard/") {
				return refusedFix("candidate carries an evidence or graveyard revision: "+name, Fix{Kind: "protected-ancestry", Candidate: r.Candidate, Command: "compose a candidate from live lane heads without the named evidence or graveyard ancestry"})
			}
		}
	}
	return nil
}

func equalStrings(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}
