package kukulocal

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/prismyard/kukunochi/internal/helpers"
	"github.com/prismyard/kukunochi/internal/jj"
	"github.com/prismyard/kukunochi/internal/kukupolicy"
	"github.com/prismyard/kukunochi/internal/nativehelperport"
	"github.com/prismyard/kukunochi/internal/qualification"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
	"github.com/prismyard/kukunochi/internal/timing"
)

// Binding is a source-owned admission lifetime, not serialized authority.
// Portable bough creation and local landing share this exact observation path.
type Binding struct {
	Configuration settings.Configuration
	Reader        jj.Reader
	Recheck       func(context.Context) error
	// CheckDefaultNow is an optional installed-entry observation. Callers must
	// hold their existing generation lease; it does not acquire another lock.
	CheckDefaultNow func(context.Context) error
	Close           func() error
}

// AdmissionFactory is the integrating application's compatibility seam. The
// public product always uses Open's explicit local-byte-pin admission.
type AdmissionFactory func(context.Context, settings.Configuration, state.Reference) (*Binding, error)

// ErrDefaultWorkspace reports a repository whose own root is not the workspace
// named "default". It keeps the CALLER_PROJECT_MISMATCH class; only the remedy
// differs from an unregistered invoking directory.
var ErrDefaultWorkspace = errors.New("CALLER_PROJECT_MISMATCH: the selected repository root is not registered as the workspace named \"default\"")

type AdmissionError struct {
	Cause       error
	Diagnostics []byte
}

func (e *AdmissionError) Error() string {
	if e.Cause != nil {
		return e.Cause.Error()
	}
	return "local admission refused"
}
func (e *AdmissionError) Unwrap() error      { return e.Cause }
func (e *AdmissionError) Diagnostic() []byte { return append([]byte(nil), e.Diagnostics...) }

type untrustedToolError struct{ error }

func (untrustedToolError) StopsJJ() bool   { return true }
func (e untrustedToolError) Unwrap() error { return e.error }

// Open loads one exact local-byte-pin profile. Native admission captures and
// rechecks config sources directly; it never needs retained Python oracles.
func Open(ctx context.Context, reference string) (*Binding, error) {
	ref, err := state.ParseReference(reference)
	if err != nil {
		return nil, errors.Join(ErrProfile, err)
	}
	configuration, err := settings.Load(ref)
	if err != nil {
		return nil, errors.Join(ErrProfile, err)
	}
	return openConfiguration(ctx, configuration, ref)
}

// OpenConfiguration admits a source-owned immutable value. Unlike Open it
// makes no claim about a retained profile path; all runtime identity, tool and
// configuration-source checks are the same.
func OpenConfiguration(ctx context.Context, configuration settings.Configuration) (*Binding, error) {
	return openConfiguration(ctx, configuration, state.Reference{})
}

type nativeAdmission struct {
	mu             sync.Mutex
	closed         bool
	configuration  settings.Configuration
	ref            state.Reference
	reader         jj.Reader
	source         nativehelperport.ConfigSource
	profile        string
	repository     string
	caller         string
	invoking       string
	defaultCapture []byte
	callerCapture  []byte
}

type admissionEvaluationKey struct{}

// Only a contained, read-only audit can share this one positive evaluation.
// Its process boundary is already installed and cannot be replaced by a child
// context. A new audit always gets a new scope, even when its parent has one.
func withAdmissionEvaluation(ctx context.Context) context.Context {
	if !helpers.HasProcessBoundary(ctx) {
		return ctx
	}
	return context.WithValue(ctx, admissionEvaluationKey{}, &admissionEvaluation{})
}

type admissionEvaluation struct {
	mu    sync.Mutex
	owner *nativeAdmission
	key   string
}

func (p *admissionEvaluation) matches(owner *nativeAdmission, key string) bool {
	if p == nil || key == "" {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.owner == owner && p.key == key
}

func (p *admissionEvaluation) remember(owner *nativeAdmission, key string) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.owner, p.key = owner, key
}

func (s *nativeAdmission) evaluationKey(operation string) string {
	if !state.Hex(operation, 128) {
		return ""
	}

	raw, err := state.Encode(struct {
		Operation, Configuration, Profile, Repository, Caller, Invoking string
		Reference                                                       state.Reference
		Reader                                                          jj.Reader
		SourceEnvironment                                               []string
		DefaultCaptureSHA256, CallerCaptureSHA256                       string
	}{operation, s.configuration.Digest(), s.profile, s.repository, s.caller, s.invoking,
		s.ref, s.reader, s.source.Environment, state.Digest(s.defaultCapture), state.Digest(s.callerCapture)})
	if err != nil {
		return ""
	}
	return state.Digest(raw)
}

func openConfiguration(ctx context.Context, configuration settings.Configuration, ref state.Reference) (*Binding, error) {
	return admit(ctx, configuration, ref, func(repository string) (string, error) {
		cwd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		_, invoking, err := CallerDirectory(cwd, repository)
		return invoking, err
	})
}

// admit is the one admission path. invokingWorkspace names the workspace the
// command was started in, or "" when the repository itself is the caller.
func admit(ctx context.Context, configuration settings.Configuration, ref state.Reference, invokingWorkspace func(repository string) (string, error)) (_ *Binding, err error) {
	defer func() { err = helperAdmissionError(err) }()
	if ctx == nil {
		return nil, errors.New("local admission requires a context")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	d := configuration.View()
	if d.Policy != "wild" || d.Mode() != settings.LandingLocal || d.JJ.Provenance != settings.LocalBytePin {
		return nil, errors.New("portable admission requires an explicit local-byte-pin-v1 wild local profile; signed installation custody belongs to its separate adapter")
	}
	if err := settings.VerifyConfigHome(d); err != nil {
		return nil, err
	}
	if d.RepositoryIdentity == nil {
		return nil, errors.New("REPOSITORY_IDENTITY_REQUIRED: freeze a profile for this repository")
	}
	if err := settings.VerifyRepositoryIdentity(d.Roots.Repository, *d.RepositoryIdentity); err != nil {
		return nil, err
	}
	if err := settings.VerifyLocalToolchain(configuration); err != nil {
		return nil, untrustedToolError{err}
	}
	invoking, err := invokingWorkspace(d.Roots.Repository)
	if err != nil {
		return nil, err
	}
	caller := invoking
	if caller == "" {
		caller = d.Roots.Repository
	}
	executionPath, err := configuration.ExecutionPath()
	if err != nil {
		return nil, err
	}
	environment := []string{"PATH=" + executionPath, "HOME=" + d.ConfigHome, "LC_ALL=C", "TZ=UTC"}
	profile, err := nativehelperport.ProtectedProfile(d.Lines().Primary, d.Lines().BoughPrefix)
	if err != nil {
		return nil, err
	}
	s := &nativeAdmission{configuration: configuration, ref: ref, source: nativehelperport.ConfigSource{Environment: environment}, profile: profile, repository: d.Roots.Repository, caller: caller, invoking: invoking,
		reader: jj.Reader{Executable: d.JJ.Binary, Env: environment, Dir: d.Roots.Repository}}
	capture := func(workspace string) ([]byte, error) {
		defer timing.Start(ctx, "admission.config-capture")()
		return s.source.Capture(workspace, s.profile)
	}
	s.defaultCapture, err = capture(s.repository)
	if err != nil {
		return nil, err
	}

	s.callerCapture = s.defaultCapture
	if s.caller != s.repository {
		s.callerCapture, err = capture(s.caller)
		if err != nil {
			return nil, err
		}
	}
	if _, err = s.source.SameStore(s.repository, s.caller, s.profile); err != nil {
		return nil, err
	}
	if err = s.recheck(ctx); err != nil {
		return nil, err
	}
	return &Binding{Configuration: configuration, Reader: s.reader, Recheck: s.recheck, Close: s.close}, nil
}

// QualifiedJJ is the one Jujutsu version this release was qualified with.
const QualifiedJJ = "jj 0.45.1"

// PreflightRefusal reports that a configuration which could be written down
// would be refused by the admission every landing runs. Remedy names the way
// out for a first setup, which differs from the remedy for a later landing.
type PreflightRefusal struct {
	Cause  error
	remedy string
}

func (e *PreflightRefusal) Error() string {
	message := "the admission every landing runs refuses this setup: " + e.Cause.Error()
	// A failed read carries a fixed sentence; the child's own words say why.
	var query *jj.QueryFailure
	var noisy *jj.ReadDiagnostics
	if errors.As(e.Cause, &query) {
		message += ": " + string(query.Diagnostic())
	} else if errors.As(e.Cause, &noisy) {
		message += ": " + string(noisy.Diagnostic())
	}
	return message
}
func (e *PreflightRefusal) Unwrap() error  { return e.Cause }
func (e *PreflightRefusal) Remedy() string { return e.remedy }

// Preflight runs, for a configuration that is not frozen yet, the same
// configuration capture and the same single recheck that opening an admission
// for a landing runs, with the repository itself as the caller. Setup calls
// it before it writes a profile, so a condition that would refuse every
// landing refuses once, at setup. Nothing is retained and nothing is changed.
func Preflight(ctx context.Context, configuration settings.Configuration) error {
	binding, err := admit(ctx, configuration, state.Reference{}, func(string) (string, error) { return "", nil })
	if err == nil {
		err = binding.Close()
	}
	if err == nil {
		return nil
	}
	return &PreflightRefusal{Cause: err, remedy: preflightRemedy(err, configuration.View())}
}

// PreflightHome runs the part of that admission which does not depend on the
// repository: the closed profile of the system and user Jujutsu configuration
// that environment selects. It reads those files and nothing else, so setup
// can call it before it creates anything. Whatever it refuses, Preflight would
// refuse too; what it admits still has to pass Preflight.
func PreflightHome(environment []string) error {
	err := helperAdmissionError(nativehelperport.ConfigSource{Environment: append([]string(nil), environment...)}.CheckHomeLayers())
	if err == nil {
		return nil
	}
	return &PreflightRefusal{Cause: err, remedy: preflightRemedy(err, settings.DTO{})}
}

// preflightRemedy classifies only guard-authored refusals. Text a jj child
// wrote is shown by the refusal and never interpreted here.
func preflightRemedy(err error, d settings.DTO) string {
	version := "the selected Jujutsu reports " + strconv.Quote(d.JJ.Version) + " and this release was qualified with " + QualifiedJJ + " only; select that version with --jj if they differ"
	var tool untrustedToolError
	var refusal *nativehelperport.Refusal
	var query *jj.QueryFailure
	var noisy *jj.ReadDiagnostics
	switch {
	case errors.As(err, &tool):
		return "an executable that setup pinned moments earlier, the retained Jujutsu under --home or the check executable, no longer measures the same; run init again once nothing is replacing it"
	case errors.Is(err, ErrDefaultWorkspace):
		return "--repo must be the root of the Jujutsu workspace named \"default\"; run `jj workspace list` in the repository and pass the directory that owns that workspace"
	case errors.As(err, &refusal) && refusal.IsProtectionEval():
		switch refusal.Code {
		case "REVSET_RESULT_OVERSIZE":
			return "this release proves the protection aliases by listing the commits they select and admits at most 10000 per alias; a protected line with a longer history cannot be landed with this release, and no setting changes that bound"
		case "NAME_TEXT_DIVERGENCE", "ALIAS_REPORT_INVALID":
			return "a protection alias (trunk(), immutable_heads(), builtin_immutable_heads() or immutable()) is not what this release expects under --home; remove definitions of those aliases other than the trunk() that init writes. " + version
		}
		return "a read of the protection aliases that every landing makes did not succeed; " + version
	case errors.As(err, &refusal):
		switch refusal.Code {
		case "CONFIG_PROFILE", "CONDITIONAL_CONFIG", "PROTECTION_PROFILE", "PROTECTION_DEPENDENCY", "ALIAS_SPELLING_AMBIGUOUS", "TOML_INVALID", "TOML_LIMIT", "UNSAFE_LINK", "SOURCE_NOT_REGULAR", "DUPLICATE_CONFIG_SOURCE":
			if strings.Contains(refusal.Detail, "system-conf") || strings.Contains(refusal.Detail, "layer system") {
				return "the system-wide Jujutsu configuration under /etc/jj holds more than a landing admits (user.name and user.email only), and it is read whatever --home is; this release cannot be used on this machine while that file keeps those settings"
			}
			return "you do not need to change your own Jujutsu settings. A landing reads the Jujutsu configuration under --home and admits only user.name and user.email there, in regular files. Give kuku a home of its own: create an empty directory, write .config/jj/config.toml in it with just those two keys, and pass that directory as --home"
		case "LEGACY_CONFIG", "LEGACY_LINK_INVALID", "SOURCE_MISSING", "CONFIG_ID_INVALID", "SECURE_OWNER_MISMATCH":
			return "the repository's own Jujutsu configuration is not stored the way " + QualifiedJJ + " stores it (beside the user configuration under --home, named by .jj/repo/config-id); " + version
		}
		return "the Jujutsu configuration a landing reads under --home and in the repository was refused; resolve the named source, or pass as --home a directory of its own that holds only .config/jj/config.toml with user.name and user.email"
	case errors.As(err, &query), errors.As(err, &noisy):
		return "a Jujutsu read that every landing makes did not succeed cleanly; " + version
	}
	return "resolve the named condition and run init again; a landing would refuse for the same reason, and no profile was written"
}

func (s *nativeAdmission) static() error {
	if err := settings.VerifyConfigHome(s.configuration.View()); err != nil {
		return err
	}
	if _, err := s.source.RecheckBytes(s.repository, s.profile, s.defaultCapture); err != nil {
		return err
	}
	if s.caller != s.repository {
		if _, err := s.source.RecheckBytes(s.caller, s.profile, s.callerCapture); err != nil {
			return err
		}
	}
	_, err := s.source.SameStore(s.repository, s.caller, s.profile)
	return err
}

func (s *nativeAdmission) recheck(ctx context.Context) (err error) {
	evaluation, _ := ctx.Value(admissionEvaluationKey{}).(*admissionEvaluation)
	defer func() {
		if err != nil {
			evaluation.remember(nil, "")
		}
		err = helperAdmissionError(err)
	}()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("local admission is closed")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.ref.Path != "" {
		fresh, err := settings.Load(s.ref)
		if err != nil || fresh.Digest() != s.configuration.Digest() {
			return errors.Join(ErrProfile, err, errors.New("immutable local profile changed or became unreadable"))
		}
	}
	d := s.configuration.View()
	if err := settings.VerifyConfigHome(d); err != nil {
		return err
	}
	if err := settings.VerifyRepositoryIdentity(s.repository, *d.RepositoryIdentity); err != nil {
		return err
	}
	if err := settings.VerifyLocalToolchain(s.configuration); err != nil {
		return untrustedToolError{err}
	}
	tools := toolDigestsFrom(ctx)
	for _, set := range d.Qualification.CheckSets {
		for _, check := range set.Checks {
			if err := tools.verify(check.Argv, check.SHA256); err != nil {
				return err
			}
		}
	}
	if err := s.static(); err != nil {
		return err
	}
	op, err := s.reader.CaptureOperation(ctx, s.repository)
	if err != nil {
		return err
	}
	rooms, err := s.reader.RegisteredRoomsDiagnosed(ctx, s.repository, op)
	if err != nil {
		return err
	}
	defaultMatches, callerMatches := 0, 0
	for _, room := range rooms {
		if room.Root == nil {
			continue
		}
		if room.Name == "default" && *room.Root == s.repository {
			defaultMatches++
		}
		if *room.Root == s.caller {
			callerMatches++
		}
	}

	if defaultMatches != 1 {
		return fmt.Errorf("%w: %s", ErrDefaultWorkspace, s.repository)
	}
	if callerMatches != 1 {
		return errors.New("CALLER_PROJECT_MISMATCH: invoking workspace is not registered in the selected project")
	}
	key := s.evaluationKey(op)
	if !evaluation.matches(s, key) {
		evaluation.remember(nil, "")
		evaluate := func(workspace string) ([]byte, error) {
			return (nativehelperport.Dynamic{JJ: s.reader.Executable, Workspace: workspace, Operation: op, Workers: 4, Environment: s.reader.Env}).Evaluate(ctx)
		}
		defaultEvaluation, err := evaluate(s.repository)
		if err != nil {
			return err
		}

		if s.caller != s.repository {
			callerEvaluation, err := evaluate(s.caller)
			if err != nil {
				return err
			}
			if !bytes.Equal(defaultEvaluation, callerEvaluation) {
				return errors.New("default and caller dynamic protection evaluations differ")
			}
		}
	}
	if err := s.static(); err != nil {
		return err
	}
	if err = errors.Join(settings.VerifyRepositoryIdentity(s.repository, *d.RepositoryIdentity), settings.VerifyConfigHome(d), ctx.Err()); err != nil {
		return err
	}
	evaluation.remember(s, key)
	return nil
}

// Retain the helper family and reason through product-level admission errors.
// Error() on a helper refusal alone deliberately exposes only its detail.
func helperAdmissionError(err error) error {
	var existing *AdmissionError
	var refusal *nativehelperport.Refusal
	if err != nil && !errors.As(err, &existing) && errors.As(err, &refusal) {
		return &AdmissionError{Cause: fmt.Errorf("%s: %s: %w", refusal.Family, refusal.Code, err), Diagnostics: refusal.Diagnostic()}
	}
	return err
}

// toolDigests remembers the measured bytes of each executable for the length
// of one recheck, so a tool several checks share is read once per recheck. It
// is never kept across rechecks: each recheck measures every tool again.
type toolDigests struct {
	mu       sync.Mutex
	measured map[string]string
}

type toolDigestsKey struct{}

// withToolDigests scopes one measurement set to a single composed recheck, so
// the admission's pass and the caller's selected-check pass share it.
func withToolDigests(ctx context.Context) context.Context {
	return context.WithValue(ctx, toolDigestsKey{}, &toolDigests{})
}

func toolDigestsFrom(ctx context.Context) *toolDigests {
	if shared, ok := ctx.Value(toolDigestsKey{}).(*toolDigests); ok && shared != nil {
		return shared
	}
	return &toolDigests{}
}

func (t *toolDigests) verify(argv []string, expected string) error {
	if err := kukupolicy.ValidateCommittedCheckArgv(argv); err != nil {
		return untrustedToolError{err}
	}
	executed, _, err := CheckCommand(argv, []string{})
	if err != nil {
		return untrustedToolError{err}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	actual, known := t.measured[executed[0]]
	if !known {

		actual, err = measureExecutable(executed[0])
		if err == nil {
			if t.measured == nil {
				t.measured = map[string]string{}
			}
			t.measured[executed[0]] = actual
		}
	}
	if err != nil || actual != expected {
		return untrustedToolError{errors.Join(err, errors.New("configured or additional check executable bytes changed"))}
	}
	return nil
}

var measureExecutable = qualification.ExecutableDigest

func (s *nativeAdmission) close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	s.defaultCapture, s.callerCapture = nil, nil
	return nil
}
