package kukusetup

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"syscall"

	"github.com/prismyard/kukunochi/internal/boughpublic"
	"github.com/prismyard/kukunochi/internal/kukustate"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
	"github.com/prismyard/kukunochi/switchgate"
)

// PublicBoughDispositionKind selects the primary gate's reservation path. Only
// an observed PublicBoughDisposition, rather than a kind alone, supplies facts.
type PublicBoughDispositionKind string

const (
	PublicBoughNeverCreated PublicBoughDispositionKind = "NO_PUBLIC_BOUGH_EVER_CREATED"
	PublicBoughInitialized  PublicBoughDispositionKind = "PUBLIC_BOUGHS_INITIALIZED"
	PublicBoughNoSetup      PublicBoughDispositionKind = "NO_PUBLIC_SETUP"
	PublicBoughHeld         PublicBoughDispositionKind = "HELD"
)

// PublicBoughHold preserves the exact failed observation for reporting.
type PublicBoughHold struct {
	Reason string
	Path   string
	Check  string
}

// PublicBoughDisposition is sealed by this package. Its zero value is invalid;
// observing it grants no setup, repair, enrollment, or public-store authority.
type PublicBoughDisposition struct {
	kind PublicBoughDispositionKind
	hold PublicBoughHold
}

func (d PublicBoughDisposition) Kind() PublicBoughDispositionKind { return d.kind }

func (d PublicBoughDisposition) Valid() bool {
	switch d.kind {
	case PublicBoughNeverCreated, PublicBoughInitialized, PublicBoughNoSetup:
		return d.hold == (PublicBoughHold{})
	case PublicBoughHeld:
		return d.hold.Reason != "" && d.hold.Path != "" && d.hold.Check != ""
	}
	return false
}

// Hold returns a copy, so callers cannot change a sealed disposition.
func (d PublicBoughDisposition) Hold() (PublicBoughHold, bool) {
	return d.hold, d.Valid() && d.kind == PublicBoughHeld
}

type publicDispositionServices struct {
	platform string
	witness  func(context.Context, string) (publicWitness, error)
	classify func(boughpublic.Roots) (boughpublic.InitState, error)
}

func ObservePublicBoughDisposition(ctx context.Context, cfg settings.Configuration, profile state.Reference, held *receipt.GenerationLease) (PublicBoughDisposition, error) {
	s := standardPublicBoughServices()
	return observePublicBoughDisposition(ctx, cfg, profile, publicDispositionLease{held, cfg.View().Roots.Receipts}, publicDispositionServices{s.platform, s.witness, s.classify})
}

type publicDispositionLease struct {
	lease *receipt.GenerationLease
	root  string
}

func (l publicDispositionLease) Recheck() error {
	if l.lease == nil || !l.lease.BoundToRoot(l.root) {
		return errors.New("generation lease is not bound to the configured receipt root")
	}
	return l.lease.Recheck()
}

func publicDispositionFailure(path, check, reason string, cause error) (PublicBoughDisposition, error) {
	if reason == "NEVER_ENROLLED_UNPROVEN" {
		var prior *ErrPublicBoughsHeld
		if errors.As(cause, &prior) {
			path, check = prior.Path, prior.Check
		}
		var witness *switchgate.NeverEnrolledError
		if errors.As(cause, &witness) {
			path, check, reason = witness.Path, witness.Reason+"/"+witness.Check, witness.Reason
			if reason == "ENROLLMENT_HISTORY" {
				reason = "ENROLLED"
			}
		}
	}
	err := &ErrPublicBoughsHeld{Path: path, Check: check, Cause: cause}
	return PublicBoughDisposition{kind: PublicBoughHeld, hold: PublicBoughHold{Reason: reason, Path: path, Check: check}}, err
}

func observePublicBoughDisposition(ctx context.Context, cfg settings.Configuration, profile state.Reference, held boughpublic.Held, services publicDispositionServices) (out PublicBoughDisposition, err error) {
	d := cfg.View()
	path := filepath.Join(d.Roots.State, publicAttemptName)
	fail := func(check, reason string, cause error) (PublicBoughDisposition, error) {
		failedPath := path
		if reason == "GUARD" && d.Roots.Receipts != "" {
			failedPath = d.Roots.Receipts
		} else if check == "STATE_CUSTODY" || check == "STATE_RECHECK" {
			failedPath = d.Roots.State
		}
		return publicDispositionFailure(failedPath, check, reason, cause)
	}
	if held == nil {
		return fail("GUARD_REQUIRED", "GUARD", nil)
	}

	defer func() {
		if e := held.Recheck(); e != nil {
			out, err = fail("GUARD_RECHECK", "GUARD", errors.Join(err, e))
		}
	}()
	if e := held.Recheck(); e != nil {
		return fail("GUARD_RECHECK", "GUARD", e)
	}
	if ctx == nil {
		return fail("CONTEXT_REQUIRED", "FAULT", nil)
	}
	if e := ctx.Err(); e != nil {
		return fail("CONTEXT", "FAULT", e)
	}
	if _, e := settings.Decode(cfg.Bytes(), cfg.Digest()); e != nil {
		return fail("CONFIGURATION", "BINDING", e)
	}

	if services.platform != "linux" && services.platform != "darwin" {
		_, packErr := os.Lstat(filepath.Join(d.Roots.Boughs, "public-v1"))
		if publicMetadataPresent(d.Roots) || !errors.Is(packErr, os.ErrNotExist) {
			return fail("PLATFORM_UNAVAILABLE", "PLATFORM_UNAVAILABLE", boughpublic.ErrPublicBoughsUnavailable)
		}
		return PublicBoughDisposition{kind: PublicBoughNoSetup}, nil
	}
	verifyProfile := func() error {
		parsed, parseErr := state.ParseReference(profile.Path + "@" + profile.SHA256)
		if parseErr != nil || parsed != profile {
			_, e := publicDispositionFailure(path, "ATTEMPT_PROFILE_CHANGED", "ATTEMPT_PROFILE_CHANGED", errors.Join(parseErr, errors.New("admitted reference is noncanonical or differs from configuration")))
			return e
		}
		loaded, e := settings.Load(profile)
		if e != nil {
			_, e = publicDispositionFailure(filepath.Join(d.Roots.State, "current-profile"), "RETAINED_PROFILE_INVALID", "RETAINED_PROFILE_INVALID", e)
			return e
		}
		if !bytes.Equal(loaded.Bytes(), cfg.Bytes()) {
			_, e := publicDispositionFailure(path, "ATTEMPT_PROFILE_CHANGED", "ATTEMPT_PROFILE_CHANGED", errors.New("admitted reference bytes differ from configuration"))
			return e
		}
		return nil
	}
	profileFailure := func(cause error) (PublicBoughDisposition, error) {
		var failure *ErrPublicBoughsHeld
		_ = errors.As(cause, &failure)
		return publicDispositionFailure(failure.Path, failure.Check, failure.Check, cause)
	}
	if d.RepositoryIdentity == nil {
		return fail("REPOSITORY_IDENTITY_REQUIRED", "BINDING", nil)
	}
	if _, e := publicSetupPreflight(d, *d.RepositoryIdentity); e != nil {
		return profileFailure(e)
	}
	profileVerified := false
	checkProfile := func() error {
		e := verifyProfile()
		profileVerified = e == nil
		return e
	}
	defer func() {
		if profileVerified {
			if e := verifyProfile(); e != nil {
				out, err = profileFailure(errors.Join(e, err))
			}
		}
	}()
	verify := func() (string, string, error) {
		if d.RepositoryIdentity == nil {
			return d.Roots.Repository, "REPOSITORY_IDENTITY_REQUIRED", errors.New("physical repository identity required")
		}
		if e := settings.VerifyRepositoryIdentity(d.Roots.Repository, *d.RepositoryIdentity); e != nil {
			return d.Roots.Repository, "REPOSITORY_CHANGED", e
		}
		if e := settings.VerifyConfigHome(d); e != nil {
			return d.ConfigHome, "HOME_CHANGED", e
		}
		return path, "CONTEXT", ctx.Err()
	}
	bindingVerified := false
	var finalAttemptMatches func() bool
	defer func() {
		if bindingVerified {
			if failedPath, check, e := verify(); e != nil {
				out, err = publicDispositionFailure(failedPath, check, "BINDING", errors.Join(e, err))
			} else if finalAttemptMatches != nil && !finalAttemptMatches() {
				out, err = fail("ATTEMPT_BINDING", "ATTEMPT_BINDING", errors.Join(err, errors.New("attempt directory or baseline binding changed")))
			}
		}
	}()
	view, e := capturePublicDispositionState(d.Roots.State)
	if e != nil {
		return fail("STATE_CUSTODY", "FAULT", e)
	}
	var journal *publicJournal
	var finishWitness, finishBaseline func() error
	defer func() {

		if finishWitness != nil {
			if e := finishWitness(); e != nil {
				out, err = fail("NEVER_ENROLLED_RECHECK", "NEVER_ENROLLED_UNPROVEN", errors.Join(e, err))
			}
		}
		if journal != nil {
			if e := errors.Join(journal.recheck(), journal.close()); e != nil {
				out, err = fail("JOURNAL_RECHECK", "JOURNAL", errors.Join(err, e))
			}
		}
		if finishBaseline != nil {
			if e := finishBaseline(); e != nil {
				out, err = profileFailure(errors.Join(e, err))
			}
		}
		e := errors.Join(view.recheck(), view.root.Close())
		if e != nil {
			if err != nil {
				err = errors.Join(err, e)
			} else {
				out, err = fail("STATE_RECHECK", "FAULT", e)
			}
		}
	}()
	idRaw, e := state.Encode(*d.RepositoryIdentity)
	if e != nil {
		return fail("IDENTITY_ENCODING", "BINDING", e)
	}
	roots := boughpublic.Roots{State: d.Roots.State, Boughs: d.Roots.Boughs, RepositorySHA256: state.Digest(idRaw)}
	if !view.present[0] {
		if failedPath, check, e := verify(); e != nil {
			return publicDispositionFailure(failedPath, check, "BINDING", e)
		}
		bindingVerified = true
		if e := checkProfile(); e != nil {
			return profileFailure(e)
		}

		observed, captureErr := services.classify(roots)
		if view.present[1] || view.present[2] || observed == boughpublic.InitMarkerOnly || observed == boughpublic.InitExactBatchUnanchored || observed == boughpublic.InitAnchoredSeq0Exact {
			return fail("JOURNAL_ABSENT_WITH_PUBLIC_METADATA", "LOST_RECORD", captureErr)
		}
		if captureErr != nil {
			return fail("INIT_CLASSIFICATION", "INIT_CLASSIFICATION", captureErr)
		}
		if observed == boughpublic.InitOther {
			return fail("INIT_OTHER", "OTHER", nil)
		}
		if observed != boughpublic.InitNone && observed != boughpublic.InitLegacyOnly {
			return fail("INIT_CLASSIFICATION", "INIT_CLASSIFICATION", errors.New("unknown public initialization state"))
		}

		return PublicBoughDisposition{kind: PublicBoughNoSetup}, nil
	}
	j, e := readPublicJournal(d.Roots.State, false)
	if e != nil {
		return fail("JOURNAL_UNREADABLE", "JOURNAL_UNREADABLE", e)
	}
	journal = j
	a := j.attempt
	baseline, finish, e := publicDispositionBaseline(view, d)
	if e != nil {
		return profileFailure(e)
	}
	finishBaseline = finish
	if failedPath, check, e := verify(); e != nil {
		return publicDispositionFailure(failedPath, check, "BINDING", e)
	}
	if !attemptMatches(a, d, *d.RepositoryIdentity, baseline.InitMain, baseline.InitOperation) {
		return fail("ATTEMPT_BINDING", "ATTEMPT_BINDING", nil)
	}
	finalAttemptMatches = func() bool {
		return attemptMatches(a, d, *d.RepositoryIdentity, baseline.InitMain, baseline.InitOperation)
	}
	bindingVerified = true
	if !j.done && a.Result.ProfileReference != profile.Path+"@"+profile.SHA256 {
		return fail("ATTEMPT_PROFILE_CHANGED", "ATTEMPT_PROFILE_CHANGED", nil)
	}
	if j.done && j.origin == nil {
		return fail("ORIGIN_CHECKPOINT_MISSING", "ORIGIN_CHECKPOINT_MISSING", nil)
	}
	if e := checkProfile(); e != nil {
		return profileFailure(e)
	}
	if j.done {
		return PublicBoughDisposition{kind: PublicBoughInitialized}, nil
	}
	finishWitness, e = publicDispositionWitness(ctx, path, roots.RepositorySHA256, true, services)
	if e != nil {
		return fail("NEVER_ENROLLED_UNPROVEN", "NEVER_ENROLLED_UNPROVEN", e)
	}

	observed, captureErr := services.classify(roots)
	if captureErr != nil {
		return fail("INIT_CLASSIFICATION", "INIT_CLASSIFICATION", captureErr)
	}
	switch observed {
	case boughpublic.InitNone:
		return PublicBoughDisposition{kind: PublicBoughNeverCreated}, nil
	case boughpublic.InitMarkerOnly:
		return fail("INIT_RETRY_UNCERTAIN", "INIT_RETRY_UNCERTAIN", nil)
	case boughpublic.InitExactBatchUnanchored, boughpublic.InitAnchoredSeq0Exact:
		if !j.started {
			return fail("INIT_RETRY_UNCERTAIN", "INIT_RETRY_UNCERTAIN", nil)
		}
		return fail("INIT_"+string(observed), "SETUP_RECOVERY_REQUIRED", nil)
	case boughpublic.InitOther, boughpublic.InitLegacyOnly:
		return fail("INIT_"+string(observed), string(observed), nil)
	default:
		return fail("INIT_CLASSIFICATION", "INIT_CLASSIFICATION", errors.New("unknown public initialization state"))
	}
}

// The baseline remains a note, never a selector for the admitted configuration.
// Reuse its sole decoder and fence the exact named snapshot before and after it.
func publicDispositionBaseline(view *publicDispositionState, d settings.DTO) (kukustate.CurrentProfile, func() error, error) {
	currentPath := filepath.Join(d.Roots.State, "current-profile")
	fail := func(check string, cause error) error {
		_, err := publicDispositionFailure(currentPath, check, check, cause)
		return err
	}
	unreadable := func(cause error) error {
		if _, e := publicSetupPreflight(d, *d.RepositoryIdentity); e != nil {
			return errors.Join(e, cause)
		}
		return fail("JOURNAL_WITHOUT_CURRENT_PROFILE", cause)
	}
	read := func() (kukustate.CurrentProfile, os.FileInfo, error) {
		before, e := view.root.Lstat("current-profile")
		if e != nil {
			return kukustate.CurrentProfile{}, nil, e
		}
		baseline, e := kukustate.ReadCurrentProfile(d.Roots.State)
		after, statErr := view.root.Lstat("current-profile")
		if e != nil || statErr != nil || !sameJournal(before, after) {
			return baseline, nil, errors.Join(e, statErr, errors.New("current-profile snapshot unavailable or changed"))
		}
		return baseline, after, nil
	}
	baseline, info, e := read()
	if e != nil {
		return kukustate.CurrentProfile{}, nil, unreadable(e)
	}
	return baseline, func() error {
		latest, after, e := read()
		if e != nil {
			return unreadable(e)
		}
		if !sameJournal(info, after) || !reflect.DeepEqual(baseline, latest) {
			return fail("CURRENT_PROFILE_CHANGED", errors.New("current-profile changed during observation"))
		}
		return nil
	}, nil
}

func publicDispositionWitness(ctx context.Context, path, repositorySHA256 string, allowUnproven bool, services publicDispositionServices) (func() error, error) {
	knownHistory := func(err error) bool {
		var history *switchgate.NeverEnrolledError
		return errors.As(err, &history) && history.Reason == "ENROLLMENT_HISTORY"
	}
	w, err := services.witness(ctx, repositorySHA256)
	if err != nil {

		if allowUnproven && !knownHistory(err) {
			return nil, nil
		}
		return nil, witnessPublicHold(path, err)
	}
	if w == nil {
		return nil, publicHold(path, "WITNESS_MISSING", false, nil)
	}
	finish := func() error {
		recheck, closeErr := w.Recheck(), w.Close()
		if closeErr != nil {
			return publicHold(path, "WITNESS_CLOSE", false, errors.Join(recheck, closeErr))
		}
		if recheck != nil && (!allowUnproven || knownHistory(recheck)) {
			return witnessPublicHold(path, recheck)
		}
		return nil
	}
	if e := w.Recheck(); e != nil && (!allowUnproven || knownHistory(e)) {
		return nil, errors.Join(witnessPublicHold(path, e), w.Close())
	}
	return finish, nil
}

var publicDispositionNames = [...]string{publicAttemptName, "public-bough-init.v1.json", "public-bough-anchor.v1.json"}

// A retained State view fences both positive and negative name observations.
// It reads no Bough record and keeps the shared journal parser unchanged.
type publicDispositionState struct {
	root    *os.Root
	path    string
	info    os.FileInfo
	present [3]bool
}

func (v *publicDispositionState) names() (present [3]bool, err error) {
	for i, name := range publicDispositionNames {
		_, e := v.root.Lstat(name)
		if e != nil && !errors.Is(e, os.ErrNotExist) {
			return present, e
		}
		present[i] = e == nil
	}
	return present, nil
}

func publicDispositionDirectory(info os.FileInfo) bool {
	if info == nil {
		return false
	}
	s, ok := info.Sys().(*syscall.Stat_t)
	return ok && info.IsDir() && s.Uid == uint32(os.Geteuid()) && s.Mode&07777 == 0700
}

func capturePublicDispositionState(path string) (*publicDispositionState, error) {
	r, info, e := state.OpenReadRoot(path)
	if e != nil {
		return nil, e
	}
	v := &publicDispositionState{root: r, path: path, info: info}
	if !publicDispositionDirectory(info) {
		return nil, errors.Join(errors.New("state custody invalid"), r.Close())
	}
	v.present, e = v.names()
	if e == nil {
		e = v.recheck()
	}
	if e != nil {
		return nil, errors.Join(e, r.Close())
	}
	return v, nil
}

func (v *publicDispositionState) recheck() error {
	namedRoot, named, e1 := state.OpenReadRoot(v.path)
	if e1 == nil {
		e1 = namedRoot.Close()
	}
	retained, e2 := v.root.Stat(".")
	names, e3 := v.names()
	if e1 != nil || e2 != nil || e3 != nil || names != v.present || !publicDispositionDirectory(named) || !publicDispositionDirectory(retained) || !sameJournal(v.info, named) || !sameJournal(v.info, retained) {
		return errors.Join(errors.New("state evidence changed"), e1, e2, e3)
	}
	return nil
}
