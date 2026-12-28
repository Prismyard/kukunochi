// Package kukulocal runs portable, profile-bound local protected-line commands.
package kukulocal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/boughpublic"
	"github.com/prismyard/kukunochi/internal/bundle"
	"github.com/prismyard/kukunochi/internal/checkuser"
	"github.com/prismyard/kukunochi/internal/jj"
	"github.com/prismyard/kukunochi/internal/kukucheck"
	"github.com/prismyard/kukunochi/internal/kukupolicy"
	"github.com/prismyard/kukunochi/internal/kukusetup"
	"github.com/prismyard/kukunochi/internal/kukustate"
	"github.com/prismyard/kukunochi/internal/land"
	"github.com/prismyard/kukunochi/internal/plan"
	"github.com/prismyard/kukunochi/internal/profile"
	"github.com/prismyard/kukunochi/internal/qualification"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/refcas"
	guardruntime "github.com/prismyard/kukunochi/internal/runtime"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
	"github.com/prismyard/kukunochi/internal/sysport"
	"github.com/prismyard/kukunochi/internal/zshcompat"
)

var ErrProfile = errors.New("immutable local profile refused")
var ErrCommittedInput = errors.New("committed local input unavailable")
var ErrStonesCapability = errors.New("STONES_CAPABILITY_UNAVAILABLE")
var ErrBoughScopeUnverified = errors.New("BOUGH_SCOPE_UNVERIFIED")
var errExternalMain = errors.New("EXTERNAL_MAIN_UNRESOLVED")
var errSignedQualify = errors.New("SIGNED_QUALIFY_UNAVAILABLE")

type workRootError struct{ error }

func (e workRootError) Unwrap() error { return e.error }

type storageHint struct{ error }

func (e storageHint) Unwrap() error { return e.error }

type comparisonKey struct{}
type reviewApprovalKey struct{}

// WithCheckComparison carries a display-only input to the local result.
// The transaction, admission and green-reuse keys never depend on it.
func WithCheckComparison(ctx context.Context, identity string) context.Context {
	return context.WithValue(ctx, comparisonKey{}, identity)
}

// WithReviewApproval carries an explicit human-review approval reference
// supplied by the caller for review.required_for policy enforcement.
func WithReviewApproval(ctx context.Context, approval string) context.Context {
	return context.WithValue(ctx, reviewApprovalKey{}, approval)
}

// ReviewApprovalFrom returns the caller-supplied review approval reference, if any.
func ReviewApprovalFrom(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(reviewApprovalKey{}).(string)
	return v
}

// ValidReviewApproval reports whether approval is a bounded printable token.
func ValidReviewApproval(approval string) bool {
	return strings.TrimSpace(approval) != "" && len(approval) <= 256 && utf8.ValidString(approval) && !strings.ContainsAny(approval, "\x00\r\n\t")
}

// CheckCommittedReview enforces any review.required_for rule present in the
// base commit or candidate tree's committed .kuku/policy.json.
func CheckCommittedReview(ctx context.Context, gitDir, baseCommit string, candidate *bundle.PortableTree, actor string, classes []string, approval string) error {
	var baseTree *bundle.PortableTree
	if gitDir != "" && state.Hex(baseCommit, 40) {
		if info, err := os.Stat(gitDir); err == nil && info.IsDir() {
			if built, err := buildLocalPortable(ctx, gitDir, baseCommit, 0); err == nil {
				baseTree = built
			}
		}
	}
	err := kukucheck.RequireCommittedReview(baseTree, candidate, actor, classes, approval)
	var policyErr *kukupolicy.Error
	if errors.As(err, &policyErr) {
		return fmt.Errorf("%s\nfix: %s", policyErr.Message, policyErr.Fix)
	}
	return err
}

func localReviewClasses(d settings.DTO, paths []string) []string {
	classes := []string{d.Lines().Primary}
	seen := map[string]bool{d.Lines().Primary: true}
	for _, class := range d.Qualification.Classes {
		if seen[class.Name] || class.Name == "" {
			continue
		}
		matched := false
		for _, p := range paths {
			for _, exact := range class.Paths {
				if p == exact {
					matched = true
					break
				}
			}
			if !matched {
				for _, prefix := range class.Prefixes {
					trimmed := strings.TrimSuffix(prefix, "/")
					if p == trimmed || strings.HasPrefix(p, trimmed+"/") {
						matched = true
						break
					}
				}
			}
			if matched {
				break
			}
		}
		if matched {
			seen[class.Name] = true
			classes = append(classes, class.Name)
		}
	}
	return classes
}

// ToolRemedy also applies during symbolic revision resolution, which admits
// the tools before the command can know the exact candidate.
func ToolRemedy(err error) string {
	var tool untrustedToolError
	if !errors.As(err, &tool) {
		return ""
	}
	var policy *kukupolicy.Error
	if errors.As(err, &policy) {
		return policy.Fix
	}
	return "restore the intended concrete tool and interpreter bytes on this machine. For an intentional upgrade run kuku init again and use the new profile reference"
}

// LegacyPrimary observes setup custody for main-line commands. It grants no
// authority to create a store. Other entries in a legacy Bough pool are allowed.
func LegacyPrimary(cfg settings.Configuration) (legacy bool, err error) {
	d := cfg.View()
	const journal = "public-bough-setup-attempt.v1.json"
	var public, attempt bool
	for _, probe := range []struct {
		path  string
		names []string
	}{
		{d.Roots.State, []string{journal, "public-bough-init.v1.json", "public-bough-anchor.v1.json"}},
		{d.Roots.Boughs, []string{"public-v1"}},
	} {
		root, before, e := state.OpenReadRoot(probe.path)
		if e != nil {
			return false, e
		}

		defer func() {
			named, after, e := state.OpenReadRoot(probe.path)
			if e == nil {
				e = named.Close()
				if !os.SameFile(before, after) || sysport.Ctim(before.Sys().(*syscall.Stat_t)) != sysport.Ctim(after.Sys().(*syscall.Stat_t)) {
					e = errors.Join(e, errors.New("public setup custody changed"))
				}
			}
			err = errors.Join(err, e, root.Close())
			if err != nil {
				legacy = false
			}
		}()
		if before.Mode() != os.ModeDir|0700 || before.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
			return false, errors.New("public setup custody is not a private directory")
		}
		for _, name := range probe.names {
			_, e := root.Lstat(name)
			switch {
			case errors.Is(e, os.ErrNotExist):
			case e != nil:
				return false, e
			case name == journal:
				attempt = true
			default:
				public = true
			}
		}
	}
	if public && !attempt {
		return false, errors.New("public Bough custody survives without its setup journal")
	}
	return !attempt && !public, nil
}

func PublicBoughSnapshot(ctx context.Context, cfg settings.Configuration) (boughpublic.Roots, boughpublic.Snapshot, error) {
	d := cfg.View()
	if d.RepositoryIdentity == nil {
		return boughpublic.Roots{}, boughpublic.Snapshot{}, errors.New("public Bough repository identity required")
	}
	if err := settings.VerifyRepositoryIdentity(d.Roots.Repository, *d.RepositoryIdentity); err != nil {
		return boughpublic.Roots{}, boughpublic.Snapshot{}, err
	}
	raw, err := state.Encode(*d.RepositoryIdentity)
	if err != nil {
		return boughpublic.Roots{}, boughpublic.Snapshot{}, err
	}
	roots := boughpublic.Roots{Boughs: d.Roots.Boughs, State: d.Roots.State, RepositorySHA256: state.Digest(raw)}
	witness := kukusetup.NewOFFDutyVerifier(cfg)
	s, fault := boughpublic.ReadSnapshot(ctx, roots, witness)
	if fault != nil {
		return roots, boughpublic.Snapshot{}, fault
	}
	return roots, s, nil
}

type publicPrimaryScopeState struct {
	publicSeen      bool
	initializedSeen bool
}

func (s *publicPrimaryScopeState) check(ctx context.Context, cfg settings.Configuration, ref state.Reference, held *receipt.GenerationLease, captureDelta func() ([]boughpublic.Change, error)) (err error) {
	if held == nil {
		return receipt.ErrLockMissing
	}
	defer func() {
		err = errors.Join(err, held.Recheck())
		if ctx != nil {
			err = errors.Join(err, ctx.Err())
		}
	}()
	disposition, err := kukusetup.ObservePublicBoughDisposition(ctx, cfg, ref, held)
	if err != nil {
		return err
	}
	if !disposition.Valid() {
		return errors.New("public Bough disposition is not verified")
	}
	switch disposition.Kind() {
	case kukusetup.PublicBoughNoSetup:
		if s.publicSeen {
			return errors.New("public Bough setup disappeared during primary admission")
		}
		return nil
	case kukusetup.PublicBoughNeverCreated:
		if s.initializedSeen {
			return errors.New("initialized public Bough custody became empty during primary admission")
		}
		s.publicSeen = true
		return nil
	case kukusetup.PublicBoughInitialized:
		s.publicSeen = true
		_, snapshot, err := PublicBoughSnapshot(ctx, cfg)
		if err != nil {
			return fmt.Errorf("public Bough scope capture required: %w", err)
		}
		if err := held.Recheck(); err != nil {
			return err
		}
		s.initializedSeen = true
		if captureDelta == nil {
			return errors.New("complete primary structural delta required")
		}
		delta, err := captureDelta()
		if err != nil {
			return err
		}
		return boughpublic.CheckPrimary(snapshot, delta)
	default:
		return errors.New("public Bough disposition does not permit primary admission")
	}
}

// CheckPrimaryScope verifies primary-line Bough scope admission under an
// already-held generation lease before a caller records durable promotion
// intent.
func CheckPrimaryScope(ctx context.Context, cfg settings.Configuration, ref state.Reference, held *receipt.GenerationLease, expected, candidate string) error {
	if held == nil {
		return receipt.ErrLockMissing
	}
	d := cfg.View()
	if d.Mode() != settings.LandingLocal || d.StonesMode() != settings.StonesOff {
		if d.Policy == "house" {
			legacy, err := LegacyPrimary(cfg)
			if err != nil {
				return fmt.Errorf("%w: %w", ErrBoughScopeUnverified, err)
			}
			if !legacy {
				return fmt.Errorf("%w: public Bough custody requires a local profile with Stones off", ErrBoughScopeUnverified)
			}
			return nil
		}
		return fmt.Errorf("%w: branch promotion requires a local profile with Stones off", ErrBoughScopeUnverified)
	}
	if d.Policy != "wild" || d.RepositoryIdentity == nil {
		return fmt.Errorf("%w: local promotion with Stones off requires a verified repository identity", ErrBoughScopeUnverified)
	}
	if err := settings.VerifyRepositoryIdentity(d.Roots.Repository, *d.RepositoryIdentity); err != nil {
		return fmt.Errorf("%w: %w", ErrBoughScopeUnverified, err)
	}
	gitDir := filepath.Join(d.Roots.Repository, ".git")
	var gate publicPrimaryScopeState
	err := gate.check(ctx, cfg, ref, held, func() ([]boughpublic.Change, error) {
		baseTree, err := buildLocalPortable(ctx, gitDir, expected, 0)
		if err != nil {
			return nil, errors.Join(ErrCommittedInput, err)
		}
		checkTree, err := buildLocalPortable(ctx, gitDir, candidate, 0)
		if err != nil {
			return nil, errors.Join(ErrCommittedInput, err)
		}
		return primaryStructuralDelta(baseTree, checkTree)
	})
	if err != nil {
		return fmt.Errorf("%w: %w", ErrBoughScopeUnverified, err)
	}
	return nil
}

func signedRecoveryRemedy(reference string) string {
	quoted := "'" + strings.ReplaceAll(reference, "'", "'\\''") + "'"
	return "this signed-provenance profile has no kuku qualify adapter in this build; run kuku rollback --profile " + quoted + " --expected FULL_CURRENT_COMMIT_ID --to FULL_CHECKED_ANCESTOR_COMMIT_ID, then land the intended work with the same --profile normally from the restoring commit; use full lowercase commit IDs"
}

type legacyRootOrderFailure interface {
	LegacyRootTransactions() []string
}

// LegacyRootRecoveryRemedy keeps command and diagnostic advice tied to the
// proof failure, without proposing an ordering that the evidence cannot show.
func LegacyRootRecoveryRemedy(err error) string {
	var legacy legacyRootOrderFailure
	if !errors.As(err, &legacy) {
		return "inspect the retained guard history (see kuku help receipt)"
	}
	roots := "receipt roots " + strings.Join(legacy.LegacyRootTransactions(), ", ")
	reason := "unavailable"
	var typed interface{ LegacyRootOrderReason() string }
	if errors.As(err, &typed) {
		reason = typed.LegacyRootOrderReason()
	}
	switch reason {
	case "canceled", "transient":
		return "the ordering proof was interrupted or its JJ query failed; resolve the reported process failure and retry the same command unchanged for " + roots + "; do not restore or delete history merely for this failure"
	case "budget":
		return "the intact ordering proof exceeds this build's bounded work budget for " + roots + "; no in-product recovery exists in this build; retain the HOLD for an explicitly reviewed recovery; restoring the same history, qualify and rollback cannot resolve this bound"
	case "incomparable":
		return "the retained anchors for " + roots + " have no unique descendant-most order; no in-product recovery exists in this build; retain the HOLD for an explicitly reviewed recovery instead of guessing a policy base"
	case "invalid":
		return "the structured ordering evidence for " + roots + " is invalid; retain the HOLD and inspect the reported evidence with the configured JJ version before an explicitly reviewed recovery"
	case "missing":
		return "restore the missing retained operation ancestry needed to order " + roots + " from a trusted complete backup with the same repository identity and execution home; qualify and rollback need that same evidence"
	default:
		return "the ordering proof for " + roots + " is unavailable; inspect the reported cause before recovery; missing operations require a trusted complete backup, while a proof bound or incomparable anchors have no in-product recovery in this build; preserve the receipts and do not guess a policy base"
	}
}

func localRecoveryError(d settings.DTO, reference string, err error) error {
	var legacy legacyRootOrderFailure
	if errors.As(err, &legacy) {
		return err
	}
	if err != nil && d.JJ.Provenance != settings.LocalBytePin && (errors.Is(err, jj.ErrProtectedHistory) || errors.Is(err, errExternalMain) || errors.Is(err, errSignedQualify)) {
		return errors.Join(err, &land.Failure{Message: "signed-provenance recovery requires a checked forward rollback", Fix: land.Fix{Kind: "local", Command: signedRecoveryRemedy(reference)}})
	}
	return err
}

var buildLocalPortable = bundle.BuildPortable

// Land advances only the configured protected line. Neither
// the invoking workspace nor the default projection is snapshotted or moved.
func Land(ctx context.Context, reference, candidate, expected, actor string, extras []string, asJSON bool, streams guardruntime.Streams) int {
	return configuredLocal(ctx, reference, candidate, expected, "", actor, extras, asJSON, streams, openConfiguration, false)
}

// Rollback restores an ancestor's complete tree as a new child
// of the expected tip, then checks and lands that forward revision normally.
func Rollback(ctx context.Context, reference, expected, good, actor string, extras []string, asJSON bool, streams guardruntime.Streams) int {
	return configuredLocal(ctx, reference, "", expected, good, actor, extras, asJSON, streams, openConfiguration, false)
}

func LandWithAdmission(ctx context.Context, reference, candidate, expected, actor string, extras []string, asJSON bool, streams guardruntime.Streams, admit AdmissionFactory) int {
	return configuredLocal(ctx, reference, candidate, expected, "", actor, extras, asJSON, streams, admit, false)
}

func RollbackWithAdmission(ctx context.Context, reference, expected, good, actor string, extras []string, asJSON bool, streams guardruntime.Streams, admit AdmissionFactory) int {
	return configuredLocal(ctx, reference, "", expected, good, actor, extras, asJSON, streams, admit, false)
}

// Qualify checks the already moved protected tip without moving any reference.
func Qualify(ctx context.Context, reference, expected, actor string, extras []string, asJSON bool, streams guardruntime.Streams) int {
	return configuredLocal(ctx, reference, expected, expected, "", actor, extras, asJSON, streams, openConfiguration, true)
}

// LandTrainStep uses the ordinary local transaction. Capture its result
// directly, including a lost reply after the move. No text is evidence.
func LandTrainStep(ctx context.Context, reference, candidate, expected, actor, planSHA string, fence land.TrainFence, streams guardruntime.Streams) (land.LocalResult, int) {
	if fence == nil {
		return land.LocalResult{}, 1
	}
	var result land.LocalResult
	rc := configuredStep(ctx, reference, candidate, expected, "", actor, nil, false, streams, openConfiguration, false, fence, planSHA, &result)
	return result, rc
}

func configuredLocal(ctx context.Context, reference, candidate, expected, good, actor string, extras []string, asJSON bool, streams guardruntime.Streams, admit AdmissionFactory, qualify bool) int {
	return configuredStep(ctx, reference, candidate, expected, good, actor, extras, asJSON, streams, admit, qualify, nil, "", nil)
}

func configuredStep(ctx context.Context, reference, candidate, expected, good, actor string, extras []string, asJSON bool, streams guardruntime.Streams, admit AdmissionFactory, qualify bool, train land.TrainFence, planSHA string, capture *land.LocalResult) int {
	ref, err := state.ParseReference(reference)
	if err != nil {
		return WriteResult(land.LocalResult{}, errors.Join(ErrProfile, err), asJSON, streams)
	}
	configuration, err := settings.Load(ref)
	if err != nil {
		return WriteResult(land.LocalResult{}, errors.Join(ErrProfile, err), asJSON, streams)
	}
	d := configuration.View()
	if d.StonesMode() != settings.StonesOff {
		return WriteResult(land.LocalResult{}, errors.Join(ErrStonesCapability, errors.New("local landing requires stones off; enabled Stones needs an explicitly injected native trunk transaction")), asJSON, streams)
	}
	if d.Policy != "wild" || d.Mode() != settings.LandingLocal {
		return WriteResult(land.LocalResult{}, errors.New("local landing requires a wild profile with landing_mode=local"), asJSON, streams)
	}
	if d.Qualification.Qualification != nil && d.Qualification.Qualification.CheckUser != nil {
		if _, cuErr := checkuser.ReconcileCheckUser(nil, d.Qualification.Qualification.CheckUser); cuErr != nil {
			return WriteResult(land.LocalResult{State: "REFUSED_BEFORE_MUTATION", Projection: "none", Candidate: candidate}, cuErr, asJSON, streams)
		}
	}
	if d.RepositoryIdentity == nil {
		return WriteResult(land.LocalResult{}, errors.New("REPOSITORY_IDENTITY_REQUIRED: freeze a local profile bound to this repository"), asJSON, streams)
	}
	if err := settings.VerifyRepositoryIdentity(d.Roots.Repository, *d.RepositoryIdentity); err != nil {
		return WriteResult(land.LocalResult{}, err, asJSON, streams)
	}
	if qualify && d.JJ.Provenance != settings.LocalBytePin {
		return WriteResult(land.LocalResult{}, localRecoveryError(d, reference, errSignedQualify), asJSON, streams)
	}
	if actor == "" {
		actor = "local"
	}
	if !state.Hex(expected, 40) || candidate != "" && !state.Hex(candidate, 40) || good != "" && (!state.Hex(good, 40) || good == expected) || candidate == "" && good == "" || actor == "" || len(actor) > 128 || !utf8.ValidString(actor) || strings.ContainsAny(actor, "\x00\r\n\t") {
		return WriteResult(land.LocalResult{}, errors.New("full lowercase commit IDs and a bounded actor are required"), asJSON, streams)
	}
	if !qualify && candidate == expected {
		failure := &land.Failure{Message: "candidate already equals main; there is no change to land", Fix: land.Fix{Kind: "observation", Command: "run jj new to step off the completed change, then land the new committed work"}}
		return WriteResult(land.LocalResult{State: "REFUSED_BEFORE_MUTATION", Projection: "none", Candidate: candidate}, failure, asJSON, streams)
	}
	if admit == nil {
		return WriteResult(land.LocalResult{}, errors.New("local admission is unavailable"), asJSON, streams)
	}
	if err := verifyCheckInterpreters(ctx, d, nil, nil); err != nil {
		return WriteResult(land.LocalResult{}, err, asJSON, streams)
	}
	admitted, err := admit(ctx, configuration, ref)
	if err != nil {
		return WriteResult(land.LocalResult{}, err, asJSON, streams)
	}
	defer admitted.Close()
	observer := ReadOnlyObserver(configuration, admitted.Reader)

	tip, err := observer.ObserveTip(ctx)
	if err != nil {
		return WriteResult(land.LocalResult{}, err, asJSON, streams)
	}
	if err := land.LocalStaleTip(tip, land.LocalRequest{Candidate: candidate, Expected: expected, RollbackOf: good}); err != nil {
		return WriteResult(land.LocalResult{State: "REFUSED_BEFORE_MUTATION", Projection: "none", Candidate: candidate, Before: tip}, err, asJSON, streams)
	}

	ctx = withLocalHistoryProofs(ctx)
	origin, policyBase, _, originErr := tipEvidence(ctx, configuration, tip.Primary, tip.Operation, &admitted.Reader)
	if originErr != nil {
		return WriteResult(land.LocalResult{}, localRecoveryError(d, reference, originErr), asJSON, streams)
	}
	var foldProof foldTipProof
	defer foldProof.close()
	foldPredecessor := ""
	if origin == TipExternal {
		foldPredecessor, err = foldProof.prove(ctx, configuration, tip, false)
		if err != nil {
			return WriteResult(land.LocalResult{}, localRecoveryError(d, reference, err), asJSON, streams)
		}
		if foldPredecessor != "" {
			origin, policyBase = TipLanded, tip.Primary
		}
	}
	if origin == TipExternal {
		if streams.Stderr != nil {
			_, _ = fmt.Fprintln(streams.Stderr, ExternalTipNotice(d.Lines().Primary, tip.Primary))
		}
		if good == "" && !qualify {
			return WriteResult(land.LocalResult{}, localRecoveryError(d, reference, fmt.Errorf("%w: ordinary landing requires explicit checked recovery of the moved main", errExternalMain)), asJSON, streams)
		}
	}
	if streams.Stderr != nil && (d.JJGuards == nil || d.JJGuards.Git == nil || origin == TipLegacy) {
		_, _ = fmt.Fprintln(streams.Stderr, "Legacy profile: physical Git or original operation-anchor proof is unavailable; the configured admission, checks and transaction observation still apply.")
	}
	gitDir := filepath.Join(d.Roots.Repository, ".git")
	checkCommit := candidate
	if good != "" {
		checkCommit = good
	}
	baseCommit := expected
	externalRollback := good != "" && origin == TipExternal
	if qualify || externalRollback {
		if !state.Hex(policyBase, 40) {
			return WriteResult(land.LocalResult{}, errors.New("QUALIFICATION_BASE_UNAVAILABLE: the last Kuku-recorded tip is unavailable; restore retained checked-baseline evidence only if it originally existed; legacy profiles may never have had an init note; without that evidence no in-product qualification or external rollback recovery is available"), asJSON, streams)
		}
		baseCommit = policyBase
	}
	baseTree, err := buildLocalPortable(ctx, gitDir, baseCommit, 0)
	if err != nil {
		return WriteResult(land.LocalResult{}, errors.Join(ErrCommittedInput, err), asJSON, streams)
	}
	checkTree, err := buildLocalPortable(ctx, gitDir, checkCommit, 0)
	if err != nil {
		return WriteResult(land.LocalResult{}, errors.Join(ErrCommittedInput, err), asJSON, streams)
	}
	var delta []boughpublic.Change
	var publicScopes publicPrimaryScopeState
	var externalTipTree *bundle.PortableTree
	checkScopes := func(ctx context.Context) error {
		held, err := land.LocalGenerationLease(ctx)
		if err != nil {
			return err
		}
		return publicScopes.check(ctx, configuration, ref, held, func() ([]boughpublic.Change, error) {
			if delta == nil {
				scopeBase := baseTree
				if externalRollback {

					scopeBase, err = buildLocalPortable(ctx, gitDir, expected, 0)
					if err != nil {
						return nil, errors.Join(ErrCommittedInput, err)
					}
					externalTipTree = scopeBase
				}
				delta, err = primaryStructuralDelta(scopeBase, checkTree)
				if err != nil {
					return nil, err
				}
			}
			return delta, nil
		})
	}

	paths, err := localChangedPaths(baseTree, checkTree)
	if err != nil {
		return WriteResult(land.LocalResult{}, err, asJSON, streams)
	}

	for _, path := range paths {
		if plan.DirectRouteRestricted(d.Qualification, path) {
			message := "direct route is restricted by path-class policy: " + path
			failure := &land.Failure{Message: message, Fix: land.Fix{Kind: "observation", Command: land.OrdinaryTrainRemedy}, Stderr: []byte("TRUNK_GATE_REFUSED: " + message + "\nfix: " + land.OrdinaryTrainRemedy + "\n")}
			return WriteResult(land.LocalResult{}, failure, asJSON, streams)
		}
	}
	var wallSets [][]string
	if len(paths) == 0 || qualify {
		wallSets = [][]string{{d.Qualification.FullCheckSet}}
	}
	selected, err := qualification.SelectWallChecks(d.Qualification, wallSets, paths)
	if err != nil {
		return WriteResult(land.LocalResult{}, err, asJSON, streams)
	}
	wallOmitted, err := qualification.OmittedWallChecks(d.Qualification, wallSets, paths, selected)
	if err != nil {
		return WriteResult(land.LocalResult{}, err, asJSON, streams)
	}
	var omittedChecks []land.LocalCheckOmitted
	for _, o := range wallOmitted {
		omittedChecks = append(omittedChecks, land.LocalCheckOmitted{ID: o.ID, Class: o.Class, Reason: o.Reason})
	}
	checks := make([]land.LocalCheckSpec, 0, len(selected)+len(extras))
	for _, check := range selected {
		checks = append(checks, land.LocalCheckSpec{ID: check.ID, Argv: append([]string{}, check.Argv...), SHA256: check.SHA256})
	}
	var committedPolicySHA256 string
	if d.JJ.Provenance == settings.LocalBytePin {
		resolved, err := requireLocalChecks(d, baseTree, checkTree, checks)
		if err != nil {
			return WriteResult(land.LocalResult{State: "REFUSED_BEFORE_MUTATION", Projection: "none", Candidate: candidate, Before: tip}, err, asJSON, streams)
		}
		if resolved.Governed {
			committedPolicySHA256 = resolved.PolicySHA256
			for idx, id := range resolved.CheckIDs {
				checks[idx].CommittedID = id
			}
			for _, id := range resolved.UnselectedIDs {
				omittedChecks = append(omittedChecks, land.LocalCheckOmitted{ID: id, Reason: "not selected"})
			}
		}
	} else if _, err := kukucheck.ReconcileCommittedCheckUser(d.Qualification.Qualification.CheckUser, baseTree, checkTree); err != nil {
		return WriteResult(land.LocalResult{State: "REFUSED_BEFORE_MUTATION", Projection: "none", Candidate: candidate, Before: tip}, err, asJSON, streams)
	}
	if !qualify {
		approval := ReviewApprovalFrom(ctx)
		if approval != "" && !ValidReviewApproval(approval) {
			return WriteResult(land.LocalResult{State: "REFUSED_BEFORE_MUTATION", Projection: "none", Candidate: candidate, Before: tip}, &kukupolicy.Error{
				Code:    "HUMAN_REVIEW_REQUIRED",
				Message: "invalid --review-approval value",
				Fix:     "supply a bounded printable --review-approval <reviewer>:<ref> without control characters",
			}, asJSON, streams)
		}
		reviewClasses := localReviewClasses(d, paths)
		if rule, required := d.Review.Match(actor, reviewClasses); required && strings.TrimSpace(approval) == "" {
			return WriteResult(land.LocalResult{State: "REFUSED_BEFORE_MUTATION", Projection: "none", Candidate: candidate, Before: tip}, &kukupolicy.Error{
				Code:    "HUMAN_REVIEW_REQUIRED",
				Message: fmt.Sprintf("human review is required by review.required_for rule %q", rule),
				Fix:     fmt.Sprintf("obtain human approval and rerun with --review-approval <reviewer>:<ref> (recorded, not verified; or remove %q from review.required_for)", rule),
			}, asJSON, streams)
		}
		if err := kukucheck.RequireCommittedReview(baseTree, checkTree, actor, reviewClasses, approval); err != nil {
			return WriteResult(land.LocalResult{State: "REFUSED_BEFORE_MUTATION", Projection: "none", Candidate: candidate, Before: tip}, err, asJSON, streams)
		}
		if approval != "" && streams.Stderr != nil {
			_, _ = fmt.Fprintf(streams.Stderr, "kuku: review_approval=%q (recorded, not verified)\n", approval)
		}
	}
	if len(extras) > 0 {
		shell := "/usr/bin/zsh"
		shellArgs := []string{"-df", "-c"}
		if d.JJ.Provenance == settings.LocalBytePin {
			var resolveErr error
			shell, resolveErr = filepath.EvalSymlinks("/bin/sh")
			if resolveErr != nil {
				return WriteResult(land.LocalResult{}, resolveErr, asJSON, streams)
			}
			shellArgs = []string{"-c"}
		}
		sha, pinErr := qualification.ExecutableDigest(shell)
		if pinErr != nil {
			return WriteResult(land.LocalResult{}, pinErr, asJSON, streams)
		}
		for index, command := range extras {
			if command == "" || len(command) > 1<<20 || !utf8.ValidString(command) || strings.ContainsRune(command, 0) {
				return WriteResult(land.LocalResult{}, errors.New("extra checks must be bounded nonempty commands"), asJSON, streams)
			}
			argv := append(append([]string{shell}, shellArgs...), command)
			checks = append(checks, land.LocalCheckSpec{ID: "kuku-extra-" + strconv.Itoa(index+1) + "-" + state.Digest([]byte(command)), Argv: argv, SHA256: sha})
		}
	}
	if len(checks) > 64 {
		return WriteResult(land.LocalResult{}, errors.New("configured and extra checks exceed 64 commands"), asJSON, streams)
	}
	var executedChecks []land.LocalCheckResult
	var isolation string
	recheck := func(ctx context.Context) error {

		ctx = withToolDigests(ctx)
		tools := toolDigestsFrom(ctx)
		if err := verifyCheckInterpreters(ctx, d, checks, executedChecks); err != nil {
			return err
		}
		if err := admitted.Recheck(ctx); err != nil {
			return err
		}
		for _, check := range checks {
			if err := tools.verify(check.Argv, check.SHA256); err != nil {
				return err
			}
		}
		for _, check := range executedChecks {
			if check.InterpreterPath != "" {
				if err := tools.verify([]string{check.InterpreterPath}, check.InterpreterSHA256); err != nil {
					return err
				}
			}
		}
		if err := recheckLocalReuse(d, configuration.Digest(), checkTree, checks, executedChecks); err != nil {
			return err
		}
		return nil
	}
	mutator := jj.Mutator{Executable: admitted.Reader.Executable, Env: admitted.Reader.Env, Dir: d.Roots.Repository}
	originChecked := false
	recheckFold := func(ctx context.Context, observed land.LocalObservation) error {
		if foldPredecessor == "" {
			return nil
		}
		actual, err := foldProof.prove(ctx, configuration, observed, true)
		if err != nil || actual != foldPredecessor {
			return errors.Join(errors.New("authenticated fold predecessor changed"), err)
		}
		return nil
	}
	observe := func(ctx context.Context, request land.LocalRequest) (land.LocalObservation, error) {
		observed, err := observer.Observe(ctx, request)
		if err != nil || originChecked {
			return observed, err
		}
		if foldPredecessor != "" {
			err := recheckFold(ctx, observed)
			originChecked = err == nil
			return observed, err
		}
		if good != "" || qualify {
			return observed, nil
		}
		origin, err := TipOriginObserved(ctx, configuration, observed, admitted.Reader)
		if err != nil {
			return observed, err
		}
		if origin == TipExternal {
			return observed, fmt.Errorf("%w: the moved main requires explicit checked recovery before landing", errExternalMain)
		}
		originChecked = true
		return observed, nil
	}
	transaction := land.LocalTransaction{Train: train, TrainPlan: planSHA, Repository: d.Roots.Repository, ReceiptRoot: d.Roots.Receipts, PrimaryReference: d.Lines().Primary, SettingsSHA256: configuration.Digest(), HistoricalMain: d.HistoricalMain,
		Observe: observe, Recheck: recheck, VerifyHistory: observer.VerifyHistory,
		Predecessor: func(ctx context.Context, request land.LocalRequest, observed land.LocalObservation, snapshot receipt.RootSnapshot) (string, error) {
			if err := checkScopes(ctx); err != nil {
				return "", err
			}
			if foldPredecessor != "" {
				if request.PolicyBase != observed.Primary || request.ExternalRollback {
					return "", errors.New("the selected policy base differs from the authenticated completed fold")
				}
				return foldPredecessor, recheckFold(ctx, observed)
			}
			policy := receipt.ValidationPolicy{ReceiptRoot: d.Roots.Receipts, RepositoryRoot: d.Roots.Repository, PrimaryReference: d.Lines().Primary, HistoricalMain: d.HistoricalMain}
			completed, err := latestLocalCompletion(ctx, snapshot, policy, observed.Primary, observed.Operation, &admitted.Reader)
			if err != nil {
				return "", err
			}
			selectedBase := observed.Primary
			previous := ""
			if completed != nil {
				selectedBase, previous = completed.HeadIntent.Candidate, completed.HeadIntent.Transaction
			} else if note, noteErr := kukustate.ReadCurrentProfile(d.Roots.State); noteErr == nil {
				selectedBase = note.InitMain
			} else if d.RequireLocalHistory {
				return "", fmt.Errorf("cannot read the init policy base under the receipt lock: %w", noteErr)
			}
			if request.PolicyBase != selectedBase || request.ExternalRollback != (request.RollbackOf != "" && selectedBase != observed.Primary) {
				return "", errors.New("the last checked tip, selected policy base or external rollback classification changed; rerun the command with the current receipt history")
			}
			return previous, nil
		},
		Check: func(ctx context.Context, request land.LocalRequest, observed land.LocalObservation) ([]land.LocalCheckResult, error) {

			if train == nil {
				if err := checkScopes(ctx); err != nil {
					return nil, err
				}
			}
			portable := checkTree
			var err error
			if request.Candidate != checkTree.Commit() {
				portable, err = buildLocalPortable(ctx, gitDir, request.Candidate, 0)
			}
			if err != nil || portable.Tree() != observed.CandidateTree || portable.Tree() != checkTree.Tree() {
				return nil, errors.New("the exact committed candidate tree differs from the selected check inputs")
			}

			isolation = "no check launch confirmed"
			observedCtx := qualification.WithCheckIsolationObserver(ctx, func(boundary string) {
				isolation = boundary
			})
			results, err := localCommittedChecks(observedCtx, d, configuration.Digest(), portable, request.Checks, streams)
			if len(results) > 0 && results[0].Reuse != nil {
				isolation = "not run (reused checks)"
			}
			if err == nil {
				err = verifyCheckInterpreters(ctx, d, request.Checks, results)
			}
			if err == nil {
				executedChecks = results
				if d.JJ.Provenance == settings.LocalBytePin && streams.Stderr != nil {
					previous, _ := ctx.Value(comparisonKey{}).(string)
					identity := localCheckIdentity(d, portable.Tree(), results)
					_, err = fmt.Fprintln(streams.Stderr, kukucheck.Comparison(identity, previous))
				}
			}
			return results, err
		},
		Move: func(ctx context.Context, from, to string) error {
			ref, err := profile.ProtectedReference(d.Lines().Primary)
			if err != nil {
				return err
			}
			generation, err := land.LocalGenerationFile(ctx)
			if err != nil {
				return err
			}
			_, err = (refcas.Mutator{Executable: admitted.Reader.Executable, Env: admitted.Reader.Env, Dir: d.Roots.Repository, ExtraFiles: []*os.File{generation}}).MoveNoProjection(ctx, d.Roots.Repository, ref, from, to)
			return err
		},
	}
	request := land.LocalRequest{PolicyBase: baseCommit, CommittedPolicySHA256: committedPolicySHA256, QualifyOnly: qualify, ExternalRollback: externalRollback, Candidate: candidate, Expected: expected, Actor: actor, RollbackOf: good, Checks: checks, OmissionsStatus: receipt.PortableOmissionsRecorded, ChecksOmitted: omittedChecks}
	discarded := false
	if good != "" {

		transaction.Discard = func(ctx context.Context, prepared land.LocalRequest) {
			if recheck(ctx) != nil {
				return
			}
			generation, fileErr := land.LocalGenerationFile(ctx)
			if fileErr != nil {
				return
			}
			cleaner := jj.Mutator{Executable: admitted.Reader.Executable, Env: admitted.Reader.Env, Dir: d.Roots.Repository, ExtraFiles: []*os.File{generation}}
			discarded = cleaner.DiscardRollback(ctx, d.Roots.Repository, expected, good, prepared.Candidate) == nil
		}
		transaction.Prepare = func(ctx context.Context, request land.LocalRequest) (land.LocalRequest, error) {
			if err := checkScopes(ctx); err != nil {
				return request, err
			}
			if err := recheck(ctx); err != nil {
				return request, err
			}
			probe := request
			probe.Candidate = expected
			current, observeErr := observer.Observe(ctx, probe)
			if observeErr != nil || current.Primary != expected || current.Git != expected {
				return request, errors.Join(observeErr, errors.New("rollback expected tip is stale; no restoring commit was prepared"))
			}
			generation, fileErr := land.LocalGenerationFile(ctx)
			if fileErr != nil {
				return request, fileErr
			}
			mutator.ExtraFiles = []*os.File{generation}
			request.Candidate, err = mutator.PrepareRollback(ctx, d.Roots.Repository, expected, good)
			return request, err
		}
	}
	result, err := transaction.Run(ctx, request)
	if capture != nil {
		*capture = result
	}
	err = errors.Join(err, foldProof.close(), admitted.Close())
	if err != nil && good != "" && state.Hex(result.Candidate, 40) && result.State == "REFUSED_BEFORE_MUTATION" {
		note := "the restoring commit " + result.Candidate + " prepared for this attempt was never landed and remains as an extra head; remove it with: jj abandon " + result.Candidate
		if discarded {
			note = "the restoring commit prepared for this attempt was abandoned again; a retry prepares a new one"
		}
		err = &fixNote{error: err, note: note}
	}
	rc := writeLocalResult(result, localRecoveryError(d, reference, err), asJSON, streams, good != "", isolation)
	if rc == 0 && err == nil && externalRollback && result.State == "LANDED" && result.TerminalPublished && streams.Stderr != nil {
		if msg := externalTipCheckUserAdvisory(ctx, gitDir, expected, baseCommit, good, checkTree, result.Candidate, externalTipTree, executedChecks); msg != "" {
			_, _ = fmt.Fprintln(streams.Stderr, msg)
		}
	}
	return rc
}

// externalTipCheckUserAdvisory returns a non-blocking stderr advisory when a
// published LANDED external rollback replaces an unaccepted moved tip whose
// exact, bounded, regular committed .kuku/policy.json strictly decodes with a
// non-null check_user setting. Missing, unreadable, malformed, or null
// check_user inputs never trigger an advisory and never become a gate.
func externalTipCheckUserAdvisory(ctx context.Context, gitDir, movedTip, policyBase, goodCommit string, restoredTree *bundle.PortableTree, restoringCommit string, tipTree *bundle.PortableTree, checks []land.LocalCheckResult) string {
	if !state.Hex(movedTip, 40) || !state.Hex(policyBase, 40) || !state.Hex(goodCommit, 40) || !state.Hex(restoringCommit, 40) || restoredTree == nil {
		return ""
	}
	if tipTree == nil {
		var err error
		tipTree, err = buildLocalPortable(ctx, gitDir, movedTip, 0)
		if err != nil {
			return ""
		}
	}
	raw, err := tipTree.ReadFile(kukucheck.PolicyPath, kukupolicy.MaxPolicyBytes)
	if err != nil {
		return ""
	}
	p, err := kukupolicy.Decode(raw)
	if err != nil || p.CheckUser == nil {
		return ""
	}
	ran, reused := 0, 0
	for _, ch := range checks {
		if ch.Reuse != nil {
			reused++
		} else {
			ran++
		}
	}
	var checkPhrase string
	switch {
	case len(checks) == 0:
		checkPhrase = "No checks ran under verified policy base " + policyBase
	case reused == 0:
		checkPhrase = "Checks ran as the caller under verified policy base " + policyBase
	case ran == 0:
		checkPhrase = "Checks were reused from an exact-tree green qualification under verified policy base " + policyBase
	default:
		checkPhrase = "Checks ran as the caller or were reused from an exact-tree green qualification under verified policy base " + policyBase
	}
	restoringPolicyClause := "its .kuku/policy.json configures no check_user"
	if _, rerr := restoredTree.ReadFile(kukucheck.PolicyPath, kukupolicy.MaxPolicyBytes); errors.Is(rerr, os.ErrNotExist) {
		restoringPolicyClause = "carries no .kuku/policy.json (configures no check_user)"
	}
	return fmt.Sprintf(
		"ROLLBACK_UNACCEPTED_TIP_POLICY: moved tip %s was not landed by kuku; its check_user setting (%s) governs nothing. %s on restored commit %s (tree %s); the restoring commit %s has %s as its parent and %s.",
		movedTip, p.CheckUser.Describe(), checkPhrase, goodCommit, restoredTree.Tree(), restoringCommit, movedTip, restoringPolicyClause,
	)
}

func requireLocalChecks(d settings.DTO, base, candidate *bundle.PortableTree, checks []land.LocalCheckSpec) (kukucheck.CommittedResolution, error) {
	path, err := plan.ExecutionPath(d.Qualification)
	if err != nil {
		return kukucheck.CommittedResolution{}, err
	}
	defaults := localCheckEnvironment(path, reuseHome, reuseTmp)
	var configured []kukucheck.Command
	for _, check := range checks {
		argv, env, err := CheckCommand(check.Argv, append([]string(nil), defaults...))
		if err != nil {
			return kukucheck.CommittedResolution{}, untrustedToolError{err}
		}
		if err = concreteCheck(argv); err != nil {
			return kukucheck.CommittedResolution{}, untrustedToolError{err}
		}
		configured = append(configured, kukucheck.Command{Argv: argv, Env: env, Isolation: d.Qualification.Qualification.Isolation.Effective()})
	}
	var localCU *kukupolicy.CheckUserPolicy
	if d.Qualification.Qualification != nil {
		localCU = d.Qualification.Qualification.CheckUser
	}
	return kukucheck.ResolveCommittedListWithCheckUser(base, candidate, d.Lines().Primary, path, defaults, configured, localCU)
}

func concreteCheck(argv []string) error {
	if err := kukucheck.ConcreteTool(argv[0]); err != nil {
		return err
	}
	if _, interpreter, code := qualification.AdviceCommand(argv); code == "" && interpreter != "" {
		return kukucheck.ConcreteTool(interpreter)
	}
	return nil
}

func localCheckIdentity(d settings.DTO, tree string, results []land.LocalCheckResult) string {
	var inputs []kukucheck.Command
	for _, check := range results {
		argv, _, err := CheckCommand(check.Argv, nil)
		if err != nil || len(check.ExecutedArgv) == 0 {
			return ""
		}
		inputs = append(inputs, kukucheck.Command{
			Argv: argv, Env: check.Env, Dir: ".", ToolSHA256: check.SHA256,
			InterpreterPath: check.InterpreterPath, InterpreterSHA256: check.InterpreterSHA256,
			Isolation: d.Qualification.Qualification.Isolation.Effective(),
		})
	}
	return kukucheck.Identity(tree, inputs)
}

func CallerDirectory(cwd, repository string) (string, string, error) {
	physical, err := filepath.EvalSymlinks(cwd)
	if err != nil || !filepath.IsAbs(physical) {
		return "", "", fmt.Errorf("CALLER_PROJECT_UNREADABLE: invoking directory %q cannot be resolved", cwd)
	}
	for directory := physical; ; directory = filepath.Dir(directory) {
		info, err := os.Lstat(filepath.Join(directory, ".jj"))
		if err == nil {
			if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
				return "", "", fmt.Errorf("CALLER_PROJECT_UNREADABLE: invoking workspace metadata at %q (for %q) is malformed or aliased", filepath.Join(directory, ".jj"), physical)
			}
			return physical, directory, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", "", fmt.Errorf("CALLER_PROJECT_UNREADABLE: invoking workspace metadata at %q (for %q) cannot be inspected", filepath.Join(directory, ".jj"), physical)
		}
		if _, err := os.Lstat(filepath.Join(directory, ".git")); err == nil {
			return "", "", fmt.Errorf("CALLER_PROJECT_MISMATCH: invoking Git project at %q (enclosing %q) is not a configured jj workspace", directory, physical)
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", "", fmt.Errorf("CALLER_PROJECT_UNREADABLE: invoking Git project at %q (enclosing %q) cannot be inspected", directory, physical)
		}
		if directory == filepath.Dir(directory) {
			return repository, "", nil
		}
	}
}

// PortableTree already rejects empty tracked directories, gitlinks and
// unsupported modes. Its leaves therefore determine every directory present.
// Include directory creation/removal and directory-to-leaf replacements even
// when the reserved descendant does not exist in either tree.
func primaryStructuralDelta(base, candidate *bundle.PortableTree) ([]boughpublic.Change, error) {
	type node struct{ kind, digest string }
	nodes := func(t *bundle.PortableTree) (map[string]node, error) {
		var m bundle.Manifest
		if t == nil || json.Unmarshal(t.CanonicalManifest(), &m) != nil || m.Tree != t.Tree() || m.Entries == nil {
			return nil, errors.New("complete primary tree manifest required")
		}
		table := make(map[string]node, len(m.Entries))
		for _, e := range m.Entries {
			kind := ""
			switch e.Mode {
			case "100644":
				kind = "file"
			case "100755":
				kind = "executable"
			case "120000":
				kind = "symlink"
			default:
				return nil, errors.New("unsupported primary tree entry")
			}
			table[e.Path] = node{kind, e.SHA256}
			for path := e.Path; ; {
				at := strings.LastIndexByte(path, '/')
				if at < 0 {
					break
				}
				path = path[:at]
				if _, exists := table[path]; exists {
					break
				}
				table[path] = node{kind: "tree"}
			}
		}
		return table, nil
	}
	before, err := nodes(base)
	if err != nil {
		return nil, err
	}
	after, err := nodes(candidate)
	if err != nil {
		return nil, err
	}
	delta := []boughpublic.Change{}
	for path, now := range after {
		previous, exists := before[path]
		if !exists {
			previous.kind = "absent"
		}
		if now != previous {
			delta = append(delta, boughpublic.Change{Path: path, BeforeType: previous.kind, AfterType: now.kind})
		}
		delete(before, path)
	}
	for path, previous := range before {
		delta = append(delta, boughpublic.Change{Path: path, BeforeType: previous.kind, AfterType: "absent"})
	}
	sort.Slice(delta, func(i, j int) bool { return delta[i].Path < delta[j].Path })
	return delta, nil
}

func localChangedPaths(base, candidate *bundle.PortableTree) ([]string, error) {
	var before, after bundle.Manifest
	if json.Unmarshal(base.CanonicalManifest(), &before) != nil || json.Unmarshal(candidate.CanonicalManifest(), &after) != nil {
		return nil, errors.New("portable tree manifests are unreadable")
	}
	old := make(map[string]bundle.Entry, len(before.Entries))
	for _, row := range before.Entries {
		old[row.Path] = row
	}
	changed := map[string]bool{}
	for _, row := range after.Entries {
		prior, exists := old[row.Path]
		if !exists || prior.Mode != row.Mode || prior.SHA256 != row.SHA256 {
			changed[row.Path] = true
		}
		delete(old, row.Path)
	}
	for path := range old {
		changed[path] = true
	}
	paths := make([]string, 0, len(changed))
	for path := range changed {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	return paths, nil
}

func WriteResult(result land.LocalResult, err error, asJSON bool, streams guardruntime.Streams) int {
	return writeLocalResult(result, err, asJSON, streams, false, "")
}

func writeLocalResult(result land.LocalResult, err error, asJSON bool, streams guardruntime.Streams, rollback bool, isolation string) int {
	code, fix := "LOCAL_LINE_LANDED", ""
	if result.State == "QUALIFIED" {
		code = "LOCAL_LINE_QUALIFIED"
	}
	message := ""

	landingReceipt := ""
	if err == nil && (result.State == "LANDED" || result.State == "QUALIFIED") && result.TerminalPublished && result.TerminalPath != "" && state.Hex(result.TerminalSHA256, 64) {
		landingReceipt = result.TerminalPath + "@" + result.TerminalSHA256
	}
	if err != nil {
		message = err.Error()
		code, fix = "LOCAL_LAND_REFUSED", "run kuku status and kuku doctor to inspect the expected tip, configured checks, and any retained receipt hold (see kuku help receipt); run kuku check after resolving the refusal and prepare a fresh candidate"
		var admission interface{ Diagnostic() []byte }
		if errors.As(err, &admission) {
			diagnostic := admission.Diagnostic()
			if len(diagnostic) > 16<<10 {
				diagnostic = diagnostic[:16<<10]
			}
			message += ": " + strings.TrimSpace(string(diagnostic))

			if !jjAuthored(admission) && strings.Contains(string(diagnostic), "STORE_MISMATCH") {
				code, fix = "LOCAL_CALLER_PROJECT_REFUSED", "invoke from a workspace registered in the selected profile's repository, or from outside any project"
			}
		}
		// A guard diagnostic can precede a failed read in the same chain. Show
		// the child's own words as well instead of the fixed read sentence alone.
		var query *jj.QueryFailure
		if errors.As(err, &query) && !jjAuthored(admission) {
			message += ": " + string(query.Diagnostic())
		}
		var legacy legacyRootOrderFailure
		var policyRefusal *kukupolicy.Error
		toolFix := ToolRemedy(err)
		var work workRootError
		var storage storageHint
		switch {
		case errors.Is(err, ErrStonesCapability):
			code, fix = "STONES_CAPABILITY_UNAVAILABLE", "use stones off for portable local landing, or an explicitly injected native trunk transaction"
		case errors.Is(err, settings.ErrRepositoryIdentity):
			code, fix = "LOCAL_REPOSITORY_IDENTITY_REFUSED", "restore the original repository or explicitly freeze a new profile for the intended repository; never reuse a replaced repository's profile"
		case errors.Is(err, ErrProfile):
			code, fix = "LOCAL_PROFILE_REFUSED", "restore the exact immutable profile or freeze a valid profile bound to the intended repository"
		case errors.As(err, &policyRefusal):
			code, fix = policyRefusal.Code, policyRefusal.Fix
		case toolFix != "":
			code, fix = "LOCAL_TOOL_UNAVAILABLE", toolFix
		case errors.As(err, &work):
			code, fix = "WORK_ROOT_UNAVAILABLE", kukucheck.StorageFix
		case errors.As(err, &storage):
			code, fix = "CHECK_FAILED", kukucheck.StorageFix
		case errors.Is(err, ErrCommittedInput) && errors.Is(err, bundle.ErrSourceBound):
			code, fix = "LOCAL_CANDIDATE_UNAVAILABLE", "the committed tree is larger than the "+strconv.FormatInt(bundle.DefaultPortableMaxBytes>>20, 10)+" MiB that local checks stage; the commit IDs are not at fault. Remove large tracked files from the commit; the bound is fixed"
		case errors.Is(err, ErrCommittedInput):
			code, fix = "LOCAL_CANDIDATE_UNAVAILABLE", "select full commit IDs present in the profile's own complete local repository; do not substitute another project's candidate"
		case errors.Is(err, ErrDefaultWorkspace):
			code, fix = "LOCAL_CALLER_PROJECT_REFUSED", "the profile's repository directory must be the root of the Jujutsu workspace named \"default\"; run `jj workspace list` there, and freeze the profile on the directory that owns that workspace instead of renaming or forgetting it"
		case strings.Contains(err.Error(), "CALLER_PROJECT_"):
			code, fix = "LOCAL_CALLER_PROJECT_REFUSED", "invoke from a workspace registered in the selected profile's repository, or from outside any project"
		case errors.Is(err, receipt.ErrLockHeld):
			fix = "another guarded command holds this profile's receipt lock, usually a landing whose checks are still running; nothing is wrong with the candidate. Wait for that command to finish and run this one again unchanged"
		case errors.As(err, &legacy):
			code, fix = "LEGACY_RECEIPT_ORDER_UNAVAILABLE", LegacyRootRecoveryRemedy(err)
			var reason interface{ LegacyRootOrderReason() string }
			if errors.As(err, &reason) && (reason.LegacyRootOrderReason() == "transient" || reason.LegacyRootOrderReason() == "canceled") {
				code = "LEGACY_RECEIPT_ORDER_RETRY"
			}
		case errors.Is(err, jj.ErrProtectedHistory):
			code, fix = "PROTECTED_HISTORY_UNAVAILABLE", "run kuku qualify to rerun the complete configured policy and checks for the current main, or kuku rollback --to GOOD to prepare and check a forward restoring commit"
		case errors.Is(err, errExternalMain):
			code, fix = "EXTERNAL_MAIN_UNRESOLVED", "run kuku qualify to check the moved main, or kuku rollback --to GOOD to restore it with a checked new commit"
		case errors.Is(err, errSignedQualify):
			code = "SIGNED_QUALIFY_UNAVAILABLE"
		}
		var refusal *land.Failure
		if errors.As(err, &refusal) && refusal.Fix.Command != "" {
			fix = refusal.Fix.Command
		}
		var note *fixNote
		if errors.As(err, &note) {
			fix += "; " + note.note
		}
		if strings.HasPrefix(result.State, "UNKNOWN_") || result.IntentPublished && !result.TerminalPublished {
			code, fix = "LOCAL_TRANSACTION_HELD", "inspect the exact retained intent and terminal; never replay, roll back or retry an unknown protected-reference effect"
		} else if result.State == "LANDED" || result.State == "QUALIFIED" {
			code, fix = "LOCAL_COMPLETION_REPORT_FAILED", "inspect the retained "+result.State+" receipt; the protected-reference operation completed and must not be replayed"
		}
	}
	if asJSON {
		raw, marshalErr := json.Marshal(result)
		var object map[string]any
		if marshalErr != nil || json.Unmarshal(raw, &object) != nil {
			return writeLocalResult(result, errors.Join(err, errors.New("local result serialization failed"), marshalErr), false, streams, rollback, isolation)
		}
		object["schema"], object["code"], object["fix"] = "kuku.local-land-result.v1", code, fix
		if isolation != "" {
			object["isolation"] = isolation
		}
		if landingReceipt != "" {
			object["receipt"] = landingReceipt
		}
		if err != nil {
			object["error"] = message
			if object["state"] == nil || object["state"] == "" {
				object["state"] = "REFUSED_BEFORE_MUTATION"
			}
		}
		if writeErr := json.NewEncoder(streams.Stdout).Encode(object); writeErr != nil {
			return writeLocalResult(result, errors.Join(err, fmt.Errorf("local result output failed: %w", writeErr)), false, streams, rollback, isolation)
		}
	} else if err == nil {
		label := "LANDED"
		if result.State == "QUALIFIED" {
			label = "QUALIFIED"
		}
		if rollback {
			label = "ROLLED BACK"
		}
		if _, writeErr := fmt.Fprintf(streams.Stdout, "%s. main is now %s.\n", label, result.Candidate); writeErr != nil {
			return writeLocalResult(result, fmt.Errorf("local result output failed: %w", writeErr), false, streams, rollback, isolation)
		}
		if landingReceipt != "" {
			if _, writeErr := fmt.Fprintf(streams.Stdout, "Receipt: %s\n", displayReceiptRef(landingReceipt)); writeErr != nil {
				return writeLocalResult(result, fmt.Errorf("local result output failed: %w", writeErr), false, streams, rollback, isolation)
			}
		}
		if rollback {
			if _, writeErr := fmt.Fprintln(streams.Stdout, "To move your working copy onto it: jj rebase -s @ -d main"); writeErr != nil {
				return writeLocalResult(result, fmt.Errorf("local result output failed: %w", writeErr), false, streams, rollback, isolation)
			}
		}
		if isolation != "" {
			if _, writeErr := fmt.Fprintf(streams.Stdout, "isolation: %s\n", isolation); writeErr != nil {
				return writeLocalResult(result, fmt.Errorf("local result output failed: %w", writeErr), false, streams, rollback, isolation)
			}
		}
	}
	if err != nil {
		if !asJSON {
			if isolation != "" {
				_, _ = fmt.Fprintf(streams.Stderr, "isolation: %s\n", isolation)
			}
			message, fix = humanLocalRefusal(result, err, message, fix)
		}
		_, _ = fmt.Fprintf(streams.Stderr, "TRUNK_GATE_REFUSED: %s: %s\nfix: %s\n", code, strconv.QuoteToGraphic(message), strconv.QuoteToGraphic(fix))
		return 1
	}
	return 0
}

// displayReceiptRef prints FILE@SHA256 unquoted when every byte is an ordinary
// shell-safe path character, and falls back to zshcompat.PasteWord otherwise so
// paths containing spaces or metacharacters remain safely pasteable.
func displayReceiptRef(ref string) string {
	if ref == "" {
		return ""
	}
	for i := 0; i < len(ref); i++ {
		c := ref[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '/' || c == '.' || c == '_' || c == '-' || c == '@' || c == ':' || c == '+' || c == '=' {
			continue
		}
		return zshcompat.PasteWord(ref)
	}
	return ref
}

// Human wording is separate from the stable machine report. A Failure already
// contains its diagnostic refusal and remedy; repeating that diagnostic in the
// surrounding refusal would print the same message and fix twice.
func humanLocalRefusal(result land.LocalResult, err error, message, fix string) (string, string) {
	var refusal *land.Failure
	if errors.As(err, &refusal) {
		message = refusal.Message
	}
	var diagnostic interface{ Diagnostic() []byte }
	if refusal == nil && errors.As(err, &diagnostic) && !jjAuthored(diagnostic) {
		message = strings.TrimSpace(string(diagnostic.Diagnostic()))
		if at := strings.Index(message, "\nfix:"); at >= 0 {
			message = message[:at]
		}
		message = strings.TrimPrefix(message, "TRUNK_GATE_REFUSED: ")
		var query *jj.QueryFailure
		if errors.As(err, &query) {
			message += ": " + string(query.Diagnostic())
		}
	}
	if result.State == "REFUSED_BEFORE_MUTATION" && state.Hex(result.Candidate, 40) && refusal != nil &&
		(strings.Contains(refusal.Message, "candidate does not descend") || strings.Contains(fix, "rebase the candidate")) {
		fix = "run jj rebase -s " + result.Candidate + " -d main; then run kuku status --profile FILE@SHA256 to get the new commit IDs and land command"
	}
	if strings.Contains(fix, "CHECK lines above") {
		fix += "; after fixing and editing the commit, its commit ID changes: land the new one, shown by jj log --no-graph -r @- -T commit_id"
	}
	message = strings.ReplaceAll(message, "House policy", "project policy")
	fix = strings.ReplaceAll(fix, "House policy", "project policy")
	return message, fix
}

// jjAuthored reports whether a diagnostic carrier holds text a jj child wrote
// rather than a guard-authored refusal line.
func jjAuthored(carrier interface{ Diagnostic() []byte }) bool {
	switch carrier.(type) {
	case *jj.QueryFailure, *jj.ReadDiagnostics:
		return true
	}
	return false
}

// fixNote adds one sentence to the remedy of the refusal it wraps without
// changing that refusal's text, class or code.
type fixNote struct {
	error
	note string
}

func (n *fixNote) Unwrap() error { return n.error }

func runLocalCommittedChecks(ctx context.Context, d settings.DTO, candidate *bundle.PortableTree, specs []land.LocalCheckSpec, streams guardruntime.Streams) ([]land.LocalCheckResult, error) {
	executionPath, err := plan.ExecutionPath(d.Qualification)
	if err != nil {
		return nil, err
	}
	if len(specs) == 0 {
		return []land.LocalCheckResult{}, nil
	}
	policy := d.Qualification.Qualification
	if policy == nil || policy.CheckConcurrency < 0 || policy.CheckConcurrency > 4 {
		return nil, ErrProfile
	}
	runCtx := ctx
	if policy.Isolation != nil {
		runCtx = qualification.WithCheckIsolation(ctx, *policy.Isolation)
	}
	run := func(spec land.LocalCheckSpec, out guardruntime.Streams) (land.LocalCheckResult, error) {
		if policy.CheckUser != nil {
			return runCommittedCheckViaCheckUser(runCtx, d, policy.CheckUser, candidate, spec, executionPath, int64(policy.OutputCapBytes), out)
		}
		return RunCommittedCheck(runCtx, candidate, spec, executionPath, int64(policy.OutputCapBytes), out)
	}
	return scheduleCommittedChecks(ctx, d, specs, streams, run)
}

// Only the bound profile can admit overlap. Selection and receipt specs
// carry no such permission. An exclusive selected alias of the same
// invocation also fences the marked alias, as on the qualification runner.
func committedParallelChecks(profile plan.Profile, specs []land.LocalCheckSpec) []bool {
	safe := make([]bool, len(specs))
	if !profile.Qualification.Local || profile.Qualification.CheckConcurrency <= 1 {
		return safe
	}
	for i, spec := range specs {
		if strings.HasPrefix(spec.ID, "kuku-extra-") {
			continue
		}
		for _, set := range profile.CheckSets {
			for _, check := range set.Checks {

				if check.ID == spec.ID && check.ParallelSafe && check.SHA256 == spec.SHA256 && slices.Equal(check.Argv, spec.Argv) {
					safe[i] = true
				}
			}
		}
	}
	for i, spec := range specs {
		for j, other := range specs {
			if !safe[j] && other.SHA256 == spec.SHA256 && slices.Equal(other.Argv, spec.Argv) {
				safe[i] = false
				break
			}
		}
	}
	return safe
}

// Keep wave boundaries deterministic. Each check still gets its own tree
// and execution context. Only the coordinator writes caller diagnostics.
func scheduleCommittedChecks(ctx context.Context, d settings.DTO, specs []land.LocalCheckSpec, streams guardruntime.Streams, run func(land.LocalCheckSpec, guardruntime.Streams) (land.LocalCheckResult, error)) ([]land.LocalCheckResult, error) {
	type outcome struct {
		result      land.LocalCheckResult
		err         error
		diagnostics bytes.Buffer
		panicValue  any
	}
	safe := committedParallelChecks(d.Qualification, specs)
	width := d.Qualification.Qualification.CheckConcurrency
	results := make([]land.LocalCheckResult, 0, len(specs))
	var problem error
	var workers sync.WaitGroup
	defer workers.Wait()
	for first := 0; first < len(specs); {
		end := first + 1
		for safe[first] && end < len(specs) && end-first < width && safe[end] {
			end++
		}
		batch := make([]outcome, end-first)
		for i, spec := range specs[first:end] {
			slot := &batch[i]
			slot.err = ctx.Err()
			if slot.err == nil {
				slot.err = verifyCheckInterpreters(ctx, d, []land.LocalCheckSpec{spec}, nil)
			}
			if slot.err != nil {
				batch = batch[:i+1]
				break
			}
			if len(batch) == 1 {
				slot.result, slot.err = run(spec, streams)
				continue
			}
			workers.Add(1)
			go func() {
				defer workers.Done()
				defer func() { slot.panicValue = recover() }()
				var out guardruntime.Streams
				if streams.Stderr != nil {
					out.Stderr = &slot.diagnostics
				}
				slot.result, slot.err = run(spec, out)
			}()
		}
		workers.Wait()
		// Keep diagnostics (including cleanup warnings) from every started
		// check, even when only a prefix can enter the result.
		var failure error
		for i := range batch {
			slot := &batch[i]
			if slot.panicValue != nil {
				panic(slot.panicValue)
			}
			if slot.diagnostics.Len() > 0 {
				if _, err := slot.diagnostics.WriteTo(streams.Stderr); err != nil {
					return results, errors.Join(failure, err)
				}
			}
			if failure != nil {
				continue
			}
			var hint storageHint
			if errors.As(slot.err, &hint) {
				problem = hint
			} else if slot.err != nil {
				failure = slot.err
				continue
			}
			failure = verifyCheckInterpreters(ctx, d, []land.LocalCheckSpec{specs[first+i]}, []land.LocalCheckResult{slot.result})
			if failure == nil {
				results = append(results, slot.result)
			}
		}
		if failure != nil {
			return results, failure
		}
		if err := ctx.Err(); err != nil {
			return results, err
		}
		first = end
	}
	return results, problem
}

func runCommittedCheckViaCheckUser(ctx context.Context, d settings.DTO, checkUser *kukupolicy.CheckUserPolicy, candidate *bundle.PortableTree, spec land.LocalCheckSpec, executionPath string, outputCap int64, streams guardruntime.Streams) (result land.LocalCheckResult, err error) {
	argv, _, err := CheckCommand(spec.Argv, localCheckEnvironment(executionPath, reuseHome, reuseTmp))
	if err != nil {
		return result, err
	}
	if err = concreteCheck(argv); err != nil {
		return result, untrustedToolError{err}
	}
	var archiveBuf bytes.Buffer
	if err := candidate.WriteArchive(ctx, &archiveBuf); err != nil {
		return result, err
	}
	manifest := candidate.CanonicalManifest()
	var isoCopy *kukupolicy.CheckIsolationPolicy
	if d.Qualification.Qualification != nil && d.Qualification.Qualification.Isolation != nil && d.Qualification.Qualification.Isolation.Mode != "" && d.Qualification.Qualification.Isolation.Mode != kukupolicy.IsolationOff {
		isoCopy = d.Qualification.Qualification.Isolation.Clone()
	}
	expectedProfile := checkuser.PinnedCheckProfile{
		ID:             spec.ID,
		Mode:           "local",
		Argv:           append([]string(nil), spec.Argv...),
		PathValue:      executionPath,
		Dir:            ".",
		ToolSHA256:     spec.SHA256,
		OutputBytes:    outputCap,
		TimeoutSeconds: kukupolicy.LocalLandTimeoutSeconds,
		Isolation:      isoCopy,
		Setuid:         checkUser.AllowsSetuidCheck(spec.ID),
	}
	expectedProfileSHA, err := expectedProfile.BindingDigest()
	if err != nil {
		return result, err
	}
	pubReq := checkuser.PublicCheckRequest{
		Schema:                checkuser.PublicRequestSchema,
		Mode:                  "local",
		CheckID:               spec.ID,
		ManifestSHA256:        state.Digest(manifest),
		ExpectedProfileSHA256: expectedProfileSHA,
	}
	check, err := checkuser.RunPublicCheck(ctx, checkUser, pubReq, manifest, archiveBuf.Bytes())
	if err != nil {
		return result, err
	}
	if check.ExecutedProfileSHA256 != expectedProfileSHA {
		return result, fmt.Errorf("CHECK_USER_PROFILE_MISMATCH: worker executed profile %s != expected %s", check.ExecutedProfileSHA256, expectedProfileSHA)
	}
	if check.SHA256 != spec.SHA256 {
		return result, fmt.Errorf("TOOL_PIN_MISMATCH: worker executed tool digest %s != pinned %s", check.SHA256, spec.SHA256)
	}
	result = land.LocalCheckResult{
		LocalCheckSpec:    spec,
		ExecutedArgv:      check.ExecutedArgv,
		Env:               check.Env,
		Dir:               check.Dir,
		InterpreterPath:   check.InterpreterPath,
		InterpreterSHA256: check.InterpreterSHA256,
		OutputSHA256:      check.OutputSHA256,
		Code:              check.Code,
		RC:                check.RC,
	}
	if check.Code == "GREEN" && check.TreeChanged {
		result.Code = "TREE_CHANGED_DURING_CHECK"
	}
	resource := result.Code == "CHECK_FAILED" && kukucheck.StorageHint(result.RC, string(check.Output))
	if result.Code != "GREEN" && streams.Stderr != nil {
		_, _ = fmt.Fprintf(streams.Stderr, "CHECK[%s] %s rc=%d (dedicated check_user %s)\n", spec.ID, result.Code, result.RC, checkUser.User)
		if len(check.Output) > 0 {
			_, _ = streams.Stderr.Write(check.Output)
			if check.Output[len(check.Output)-1] != '\n' {
				_, _ = streams.Stderr.Write([]byte("\n"))
			}
		}
		if check.Truncated {
			_, _ = fmt.Fprintf(streams.Stderr, "CHECK[%s] output truncated at %d bytes\n", spec.ID, outputCap)
		}
		if !resource {
			if remedy := checkRemedy(result.Code, outputCap); remedy != "" {
				_, _ = fmt.Fprintf(streams.Stderr, "fix: %s\n", remedy)
			}
		}
	}
	if resource {
		return result, storageHint{fmt.Errorf("check %s failed (%s; possible machine storage failure)", spec.ID, result.Code)}
	}
	return result, nil
}

func RunCommittedCheck(ctx context.Context, candidate *bundle.PortableTree, spec land.LocalCheckSpec, executionPath string, outputCap int64, streams guardruntime.Streams) (result land.LocalCheckResult, err error) {
	created, err := os.MkdirTemp("", "kuku-land-check-")
	if err != nil {
		return result, workRootError{err}
	}

	world, err := filepath.EvalSymlinks(created)
	if err != nil {
		return result, workRootError{errors.Join(err, os.RemoveAll(created))}
	}

	defer func() {
		if cleanupErr := removeScratch(world); cleanupErr != nil && streams.Stderr != nil {
			_, _ = fmt.Fprintf(streams.Stderr, "CHECK[%s] cleanup: private check copy remains at %s: %s\nfix: remove that directory once no process of the check is still running; the check result above is unaffected\n", spec.ID, world, strconv.QuoteToGraphic(cleanupErr.Error()))
		}
	}()
	tree := filepath.Join(world, "tree")
	if err = candidate.Stage(ctx, tree); err != nil {
		if errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EFBIG) || errors.Is(err, syscall.EDQUOT) || errors.Is(err, syscall.EROFS) {
			return result, workRootError{err}
		}
		return result, err
	}
	home, tmp := filepath.Join(world, "home"), filepath.Join(world, "tmp")
	for _, directory := range []string{home, tmp} {
		if err = os.Mkdir(directory, 0700); err != nil {
			return result, workRootError{err}
		}
	}
	environment := localCheckEnvironment(executionPath, home, tmp)
	ctx, err = qualification.WithOffPrivateCheckWorld(ctx, world)
	if err != nil {
		return result, err
	}
	argv, environment, err := CheckCommand(spec.Argv, environment)
	if err != nil {
		return result, err
	}
	if err = concreteCheck(argv); err != nil {
		return result, untrustedToolError{err}
	}
	checks, err := qualification.RunFreshCommands(ctx, []qualification.AdviceCheck{{ID: spec.ID, Argv: argv, Env: environment, Dir: tree, SHA256: spec.SHA256}}, qualification.AdviceLimits{OutputBytes: outputCap, Timeout: kukupolicy.LocalLandTimeoutSeconds * time.Second})
	if err != nil || len(checks) != 1 {
		return result, errors.Join(err, errors.New("fresh command executor returned no exact check result"))
	}
	check := checks[0]
	result = land.LocalCheckResult{LocalCheckSpec: spec, ExecutedArgv: check.ExecutedArgv, Env: check.Env, Dir: check.Dir, InterpreterPath: check.InterpreterPath, InterpreterSHA256: check.InterpreterSHA256, OutputSHA256: check.OutputSHA256, Code: check.Code, RC: check.RC}
	if check.Code == "GREEN" {
		if err := candidate.VerifyTracked(ctx, tree); err != nil {
			result.Code = "TREE_CHANGED_DURING_CHECK"
		}
	}
	resource := result.Code == "CHECK_FAILED" && kukucheck.StorageHint(result.RC, string(check.Output))
	if streams.Stderr != nil {
		name := spec.ID
		if name == "local-check" {
			name = displayCheck(spec.Argv)
		}
		if _, err := fmt.Fprintf(streams.Stderr, "CHECK[%s]=%s rc=%d\n", name, result.Code, result.RC); err != nil {
			return result, err
		}
		if _, err := streams.Stderr.Write(check.Output); err != nil {
			return result, err
		}
		if result.Code != "GREEN" {

			separator := ""
			if len(check.Output) != 0 && check.Output[len(check.Output)-1] != '\n' {
				separator = "\n"
			}
			remedy := checkRemedy(result.Code, outputCap)
			if resource {
				remedy = kukucheck.StorageFix
			}
			if _, err := fmt.Fprintf(streams.Stderr, "%sfix: %s\n", separator, remedy); err != nil {
				return result, err
			}
		}
	}
	if resource {
		return result, storageHint{fmt.Errorf("check %s failed (rc=%d) with a possible machine storage failure", spec.ID, result.RC)}
	}
	switch result.Code {
	case "TOOL_UNAVAILABLE", "TOOL_PIN_MISMATCH", "TOOL_CHANGED", "INTERPRETER_CHANGED", "INTERPRETER_UNAVAILABLE":
		return result, untrustedToolError{fmt.Errorf("check %s: %s", spec.ID, result.Code)}
	}
	return result, nil
}

// Narrow filesystem failure seam; production always removes through
// qualification.RemoveScratch.
var removeScratch = qualification.RemoveScratch

// checkRemedy names the next step for one landing check code. Landing checks
// come from the frozen profile, so the remedies name the profile and the
// committed tree, never an advisory policy field.
func checkRemedy(code string, outputCap int64) string {
	switch code {
	case "CHECK_FAILED":
		return "the check exited nonzero in a clean copy of the committed candidate, with a private empty HOME and the profile's PATH. Inspect the check output and machine prerequisites before changing the commit"
	case "TREE_CHANGED_DURING_CHECK":
		return "keep tracked check inputs unchanged; write generated files or test mutations to untracked paths or to TMPDIR"
	case "OUTPUT_LIMIT":
		return "the check wrote more than the profile's " + strconv.FormatInt(outputCap, 10) + " byte output cap; make it quieter, for example by sending verbose logs to a file under TMPDIR"
	case "CHECK_TIMEOUT":
		return "the check ran past its time limit; fix the slow or hanging step"
	case "CHECK_CANCELLED":
		return "the run was interrupted before the check finished; run the same command again when ready"
	case "EXEC_START":
		return "the check executable could not start; use a tool built for this machine, or give the script a valid direct interpreter shebang"
	case "TOOL_CHANGED", "INTERPRETER_CHANGED":
		return "the check executable or its interpreter changed while it ran; keep the pinned tool bytes stable, or freeze a new profile after an intended upgrade"
	case "INTERPRETER_UNPINNED", "INTERPRETER_INVALID", "INTERPRETER_UNAVAILABLE":
		return "give the check script a direct shebang naming an installed interpreter, or name the interpreter itself as the check tool"
	case "DIRECTORY_INVALID", "DIRECTORY_CHANGED":
		return "the private check directory was not a stable physical directory; make sure TMPDIR names writable storage that is not replaced while checks run"
	case "PROCESS_CLEANUP", "OUTPUT_CAPTURE":
		return "the check's processes or output could not be collected; make the check wait for its children and close its output before exiting"
	}
	return "inspect the check output above and the local execution environment, then run the same command again"
}

func localCheckEnvironment(executionPath, home, tmp string) []string {
	return kukupolicy.ExecutionEnvironment(kukupolicy.LocalLandEnvDefaults(), executionPath, home, tmp)
}

// Profile argv may use the existing closed env-assignment prefix. Execute the
// absolute pinned tool directly, without PATH lookup or an unpinned env helper.
func CheckCommand(input, environment []string) ([]string, []string, error) {
	return kukupolicy.CheckCommand(input, environment)
}
