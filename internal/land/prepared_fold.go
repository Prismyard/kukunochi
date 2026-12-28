package land

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/prismyard/kukunochi/internal/boughpublic"
	"github.com/prismyard/kukunochi/internal/bundle"
	"github.com/prismyard/kukunochi/internal/gitobject"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/state"
)

var ErrPreparedFold = errors.New("PREPARED_FOLD_REFUSED")

// FoldPreparation is source-owned correlation, not an importable proof format.
// The real check runner supplies Specs/Results; the owner must separately admit
// configuration, caller cleanliness, scopes/disposition and whole-v2 duties.
type FoldPreparation struct {
	Roots                            boughpublic.Roots
	Duties                           boughpublic.DutyVerifier
	Record                           state.Reference
	Generation                       boughpublic.Generation
	Repository, ObjectSource         string
	Main, Bough                      string
	Candidate                        *bundle.PortableTree
	CheckedCommit, CheckedTree       string
	CheckedManifestSHA256            string
	ProfileSHA256, CheckPolicySHA256 string
	Specs                            []LocalCheckSpec
	Results                          []LocalCheckResult
	OmissionsStatus                  string
	ChecksOmitted                    []LocalCheckOmitted
	// For a held reservation, this must be the exact retained preceding event.
	// Reading/validating that history remains the public store owner's task.
	HeldOrigin *boughpublic.Event
}

// PreparedFold binds validated content and the one original operation. It
// grants no mutation authority and is deliberately not a LocalRequest. The
// native non-projecting merge effect is still an explicit existing-file join:
// Transaction.Run currently projects default and cannot safely execute it.
type PreparedFold struct {
	intent            boughpublic.Intent
	record            state.Reference
	source            string
	candidate         *bundle.PortableTree
	checkPolicySHA256 string
	specs             []LocalCheckSpec
	results           []LocalCheckResult
	omissionsStatus   string
	checksOmitted     []LocalCheckOmitted
}

func (p *PreparedFold) Intent() boughpublic.Intent      { return p.intent }
func (p *PreparedFold) Record() state.Reference         { return p.record }
func (p *PreparedFold) ObjectSource() string            { return p.source }
func (p *PreparedFold) Candidate() *bundle.PortableTree { return p.candidate }
func (p *PreparedFold) Checks() ([]LocalCheckSpec, []LocalCheckResult) {
	return cloneFoldChecks(p.specs, p.results)
}

// ExplicitMergeRequest supplies the existing merge-admission vocabulary with
// exactly one noncanonical parent. This seed is NOT completed native admission:
// it lacks the normal observer's caller/default facts and qualified checks.
// No caller may pass it directly to Transaction.Run or use LocalTransaction.
func (p *PreparedFold) ExplicitMergeRequest() Request {
	return Request{Candidate: p.intent.Candidate, ExpectedTrunk: p.intent.ExpectedMain, ExpectedGit: p.intent.ExpectedMain, Admits: []string{p.intent.ExpectedBough}}
}

// PrepareFold validates exact retained identity, both parents, the private
// object closure, final tree/manifest and fresh complete check evidence. It
// performs only read-only observation. A proven/initiated primary is never
// newly prepared here; recovery belongs to the retained native transaction.
func PrepareFold(ctx context.Context, input FoldPreparation) (result *PreparedFold, err error) {
	refuse := func(cause error) (*PreparedFold, error) { return nil, errors.Join(ErrPreparedFold, cause) }
	if ctx == nil || input.Candidate == nil || input.Duties == nil {
		return refuse(errors.New("context, exact content and independent custody required"))
	}
	if err := ctx.Err(); err != nil {
		return refuse(err)
	}
	if !filepath.IsAbs(input.Repository) || filepath.Clean(input.Repository) != input.Repository || input.Repository == "/" || !filepath.IsAbs(input.ObjectSource) || filepath.Clean(input.ObjectSource) != input.ObjectSource || input.Repository == input.ObjectSource || strings.HasPrefix(input.ObjectSource, input.Repository+"/") || strings.HasPrefix(input.Repository, input.ObjectSource+"/") {
		return refuse(errors.New("private source must be disjoint from the source repository"))
	}
	s, fault := boughpublic.ReadSnapshot(ctx, input.Roots, input.Duties)
	if fault != nil {
		return refuse(fault)
	}
	var row boughpublic.Live
	for _, candidate := range s.Generations() {
		if candidate.Key == input.Generation {
			row = candidate
		}
	}
	i := row.Intent
	raw, encodeErr := state.Encode(i)
	sha := state.Digest(raw)
	wantRef := state.Reference{Path: filepath.Join(input.Roots.Boughs, "public-v1/requests", sha+".json"), SHA256: sha}
	if encodeErr != nil || row.Key != input.Generation || i.Kind != "fold" || i.Bough != input.Generation || row.Event.IntentSHA256 != sha || input.Record != wantRef || i.ExpectedMain != input.Main || i.ExpectedBough != input.Bough || i.ProfileSHA256 != input.ProfileSHA256 || row.Formation.QualificationPolicySHA256 != input.CheckPolicySHA256 {
		return refuse(errors.New("retained original fold, generation, parents or policy differs"))
	}
	origin := row.Event
	if origin.Phase == "hold" {
		if input.HeldOrigin == nil {
			return refuse(errors.New("held reservation history unavailable"))
		}
		previous, err := state.Encode(*input.HeldOrigin)
		if err != nil || state.Digest(previous) != row.Event.PreviousEvent || input.HeldOrigin.Bough != row.Key || input.HeldOrigin.IntentSHA256 != sha || input.HeldOrigin.Base != row.Event.Base || input.HeldOrigin.Head != row.Event.Head || input.HeldOrigin.Epoch != row.Event.Epoch {
			return refuse(errors.New("held origin is not the exact canonical predecessor"))
		}
		origin = *input.HeldOrigin
	}
	if origin.Phase != "reserved" || input.Main == input.Bough || input.Candidate.Commit() != i.Candidate || input.Candidate.Tree() != i.CheckedTree || input.CheckedCommit != i.Candidate || input.CheckedTree != i.CheckedTree || input.CheckedManifestSHA256 != input.Candidate.Digest() || input.Candidate.ByteCount() > bundle.DefaultPortableMaxBytes || input.Candidate.PathCount() > bundle.MaxPaths {
		return refuse(errors.New("fold is no longer uninitiated, or composition identity/bounds differ"))
	}
	if err := receipt.ValidateLocalChecks(input.Specs, input.Results); err != nil {
		return refuse(err)
	}
	for _, checked := range input.Results {
		if checked.Reuse != nil {
			return refuse(errors.New("prepared fold requires fresh checks"))
		}
	}
	if err := receipt.ValidateLocalOmissions(input.OmissionsStatus, input.ChecksOmitted, input.Results, ""); err != nil {
		return refuse(err)
	}
	current, err := bundle.BuildPortable(ctx, input.ObjectSource, i.Candidate, bundle.DefaultPortableMaxBytes)
	if err != nil || current.Digest() != input.Candidate.Digest() {
		return refuse(errors.Join(errors.New("private object source differs from the checked exact manifest"), err))
	}
	objects, err := gitobject.Open(input.ObjectSource)
	if err != nil {
		return refuse(err)
	}
	commit, readErr := objects.Commit(ctx, i.Candidate)
	closeErr := objects.Close()
	if readErr != nil || closeErr != nil || commit.Tree != i.CheckedTree || !reflect.DeepEqual(commit.Parents, []string{input.Main, input.Bough}) {
		return refuse(errors.Join(errors.New("candidate is not the exact ordered two-parent composition"), readErr, closeErr))
	}
	specs, results := cloneFoldChecks(input.Specs, input.Results)
	var omitted []LocalCheckOmitted
	if len(input.ChecksOmitted) > 0 {
		omitted = append([]LocalCheckOmitted(nil), input.ChecksOmitted...)
	}
	return &PreparedFold{intent: i, record: input.Record, source: input.ObjectSource, candidate: current, checkPolicySHA256: input.CheckPolicySHA256, specs: specs, results: results, omissionsStatus: input.OmissionsStatus, checksOmitted: omitted}, nil
}

func cloneFoldChecks(specs []LocalCheckSpec, results []LocalCheckResult) ([]LocalCheckSpec, []LocalCheckResult) {
	s := append([]LocalCheckSpec(nil), specs...)
	r := append([]LocalCheckResult(nil), results...)
	for n := range s {
		s[n].Argv = append([]string(nil), s[n].Argv...)
	}
	for n := range r {
		r[n].Argv = append([]string(nil), r[n].Argv...)
		r[n].ExecutedArgv = append([]string(nil), r[n].ExecutedArgv...)
		r[n].Env = append([]string(nil), r[n].Env...)
		if r[n].Reuse != nil {
			value := *r[n].Reuse
			r[n].Reuse = &value
		}
	}
	return s, r
}
