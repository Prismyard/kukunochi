package kukulocal

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/prismyard/kukunochi/internal/bundle"
	"github.com/prismyard/kukunochi/internal/checkuser"
	"github.com/prismyard/kukunochi/internal/kukucheck"
	"github.com/prismyard/kukunochi/internal/kukupolicy"
	"github.com/prismyard/kukunochi/internal/land"
	"github.com/prismyard/kukunochi/internal/plan"
	"github.com/prismyard/kukunochi/internal/qualification"
	"github.com/prismyard/kukunochi/internal/receipt"
	guardruntime "github.com/prismyard/kukunochi/internal/runtime"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
)

const (
	MaxBoughCheckBases         = 64
	MaxBoughCheckWalls         = 64
	MaxBoughCheckSetReferences = 256
	MaxBoughChecks             = 64
	MaxBoughCheckChangedPaths  = 2 * bundle.MaxPaths
)

var (
	ErrBoughCheckInput   = errors.New("BOUGH_CHECK_INPUT_REFUSED")
	ErrBoughChecksFailed = errors.New("BOUGH_CHECKS_FAILED")
)

// BoughCheckTree identifies one immutable committed input. ManifestSHA256 is
// PortableTree.Digest(), which binds the commit as well as its tree contents.
type BoughCheckTree struct {
	Commit, Tree, ManifestSHA256 string
}

// BoughCheckRequest is an in-process execution request, not a wall or formation
// record. The consumer supplies verified wall sets and every captured comparison
// base relevant to this operation. Changed paths are derived here, never trusted
// as caller metadata. Fold supplies the exact composed Candidate for all checks.
type BoughCheckRequest struct {
	Bases     []*bundle.PortableTree
	Candidate *bundle.PortableTree
	Expected  BoughCheckTree
	WallSets  [][]string
}

// BoughCheckRun retains exact inputs and fresh results, including partial/red
// results on failure. Only a nil RunBoughChecks error means every selected check
// passed. ProfileSHA256 binds settings; CheckProfileSHA256 binds plan.Profile
// only and does not replace the consumer's complete formation-policy binding.
type BoughCheckRun struct {
	Bases                             []BoughCheckTree
	Candidate                         BoughCheckTree
	ProfileSHA256, CheckProfileSHA256 string
	Specs                             []land.LocalCheckSpec
	Results                           []land.LocalCheckResult
	OmissionsStatus                   string                      `json:",omitempty"`
	ChecksOmitted                     []receipt.LocalCheckOmitted `json:",omitempty"`
}

// RunBoughChecks runs the complete wall/path-policy union through kuku's normal
// committed-check executor, without green reuse, repository mutation or receipt
// publication. The consumer owns admission, formation/profile binding and the
// transaction's final generation/tip recheck. These same-UID private copies are
// not a sandbox: process-group cleanup does not contain detached descendants,
// and neither the copies nor proxy-off variables enforce zero network.
func RunBoughChecks(ctx context.Context, cfg settings.Configuration, req BoughCheckRequest, streams guardruntime.Streams) (run BoughCheckRun, err error) {
	refuse := func(message string) (BoughCheckRun, error) {
		return run, fmt.Errorf("%w: %s", ErrBoughCheckInput, message)
	}
	if ctx == nil {
		return refuse("a context is required")
	}
	if err := ctx.Err(); err != nil {
		return run, err
	}
	if !state.Hex(cfg.Digest(), 64) {
		return refuse("an immutable settings configuration is required")
	}
	d := cfg.View()
	if d.Policy != "wild" || d.Mode() != settings.LandingLocal || d.Qualification.Qualification == nil || !d.Qualification.Qualification.Local {
		return refuse("portable checks require the explicit local project qualification policy")
	}
	if d.Qualification.Qualification.CheckUser != nil {
		if _, cuErr := checkuser.ReconcileCheckUser(nil, d.Qualification.Qualification.CheckUser); cuErr != nil {
			return run, fmt.Errorf("%w: %w", ErrBoughCheckInput, cuErr)
		}
	}
	if len(req.Bases) < 1 || len(req.Bases) > MaxBoughCheckBases || len(req.WallSets) < 1 || len(req.WallSets) > MaxBoughCheckWalls {
		return refuse("comparison bases or wall groups are missing or exceed their bounds")
	}
	identity, valid := boughCheckTree(req.Candidate)
	if !valid || identity != req.Expected {
		return refuse("the exact candidate commit, tree and manifest must match the pinned input")
	}
	checkUserTrees := make([]*bundle.PortableTree, 0, len(req.Bases)+1)
	checkUserTrees = append(checkUserTrees, req.Bases...)
	checkUserTrees = append(checkUserTrees, req.Candidate)
	if _, err := kukucheck.ReconcileCommittedCheckUser(d.Qualification.Qualification.CheckUser, checkUserTrees...); err != nil {
		return run, fmt.Errorf("%w: %w", ErrBoughCheckInput, err)
	}
	run.Candidate, run.ProfileSHA256 = identity, cfg.Digest()
	run.CheckProfileSHA256, err = plan.ProfileDigest(d.Qualification)
	if err != nil {
		return run, fmt.Errorf("%w: qualification profile: %w", ErrBoughCheckInput, err)
	}

	known := make(map[string]bool, len(d.Qualification.CheckSets))
	environmentBound := make(map[string]bool)
	for _, set := range d.Qualification.CheckSets {
		known[set.Name] = true
		for _, check := range set.Checks {
			environmentBound[check.ID] = set.RequiresEnvironment
		}
	}
	references := 0
	for _, sets := range req.WallSets {
		if len(sets) == 0 || len(sets) > MaxBoughCheckSetReferences-references {
			return refuse("wall check sets are missing or exceed the reference bound")
		}
		references += len(sets)
		seen := make(map[string]bool, len(sets))
		for _, name := range sets {
			if !known[name] || seen[name] {
				return refuse("a wall check set is unknown or repeated within that wall")
			}
			seen[name] = true
		}
	}

	paths := make(map[string]bool)
	bases := make(map[BoughCheckTree]bool, len(req.Bases))
	for _, base := range req.Bases {
		if err := ctx.Err(); err != nil {
			return run, err
		}
		baseID, valid := boughCheckTree(base)
		if !valid {
			return refuse("a comparison tree is unavailable or exceeds the portable input bound")
		}
		if bases[baseID] {
			continue
		}
		bases[baseID] = true
		run.Bases = append(run.Bases, baseID)
		changed, err := localChangedPaths(base, req.Candidate)
		if err != nil {
			return run, fmt.Errorf("%w: comparison paths: %w", ErrBoughCheckInput, err)
		}
		for _, path := range changed {
			paths[path] = true
			if len(paths) > MaxBoughCheckChangedPaths {
				return refuse("the complete comparison path union exceeds its bound")
			}
		}
	}
	changedPaths := make([]string, 0, len(paths))
	for path := range paths {
		changedPaths = append(changedPaths, path)
	}
	sort.Strings(changedPaths)
	selected, err := qualification.SelectWallChecks(d.Qualification, req.WallSets, changedPaths)
	if err != nil {
		return run, fmt.Errorf("%w: complete wall selection: %w", ErrBoughCheckInput, err)
	}
	wallOmitted, err := qualification.OmittedWallChecks(d.Qualification, req.WallSets, changedPaths, selected)
	if err != nil {
		return run, fmt.Errorf("%w: complete wall omissions: %w", ErrBoughCheckInput, err)
	}
	run.OmissionsStatus = receipt.PortableOmissionsRecorded
	if len(wallOmitted) > 0 {
		run.ChecksOmitted = make([]receipt.LocalCheckOmitted, 0, len(wallOmitted))
		for _, o := range wallOmitted {
			run.ChecksOmitted = append(run.ChecksOmitted, receipt.LocalCheckOmitted{ID: o.ID, Class: o.Class, Reason: o.Reason})
		}
	}
	if len(selected) < 1 || len(selected) > MaxBoughChecks {
		return refuse("the complete selected check list exceeds the retained local-check bound")
	}
	for _, check := range selected {
		if check.Execution != "local-static" || environmentBound[check.ID] {
			return refuse("a selected check requires unsupported runner or environment-bound execution")
		}
		if err := kukupolicy.ValidateCommittedCheckArgv(check.Argv); err != nil {
			return run, fmt.Errorf("%w: check %s: %w", ErrBoughCheckInput, check.ID, err)
		}
		run.Specs = append(run.Specs, land.LocalCheckSpec{ID: check.ID, Argv: append([]string{}, check.Argv...), SHA256: check.SHA256})
	}

	ctx = withToolDigests(ctx)
	for _, spec := range run.Specs {
		if err := toolDigestsFrom(ctx).verify(spec.Argv, spec.SHA256); err != nil {
			return run, fmt.Errorf("%w: check %s: %w", ErrBoughCheckInput, spec.ID, err)
		}
	}
	if err := verifyCheckInterpreters(ctx, d, run.Specs, nil); err != nil {
		return run, fmt.Errorf("%w: interpreter consent: %w", ErrBoughCheckInput, err)
	}
	run.Results, err = runLocalCommittedChecks(ctx, d, req.Candidate, run.Specs, streams)
	if err != nil {
		return run, fmt.Errorf("%w: execution incomplete: %w", ErrBoughChecksFailed, err)
	}
	if err := ctx.Err(); err != nil {
		return run, fmt.Errorf("%w: %w", ErrBoughChecksFailed, err)
	}
	if err := receipt.ValidateLocalChecks(run.Specs, run.Results); err != nil {
		return run, fmt.Errorf("%w: %w", ErrBoughChecksFailed, err)
	}
	return run, nil
}

func boughCheckTree(tree *bundle.PortableTree) (BoughCheckTree, bool) {
	if tree == nil {
		return BoughCheckTree{}, false
	}
	id := BoughCheckTree{Commit: tree.Commit(), Tree: tree.Tree(), ManifestSHA256: tree.Digest()}
	return id, state.Hex(id.Commit, 40) && state.Hex(id.Tree, 40) && state.Hex(id.ManifestSHA256, 64) && tree.ByteCount() >= 0 && tree.ByteCount() <= bundle.DefaultPortableMaxBytes && tree.PathCount() <= bundle.MaxPaths
}
