package land

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/prismyard/kukunochi/internal/jj"
	"github.com/prismyard/kukunochi/internal/profile"
	"github.com/prismyard/kukunochi/internal/rawtree"
	"github.com/prismyard/kukunochi/internal/state"
)

// LocalObserver uses only operation-pinned reads and committed Git objects. It
// never asks Jujutsu to snapshot, update, or classify caller filesystem bytes.
type LocalObserver struct {
	PhysicalGit      func(context.Context) (string, error)
	Reader           jj.Reader
	Repository       string
	PrimaryReference string
}

func (o LocalObserver) resolve(ctx context.Context, op, rev string) (string, error) {
	raw, diagnostic, err := o.Reader.QueryWithDiagnostics(ctx, o.Repository, op, "log", "--no-graph", "-r", rev, "-T", `commit_id ++ "\n"`)
	if err != nil {
		return "", err
	}
	if len(diagnostic) != 0 {
		return "", &jj.ReadDiagnostics{Message: "local revision read emitted diagnostics: " + rev, Stderr: diagnostic}
	}
	value := strings.TrimSuffix(string(raw), "\n")
	if !state.Hex(value, 40) {
		return "", errors.New("local revision does not resolve to one clean exact commit: " + rev)
	}
	return value, nil
}

// ObserveTip reads the pinned protected pair and, when configured, compares
// the physical Git ref without importing it into Jujutsu.
func (o LocalObserver) ObserveTip(ctx context.Context) (result LocalObservation, err error) {
	if _, err := profile.ProtectedReference(o.PrimaryReference); err != nil {
		return result, err
	}
	if !localAbsolute(o.Repository) {
		return result, errors.New("local observer requires a repository and exact candidate")
	}
	result.Operation, err = o.Reader.CaptureOperation(ctx, o.Repository)
	if err != nil {
		return result, err
	}
	result.Primary, err = o.resolve(ctx, result.Operation, "bookmarks(exact:"+strconv.Quote(o.PrimaryReference)+")")
	if err != nil {
		return result, err
	}
	result.Git, err = o.resolve(ctx, result.Operation, "remote_bookmarks(exact:"+strconv.Quote(o.PrimaryReference)+", exact:\"git\")")
	if err == nil && o.PhysicalGit != nil {
		physical, probeErr := o.PhysicalGit(ctx)
		if probeErr != nil {
			return result, probeErr
		}
		if physical != result.Git {
			return result, fmt.Errorf("PHYSICAL_MAIN_REF_DRIFT: physical Git main is %s but JJ records %s; import the raw Git move with jj git import, then kuku qualify or kuku rollback", physical, result.Git)
		}
	}
	return result, err
}

func (o LocalObserver) Observe(ctx context.Context, request LocalRequest) (result LocalObservation, err error) {
	if _, err := profile.ProtectedReference(o.PrimaryReference); err != nil {
		return result, err
	}
	if !localAbsolute(o.Repository) || !state.Hex(request.Candidate, 40) {
		return result, errors.New("local observer requires a repository and exact candidate")
	}
	result, err = o.ObserveTip(ctx)
	if err != nil {
		return result, err
	}
	op := result.Operation
	raw, diagnostic, err := o.Reader.QueryWithDiagnostics(ctx, o.Repository, op, "log", "--no-graph", "-r", "commit_id("+request.Candidate+")", "-T", `commit_id ++ "\x1f" ++ parents.map(|p| p.commit_id()).join("\n") ++ "\x1f" ++ if(conflict, "conflict", "clean")`)
	if err != nil {
		return result, errors.Join(err, errors.New("local candidate identity differs"))
	}
	if len(diagnostic) != 0 {
		return result, &jj.ReadDiagnostics{Message: "local candidate read emitted diagnostics", Stderr: diagnostic}
	}
	exact, rest, ok := strings.Cut(string(raw), "\x1f")
	if !ok || exact != request.Candidate {
		return result, errors.New("local candidate identity differs")
	}
	parents, clean, ok := strings.Cut(rest, "\x1f")
	if !ok || clean != "clean" {
		return result, errors.New("local candidate is conflicted or unreadable")
	}
	result.CandidateParents = strings.Split(parents, "\n")
	if parents == "" {
		result.CandidateParents = []string{}
	}
	for _, parent := range result.CandidateParents {
		if !state.Hex(parent, 40) {
			return result, errors.New("local candidate parent invalid")
		}
	}
	result.CandidateTree, err = rawtree.ResolveTree(ctx, filepath.Join(o.Repository, ".git"), request.Candidate)
	if err != nil {
		return result, err
	}
	if !state.Hex(request.Expected, 40) {
		return result, errors.New("local expected tip is not exact")
	}
	raw, diagnostic, err = o.Reader.QueryWithDiagnostics(ctx, o.Repository, op, "log", "--no-graph", "-r", "commit_id("+request.Expected+") & ancestors(commit_id("+request.Candidate+"))", "-T", `commit_id`)
	if err == nil && len(diagnostic) != 0 {
		err = &jj.ReadDiagnostics{Message: "local expected ancestry read emitted diagnostics", Stderr: diagnostic}
	}
	if err != nil {
		return result, errors.Join(err, errors.New("local expected ancestry is unreadable"))
	}
	result.ExpectedAncestor = string(raw) == request.Expected
	raw, diagnostic, err = o.Reader.QueryWithDiagnostics(ctx, o.Repository, op, "log", "--no-graph", "-r", "(commit_id("+request.Expected+")..commit_id("+request.Candidate+")) & merges()", "-T", `commit_id ++ "\n"`)
	if err == nil && len(diagnostic) != 0 {
		err = &jj.ReadDiagnostics{Message: "local candidate merge range read emitted diagnostics", Stderr: diagnostic}
	}
	if err != nil {
		return result, errors.Join(err, errors.New("local candidate merge range is unreadable"))
	}
	result.RangeMerges = []string{}
	if len(raw) != 0 {
		for _, id := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
			if !state.Hex(id, 40) {
				return result, errors.New("local candidate merge range malformed")
			}
			result.RangeMerges = append(result.RangeMerges, id)
		}
		sort.Strings(result.RangeMerges)
	}
	rooms, err := o.Reader.RegisteredRoomsDiagnosed(ctx, o.Repository, op)
	if err != nil {
		return result, err
	}
	result.WorkspaceTargets = make([]LocalWorkspace, 0, len(rooms))
	for _, room := range rooms {
		if room.Root == nil {
			return result, errors.New("local workspace root is unavailable")
		}
		result.WorkspaceTargets = append(result.WorkspaceTargets, LocalWorkspace{Name: room.Name, Root: *room.Root, Target: room.Target})
	}
	sort.Slice(result.WorkspaceTargets, func(i, j int) bool { return result.WorkspaceTargets[i].Name < result.WorkspaceTargets[j].Name })
	return result, nil
}

// VerifyHistory checks the full bounded operation interval, not only its
// endpoints. An away-and-back protected-ref movement can never disappear into
// a matching final observation; unrelated operations remain acceptable.
func (o LocalObserver) VerifyHistory(ctx context.Context, request LocalRequest, before, after LocalObservation, moved bool) error {
	steps, err := o.Reader.LocalLandingTransitions(ctx, o.Repository, before.Operation, after.Operation, o.PrimaryReference)
	if err != nil {
		return err
	}
	if !moved {
		if len(steps) != 0 {
			return errors.New("local governed pointer changed during qualification or preparation")
		}
		return nil
	}
	defaultTarget := ""
	for _, workspace := range before.WorkspaceTargets {
		if workspace.Name == "default" {
			defaultTarget = workspace.Target
		}
	}
	if defaultTarget == "" || len(steps) != 1 || steps[0].LocalTrunk != request.Candidate || steps[0].GitTrunk != request.Candidate || steps[0].DefaultTarget != defaultTarget {
		return errors.New("local effect history is not exactly the declared non-projecting reference move")
	}
	return nil
}
