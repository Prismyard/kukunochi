package room

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/prismyard/kukunochi/internal/state"
)

// MemberSample contains observed materialization facts, without interpreting a
// fleet annex or granting a close. The fleet consumer applies its own gates.
type MemberSample struct {
	At                                                               time.Time
	Operation, Workspace, Root, Repository                           string
	Target                                                           TargetEvidence
	Card                                                             CardEvidence
	Carrier                                                          BookmarkEvidence
	Trunk                                                            string
	HeadToCandidate, CandidateToTrunk, SourceToTarget, ParentToTrunk []CommitNode
	Patterns                                                         []string
	Physical                                                         Physical
}

// ReadMaterializationDocument retains actual bytes and custody independently of
// the caller's digest. A wrong digest can then hold its named room only.
func ReadMaterializationDocument(path string) (CardEvidence, error) {
	if !canonicalPath(path) {
		return CardEvidence{}, errors.New("noncanonical document")
	}
	root, _, err := state.OpenReadRoot(filepath.Dir(path))
	if err != nil {
		return CardEvidence{}, err
	}
	defer root.Close()
	raw, info, err := readBoundRegular(root, filepath.Base(path), 1<<20)
	if err != nil {
		return CardEvidence{}, err
	}
	identity, err := fileIdentity(info)
	if err != nil {
		return CardEvidence{}, err
	}
	return CardEvidence{Reference: state.Reference{Path: path, SHA256: state.Digest(raw)}, Raw: raw, Identity: identity}, nil
}

// ObserveMember shares the standalone observer's pinned tools, descriptor
// custody, raw Git tree and physical comparison. Invalid per-room facts remain
// absent facts, so one bad card/release/target does not erase fleet accounting.
func (b *Standalone) ObserveMember(ctx context.Context, name, head, candidate string, landing bool) (sample MemberSample, err error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	b.mu.Lock()
	defer b.mu.Unlock()
	if err = b.end(); err != nil {
		return sample, err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, b.end())
		}
	}()
	p := b.profile
	if !ValidName(name) || name == "default" || !state.Hex(head, 40) || !state.Hex(candidate, 40) {
		return sample, errors.New("member binding unavailable")
	}
	if err = checkTool(p.Reader.Executable, p.JJSHA256); err != nil {
		return sample, err
	}
	for _, path := range []string{p.Pool, p.RepositoryRoot, p.Repository, p.GitDirectory} {
		if _, _, err = b.retain(path); err != nil {
			return sample, err
		}
	}
	if err = b.bindAnchor(ctx); err != nil {
		return sample, err
	}
	op, err := b.operation(ctx)
	if err != nil {
		return sample, err
	}
	registered, err := p.Reader.RegisteredRooms(ctx, p.RepositoryRoot, op)
	if err != nil {
		return sample, err
	}
	rootPath, target, matches := filepath.Join(p.Pool, name), "", 0
	for _, item := range registered {
		if item.Name == name && item.Root != nil && *item.Root == rootPath {
			target = item.Target
			matches++
		}
	}
	if matches != 1 {
		return sample, errors.New("member registry/root binding unavailable")
	}
	if _, _, err = b.retain(rootPath); err != nil {
		return sample, err
	}
	control, _, err := b.retain(filepath.Join(rootPath, ".jj"))
	if err != nil {
		return sample, err
	}
	locator, _, err := b.retainLeaf(control, "repo", 4096)
	if err != nil {
		return sample, err
	}
	literal := string(locator)
	resolved := literal
	if !filepath.IsAbs(resolved) {
		resolved = filepath.Join(rootPath, ".jj", resolved)
	}
	if literal == "" || strings.ContainsAny(literal, "\x00\r\n") || filepath.Clean(resolved) != p.Repository {
		return sample, errors.New("member shared repository differs")
	}
	sample = MemberSample{Operation: op, Workspace: name, Root: rootPath, Repository: p.RepositoryRoot, Patterns: []string{}, HeadToCandidate: []CommitNode{}, CandidateToTrunk: []CommitNode{}, SourceToTarget: []CommitNode{}, ParentToTrunk: []CommitNode{}}
	cards, _, cardErr := b.retain(p.CardRoot)
	if cardErr == nil {
		raw, info, readErr := b.retainLeaf(cards, name+".json", 1<<20)
		if readErr == nil {
			identity, identityErr := fileIdentity(info)
			if identityErr == nil {
				sample.Card = CardEvidence{Reference: state.Reference{Path: filepath.Join(p.CardRoot, name+".json"), SHA256: state.Digest(raw)}, Identity: identity, Raw: raw}
			}
		}
		if reconciliationClear(cards, name) != nil {
			sample.Card = CardEvidence{}
		}
	}
	card, _ := AdmitCard(sample.Card.Raw, name, rootPath)
	commit, commitErr := p.Reader.RoomCommit(ctx, p.RepositoryRoot, op, target)
	if commitErr == nil {
		sample.Target = TargetEvidence{Operation: op, Commit: commit.Commit, Parents: commit.Parents, Empty: commit.Empty && len(commit.Bookmarks) == 0 && slices.Equal(commit.Workspaces, []string{name}), Conflict: commit.Conflict}
		wcRoot, _, wcErr := b.retain(filepath.Join(rootPath, ".jj", "working_copy"))
		if wcErr != nil {
			return sample, wcErr
		}
		for _, leaf := range []string{"checkout", "tree_state", "type"} {
			if _, _, err = b.retainLeaf(wcRoot, leaf, 64<<20); err != nil {
				return sample, err
			}
		}
		working, workingErr := p.Reader.RoomWorkingCopy(ctx, rootPath, op)
		physical, physicalErr := p.Reader.RoomCurrent(ctx, rootPath, op)
		if workingErr == nil && physicalErr == nil && physical.Commit == target && slices.Equal(physical.Workspaces, []string{name}) {
			sample.Target.RecordedTree = working.Tree
			sample.Target.WorkingCopyOperation = working.Operation
			sample.Patterns = working.Patterns
			tree, tracked, treeErr := b.rawTree(ctx, commit.Commit, commit.Parents)
			if treeErr == nil {
				sample.Target.Tree = tree
				sample.Physical, _ = InspectPhysical(rootPath, tracked, len(working.Patterns) == 0)
			}
			oldRooms, oldErr := p.Reader.RegisteredRooms(ctx, p.RepositoryRoot, working.Operation)
			bound := false
			for _, old := range oldRooms {
				bound = bound || old.Name == name && old.Target == target && old.Root != nil && *old.Root == rootPath
			}
			if oldErr != nil || !bound {
				sample.Target.Empty = false
			}
			fresh, freshErr := p.Reader.RoomWorkingCopy(ctx, rootPath, op)
			if freshErr != nil || fresh.Tree != working.Tree || fresh.Operation != working.Operation || !slices.Equal(fresh.Raw, working.Raw) || !slices.Equal(fresh.Patterns, working.Patterns) {
				return sample, errors.New("member working-copy observation changed")
			}
		}
	}
	carrier, _ := p.Reader.RoomBookmark(ctx, p.RepositoryRoot, op, "candidate/"+name)
	sample.Carrier = BookmarkEvidence{Name: "candidate/" + name, Commit: carrier}
	sample.Trunk, _ = p.Reader.RoomBookmark(ctx, p.RepositoryRoot, op, "trunk")
	sample.CandidateToTrunk, _ = b.ancestry(ctx, op, sample.Trunk, candidate)
	sample.SourceToTarget, _ = b.ancestry(ctx, op, target, card.Source)
	if landing {
		sample.ParentToTrunk, _ = b.ancestry(ctx, op, sample.Trunk, card.Source)
	} else {
		sample.HeadToCandidate, _ = b.ancestry(ctx, op, candidate, head)
	}
	if err = b.recheckRoots(); err != nil {
		return sample, err
	}
	if err = b.recheckLeaves(); err != nil {
		return sample, err
	}
	finalOp, err := b.operation(ctx)
	if err != nil || finalOp != op {
		return sample, errors.Join(err, errors.New("member operation window changed"))
	}
	if err = b.bindAnchor(ctx); err != nil {
		return sample, err
	}

	if err = b.recheckLeaves(); err != nil {
		return sample, err
	}
	if err = b.recheckRoots(); err != nil {
		return sample, err
	}
	b.lastRoot, b.ended = rootPath, false
	sample.At = time.Now().UTC()
	return sample, nil
}
