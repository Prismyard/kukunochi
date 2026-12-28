package jj

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"

	"github.com/prismyard/kukunochi/internal/state"
)

// Every durable train scope includes its aggregate and all original heads.
// Preserve the existing qualification carrier ceiling instead of dropping
// provenance or discovering an oversized record after the suite has run.
const (
	MaxTrainCarriers = 64
	MaxTrainHeads    = MaxTrainCarriers - 1
)

// TrainCardsRootError binds a private-root refusal to the train-room card
// directory. The wrapped error contains only checked mode and ownership facts.
type TrainCardsRootError struct {
	Reason *state.PrivateRootError
}

func (*TrainCardsRootError) Error() string { return "train-room card root refused" }
func (e *TrainCardsRootError) Unwrap() error {
	if e == nil || e.Reason == nil {
		return nil
	}
	return e.Reason
}

func trainCardsRootRefusal(err error) error {
	var reason *state.PrivateRootError
	if errors.As(err, &reason) {
		return &TrainCardsRootError{Reason: reason}
	}
	return err
}

// TrainComposition retains the exact creation operations and ordered head
// inputs. Verification proves fresh, unmodified parent merges at those views;
// neither an admission label nor a caller-supplied digest is composition proof.
type TrainComposition struct {
	Base               string   `json:"base"`
	Heads              []string `json:"heads"`
	Aggregate          string   `json:"aggregate"`
	Candidate          string   `json:"candidate"`
	Before             string   `json:"before"`
	AggregateOperation string   `json:"aggregate_operation"`
	CandidateOperation string   `json:"candidate_operation"`
	Bookmark           string   `json:"bookmark"`
	BookmarkOperation  string   `json:"bookmark_operation"`
}

// ComposeTrain creates detached merge commits and one new exact bookmark. It
// snapshots and rewrites no working copy, and never moves an existing bookmark.
func (m Mutator) ComposeTrain(ctx context.Context, root, base, room string, heads []string) (TrainComposition, error) {
	c := TrainComposition{Base: base, Heads: append([]string{}, heads...), Bookmark: "candidate/" + room}
	if !scopeHex(base, 40) || !scopeName(room) || strings.Contains(room, "/") || len(heads) < 1 || len(heads) > MaxTrainHeads {
		return c, ErrScopeEvidence
	}
	seen := map[string]bool{base: true}
	for _, h := range heads {
		if !scopeHex(h, 40) || seen[h] {
			return c, ErrScopeEvidence
		}
		seen[h] = true
	}
	r := Reader{Executable: m.Executable, Env: m.Env, Dir: m.Dir}
	var err error
	c.Before, err = r.CaptureOperation(ctx, root)
	if err != nil {
		return c, err
	}
	raw, err := r.Query(ctx, root, c.Before, "bookmark", "list", c.Bookmark, "-T", `name ++ "\n"`)
	if err != nil || len(raw) != 0 {
		return c, errors.New("train carrier bookmark already exists")
	}
	create := func(parents []string) (string, string, error) {
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return "", "", err
		}
		description := "guard train " + hex.EncodeToString(nonce[:])
		args := []string{"--ignore-working-copy", "new", "--no-edit", "-m", description}
		for _, p := range parents {
			args = append(args, "commit_id("+p+")")
		}
		if _, err := m.run(ctx, root, args...); err != nil {
			return "", "", err
		}
		op, err := r.CaptureOperation(ctx, root)
		if err != nil {
			return "", "", err
		}
		quoted, _ := json.Marshal(description)
		raw, err := r.Query(ctx, root, op, "log", "--no-graph", "-r", "description(substring:"+string(quoted)+")", "-T", `commit_id ++ "\n"`)
		if err != nil || len(raw) != 41 || raw[40] != '\n' || !scopeHex(string(raw[:40]), 40) {
			return "", "", fmt.Errorf("train creation identity: %w (bytes=%q, read=%v)", ErrScopeEvidence, raw, err)
		}
		return string(raw[:40]), op, nil
	}
	aggregateParents := heads
	if len(heads) == 1 {
		aggregateParents = []string{base, heads[0]}
	}
	c.Aggregate, c.AggregateOperation, err = create(aggregateParents)
	if err != nil {
		return c, err
	}
	c.Candidate, c.CandidateOperation, err = create([]string{base, c.Aggregate})
	if err != nil {
		return c, err
	}
	_, err = m.run(ctx, root, "--ignore-working-copy", "bookmark", "create", c.Bookmark, "-r", "commit_id("+c.Candidate+")")
	if err != nil {
		return c, err
	}
	c.BookmarkOperation, err = r.CaptureOperation(ctx, root)
	if err != nil {
		return c, err
	}
	return c, r.VerifyTrainComposition(ctx, root, c)
}

func (r Reader) VerifyTrainComposition(ctx context.Context, root string, c TrainComposition) error {
	if !scopeHex(c.Base, 40) || !scopeHex(c.Candidate, 40) || !scopeHex(c.Aggregate, 40) || !scopeHex(c.Before, 128) || !scopeHex(c.AggregateOperation, 128) || !scopeHex(c.CandidateOperation, 128) || !scopeHex(c.BookmarkOperation, 128) || !strings.HasPrefix(c.Bookmark, "candidate/") || len(c.Heads) < 1 || len(c.Heads) > MaxTrainHeads {
		return ErrScopeEvidence
	}
	seen := map[string]bool{c.Base: true}
	for _, h := range c.Heads {
		if !scopeHex(h, 40) || seen[h] {
			return ErrScopeEvidence
		}
		seen[h] = true
	}
	bookmark, err := r.Query(ctx, root, c.BookmarkOperation, "log", "--no-graph", "-r", c.Bookmark, "-T", `commit_id ++ "\n"`)
	if err != nil || string(bookmark) != c.Candidate+"\n" {
		return errors.New("train exact carrier bookmark moved")
	}
	verify := func(commit, before, created string, parents []string) error {
		raw, err := r.Query(ctx, root, before, "log", "--no-graph", "-r", "present(commit_id("+commit+"))", "-T", "commit_id")
		if err != nil || len(raw) != 0 {
			return errors.New("train composition was not freshly created")
		}
		raw, err = r.Query(ctx, root, created, "log", "--no-graph", "-r", "commit_id("+commit+")", "-T", `"{\"parents\":" ++ json(parents.map(|p| p.commit_id())) ++ ",\"empty\":" ++ json(empty) ++ ",\"conflict\":" ++ json(conflict) ++ "}\n"`)
		var v struct {
			Parents  []string `json:"parents"`
			Empty    bool     `json:"empty"`
			Conflict bool     `json:"conflict"`
		}
		if err == nil && json.Unmarshal(raw, &v) == nil && v.Conflict {
			paths, readErr := r.Query(ctx, root, created, "resolve", "--list", "-r", "commit_id("+commit+")")
			if readErr != nil {
				return readErr
			}
			return fmt.Errorf("train owned overlap paths: %s", strings.TrimSpace(string(paths)))
		}
		if err != nil || json.Unmarshal(raw, &v) != nil || !reflect.DeepEqual(v.Parents, parents) || !v.Empty || v.Conflict {
			return fmt.Errorf("train has owned overlap or substituted composition: %s", commit)
		}
		return nil
	}
	parents := c.Heads
	if len(parents) == 1 {
		parents = []string{c.Base, parents[0]}
	}
	if err := verify(c.Aggregate, c.Before, c.AggregateOperation, parents); err != nil {
		return err
	}
	return verify(c.Candidate, c.AggregateOperation, c.CandidateOperation, []string{c.Base, c.Aggregate})
}

const TrainCardHouse = "house"

// TrainCardBasis is the lifecycle basis a train room's card declares.
const TrainCardBasis = "guard train landing room; release is never inferred"
