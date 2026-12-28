package kukuhost

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/prismyard/kukunochi/internal/bundle"
	"github.com/prismyard/kukunochi/internal/land"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/state"
)

const localGitReceiptSchema = "kuku.git-receipt.v1"
const localGitProof = "exact-old-ref-cas-and-observed-tip"

// Restore names an earlier accepted commit. Its tree must be reproduced by
// the caller's new direct child. No command edits the checkout to do this.
type LocalGitRequest struct {
	Actor, Expected, Candidate, Restore string
}

// LocalGitReceipt describes a single movement. It carries no synthetic jj
// operation, workspace proof, claim of intervening history, or signature.
type LocalGitReceipt struct {
	Schema     string `json:"schema"`
	Mode       string `json:"vcs_mode"`
	Proof      string `json:"proof"`
	Generation string `json:"generation"`
	Tree       string `json:"tree"`
	Restore    string `json:"restore,omitempty"`
	Result     Result `json:"result"`
}

func (r LocalGitRequest) check() error {
	if !portableToken(r.Actor, 128) || !exactOID(r.Expected) || !exactOID(r.Candidate) || r.Candidate == r.Expected ||
		r.Restore != "" && (!exactOID(r.Restore) || r.Restore == r.Expected || r.Restore == r.Candidate) {
		return errors.New("exact Git request required")
	}
	return nil
}

// RequestID includes the exact private generation, logical operation, actor,
// tree and transferred pack. Retained history can recover the rollback target.
func localGitID(generation, tree, restore string, s Submission) string {
	return "g1-" + restore + "-" + state.Digest([]byte(strings.Join([]string{localGitReceiptSchema, generation, tree, restore, s.Fingerprint()}, "\x00")))
}

func (r LocalGitReceipt) validate() error {
	s := r.Result.Submission
	if err := (LocalGitRequest{Actor: s.Actor, Expected: s.Expected, Candidate: s.Candidate, Restore: r.Restore}).check(); err != nil {
		return err
	}
	if r.Schema != localGitReceiptSchema || r.Mode != land.BackendGit || r.Proof != localGitProof ||
		!state.Hex(r.Generation, 64) || !exactOID(r.Tree) || s.Repository != "local" ||
		r.Result.State != Landed || r.Result.PolicyDigest == "" || len(r.Result.CheckIDs) == 0 ||
		s.RequestID != localGitID(r.Generation, r.Tree, r.Restore, s) {
		return errors.New("invalid local Git landing evidence")
	}
	return r.Result.Validate()
}

func (r LocalGitReceipt) Encode() ([]byte, error) {
	if err := r.validate(); err != nil {
		return nil, err
	}
	return json.Marshal(r)
}

// VerifyLocalGitReceipt compares an unsigned export to independently supplied
// expectations. A receipt neither authorizes a write nor authenticates its author.
func VerifyLocalGitReceipt(raw []byte, want LocalGitRequest, generation, line, tree, policy string, checks []string) (LocalGitReceipt, error) {
	var r LocalGitReceipt
	if len(raw) == 0 || len(raw) > maxJournalRecord {
		return r, errors.New("invalid Git receipt length")
	}
	if err := decodeCanonical(raw, &r); err != nil {
		return LocalGitReceipt{}, err
	}
	if err := r.validate(); err != nil {
		return LocalGitReceipt{}, err
	}
	s := r.Result.Submission
	if s.Actor != want.Actor || s.Line != line || s.Expected != want.Expected || s.Candidate != want.Candidate || r.Restore != want.Restore ||
		r.Generation != generation || r.Tree != tree || r.Result.PolicyDigest != policy || !slices.Equal(r.Result.CheckIDs, checks) {
		return LocalGitReceipt{}, errors.New("Git receipt differs from expectations")
	}
	return r, nil
}

func (p *LocalGit) journal() (journal, error) {
	path := filepath.Join(p.g.Setup.Home, "journal")
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() {
		return journal{}, errors.New("Git journal unavailable")
	}
	return journal{path: path, identity: info}, nil
}

// A reconciled movement can explain the next physical base, but can
// never issue a receipt or become an approved rollback destination.
type gitStep struct {
	result        Result
	tree, restore string
}

func (p *LocalGit) step(ctx context.Context, r Result) (gitStep, error) {
	s, cfg := r.Submission, p.g.Setup
	tuple := strings.Split(s.RequestID, "-")
	if err := r.Validate(); err != nil {
		return gitStep{}, err
	}
	if len(tuple) != 3 || s.Repository != "local" || s.Line != cfg.Line || r.PolicyDigest != p.g.PolicySHA256 || len(r.CheckIDs) != len(cfg.Checks) {
		return gitStep{}, errors.New("foreign Git journal result")
	}
	for i, c := range cfg.Checks {
		if r.CheckIDs[i] != c.ID {
			return gitStep{}, errors.New("Git receipt check order differs")
		}
	}
	req := LocalGitRequest{Actor: s.Actor, Expected: s.Expected, Candidate: s.Candidate, Restore: tuple[1]}
	if err := req.check(); err != nil {
		return gitStep{}, err
	}
	c, err := localCommit(ctx, cfg.Authority, s.Candidate)
	if err != nil || len(c.Parents) != 1 || c.Parents[0] != s.Expected || s.RequestID != localGitID(p.ref.SHA256, c.Tree, req.Restore, s) {
		return gitStep{}, errors.Join(errors.New("Git generation, input or ancestry differs"), err)
	}
	if req.Restore != "" {
		prior, err := localCommit(ctx, cfg.Authority, req.Restore)
		if err != nil || prior.Tree != c.Tree {
			return gitStep{}, errors.Join(errors.New("Git restoration differs"), err)
		}
	}
	return gitStep{r, c.Tree, req.Restore}, nil
}

// The generation lease always precedes the journal lock. Only a validated
// unresolved request may exclude its own intent during reconciliation.
func (p *LocalGit) accepted(ctx context.Context, j journal, r LocalGitRequest) (err error) {
	tx, err := j.lock(ctx)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, tx.close()) }()
	_, err = p.history(ctx, tx, r.Expected, r.Restore, "")
	return err
}

func (p *LocalGit) history(ctx context.Context, tx *lockedJournal, expected, restore, exclude string) (map[string]gitStep, error) {
	if err := tx.scanHold(exclude); err != nil {
		return nil, err
	}
	dir, err := tx.root.Open(".")
	if err != nil {
		return nil, err
	}
	names, err := dir.Readdirnames(-1)
	if err = errors.Join(err, dir.Close()); err != nil {
		return nil, err
	}
	chain := make(map[string]gitStep)
	for _, name := range names {
		hash, phase, ok := parsePhaseName(name)
		if !ok {
			return nil, errors.New("unclassified Git journal entry")
		}
		if phase != phaseTerminal {
			continue
		}
		r, err := tx.readHash(hash, "")
		if err != nil {
			return nil, err
		}
		if r.State == Refused {
			continue
		}
		step, err := p.step(ctx, r)
		if err != nil {
			return nil, err
		}
		if r.State == Reconciled && r.Recovery.Basis == AtExpectedAbandoned {
			continue
		}
		if _, dup := chain[r.Submission.Expected]; dup {
			return nil, errors.New("forked Git history")
		}
		chain[r.Submission.Expected] = step
	}
	tip := p.g.Setup.Initial
	seen := map[string]bool{tip: true}
	approved := map[string]bool{tip: true}
	byTip := make(map[string]gitStep)
	for {
		step, ok := chain[tip]
		if !ok {
			break
		}
		delete(chain, tip)
		tip = step.result.Submission.Candidate
		if seen[tip] || step.restore != "" && !approved[step.restore] {
			return nil, errors.New("invalid Git restoration history")
		}
		seen[tip] = true
		approved[tip] = step.result.State == Landed
		byTip[tip] = step
	}
	if len(chain) != 0 || tip != expected || restore != "" && !approved[restore] {
		return nil, errors.New("Git expected tip or rollback target lacks accepted history")
	}
	return byTip, tx.store.Recheck()
}

// guardedGit embeds the shipped recovery and compare-and-swap implementation.
// The journal passes its own inherited lock to the same single Git mover.
type guardedGit struct {
	GitRepository
	current func(context.Context) error
	verify  func(context.Context) error
}

var _ repositoryRecovery = guardedGit{}

func (r guardedGit) Head(ctx context.Context) (string, error) {
	if err := r.current(ctx); err != nil {
		return "", err
	}
	return r.GitRepository.Head(ctx)
}

func (r guardedGit) CompareAndSwap(ctx context.Context, expected, candidate string) (RepositoryOutcome, error) {
	if moverFence(ctx) == nil {
		return RepositoryRefused, errors.New("missing Git journal fence")
	}
	if err := r.verify(ctx); err != nil {
		return RepositoryRefused, err
	}
	return r.GitRepository.CompareAndSwap(ctx, expected, candidate)
}

// Check stages the same pack and executes the same admission as publication.
// Imported objects may remain. No reference or landing record is created.
func (p *LocalGit) Check(ctx context.Context, r LocalGitRequest) error {
	_, err := p.run(ctx, r, false)
	return err
}

// Land preserves the actual host disposition even if later reporting fails.
// No retry or reconciliation is implicit. A nil error can accompany a
// terminal REFUSED or UNCERTAIN. Only LANDED can yield an export.
func (p *LocalGit) Land(ctx context.Context, r LocalGitRequest) (Result, error) {
	return p.run(ctx, r, true)
}

// withJournal joins the same generation and journal locks used at land.
// Revalidate both bindings after waiting and before reporting success.
func (p *LocalGit) withJournal(ctx context.Context, fn func(*Service, *lockedJournal) error) (err error) {
	if err = p.recheck(ctx); err != nil {
		return err
	}
	store, err := receipt.OpenExistingStore(filepath.Join(p.g.Setup.Home, "receipts"))
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, store.Close()) }()
	release, err := store.Acquire(ctx)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, release()) }()
	lease, err := store.HeldLease()
	if err != nil {
		return err
	}
	j, err := p.journal()
	if err != nil {
		return err
	}
	svc := &Service{journal: j, repo: p.g.Setup.repository(p.g.Setup.Authority)}
	tx, err := svc.lockForOperator(ctx)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, tx.close()) }()
	current := func() error { return errors.Join(p.recheck(ctx), lease.Recheck(), tx.store.Recheck()) }
	if err = current(); err != nil {
		return err
	}
	return errors.Join(fn(svc, tx), current())
}

// GitLineStatus reports outstanding intents even after loss of the client
// output. A recovered tip has its own state and no landing receipt.
type GitLineStatus struct {
	Tip        string   `json:"tip"`
	RequestID  string   `json:"request_id,omitempty"`
	State      State    `json:"state,omitempty"`
	Unresolved []string `json:"unresolved"`
}

func (p *LocalGit) Status(ctx context.Context) (GitLineStatus, error) {
	var out GitLineStatus
	err := p.withJournal(ctx, func(s *Service, tx *lockedJournal) error {
		ids, err := tx.uncertainRequests("")
		if err != nil {
			return err
		}
		out.Unresolved = append([]string{}, ids...)
		out.Tip, err = s.repo.Head(ctx)
		if err != nil || len(ids) > 0 {
			return err
		}
		history, err := p.history(ctx, tx, out.Tip, "", "")
		if err != nil {
			return err
		}
		last := history[out.Tip].result
		out.RequestID, out.State = last.Submission.RequestID, last.State
		return nil
	})
	return out, err
}

// Reconcile uses the host's durable observation and original mover fence.
// It never reruns a check or a move. An unchanged tip needs explicit abandon.
func (p *LocalGit) Reconcile(ctx context.Context, id, operator string, abandon bool) (Result, error) {
	if !portableToken(id, 128) || !portableToken(operator, 64) {
		return Result{}, errors.New("exact Git request ID and operator required")
	}
	var out Result
	err := p.withJournal(ctx, func(s *Service, tx *lockedJournal) error {
		r, err := tx.read(id)
		if err != nil {
			return err
		}
		if r.State != Uncertain && r.State != Reconciled {
			return ErrNothingToReconcile
		}
		step, err := p.step(ctx, r)
		if err != nil {
			return err
		}
		if r.State == Uncertain {
			if _, err = p.history(ctx, tx, r.Submission.Expected, step.restore, requestHash(id)); err != nil {
				return err
			}
		}
		out, err = s.reconcileLocked(ctx, tx, id, operator, abandon)
		return err
	})
	return out, err
}

// Receipt requires a retained LANDED terminal linked to the observed line.
func (p *LocalGit) Receipt(ctx context.Context, id string) (LocalGitReceipt, error) {
	if !portableToken(id, 128) {
		return LocalGitReceipt{}, errors.New("exact Git request ID required")
	}
	var r LocalGitReceipt
	err := p.withJournal(ctx, func(s *Service, tx *lockedJournal) error {
		head, err := s.repo.Head(ctx)
		if err != nil {
			return err
		}
		history, err := p.history(ctx, tx, head, "", "")
		if err != nil {
			return err
		}
		for _, step := range history {
			if step.result.Submission.RequestID == id && step.result.State == Landed {
				r = LocalGitReceipt{Schema: localGitReceiptSchema, Mode: land.BackendGit, Proof: localGitProof, Generation: p.ref.SHA256, Tree: step.tree, Restore: step.restore, Result: step.result}
				return r.validate()
			}
		}
		return errors.New("no linked Git landing receipt for request")
	})
	if err != nil {
		return LocalGitReceipt{}, err
	}
	return r, nil
}

// VerifyReceipt checks the caller's independent expectations, then requires
// byte identity with the retained terminal. There is no signature claim.
func (p *LocalGit) VerifyReceipt(ctx context.Context, raw []byte, want LocalGitRequest, tree string) error {
	checks := make([]string, len(p.g.Setup.Checks))
	for i, c := range p.g.Setup.Checks {
		checks[i] = c.ID
	}
	r, err := VerifyLocalGitReceipt(raw, want, p.ref.SHA256, p.g.Setup.Line, tree, p.g.PolicySHA256, checks)
	if err != nil {
		return err
	}
	retained, err := p.Receipt(ctx, r.Result.Submission.RequestID)
	if err != nil {
		return err
	}
	canonical, err := retained.Encode()
	if err != nil || !bytes.Equal(raw, canonical) {
		return errors.Join(errors.New("Git receipt differs from retained terminal"), err)
	}
	return nil
}

func (p *LocalGit) run(ctx context.Context, r LocalGitRequest, publish bool) (out Result, err error) {
	if err := r.check(); err != nil {
		return out, err
	}
	if err := p.recheck(ctx); err != nil {
		return out, err
	}
	backend, err := p.backend()
	if err != nil {
		return out, err
	}
	store, err := receipt.OpenExistingStore(backend.Identity().ReceiptRoot)
	if err != nil {
		return out, err
	}
	defer func() { err = errors.Join(err, store.Close()) }()
	release, err := store.Acquire(ctx)
	if err != nil {
		return out, err
	}
	defer func() { err = errors.Join(err, release()) }()
	lease, err := store.HeldLease()
	if err != nil {
		return out, err
	}
	before, err := backend.Observe(ctx, r.Expected, r.Candidate)
	if err != nil {
		return out, err
	}
	j, err := p.journal()
	if err != nil {
		return out, err
	}
	if err := p.accepted(ctx, j, r); err != nil {
		return out, err
	}
	cfg := p.g.Setup
	if r.Restore != "" {
		prior, err := localCommit(ctx, cfg.Authority, r.Restore)
		if err != nil || prior.Tree != before.Tree {
			return out, errors.Join(errors.New("rollback must restore the exact accepted tree"), err)
		}
	}
	source := cfg.repository(filepath.Join(p.g.Checkout, ".git"))
	if _, err := bundle.BuildPortable(ctx, source.GitDir, r.Candidate, bundle.DefaultPortableMaxBytes); err != nil {
		return out, err
	}
	pack, err := BuildPack(ctx, source, r.Expected, r.Candidate)
	if err != nil {
		return out, err
	}
	a := cfg.admission()
	s := Submission{Actor: r.Actor, Repository: a.RepositoryName, Line: cfg.Line, Expected: r.Expected, Candidate: r.Candidate, BundleSize: int64(len(pack)), BundleSHA256: state.Digest(pack)}
	s.RequestID = localGitID(p.ref.SHA256, before.Tree, r.Restore, s)
	verify := func(ctx context.Context) error {
		if _, err := backend.Recheck(ctx, lease, before); err != nil {
			return err
		}
		installed, err := localCommit(ctx, cfg.Authority, r.Candidate)
		if err != nil || installed.Tree != before.Tree || len(installed.Parents) != 1 || installed.Parents[0] != r.Expected {
			return errors.Join(errors.New("Git import differs from observed candidate"), err)
		}
		return lease.Recheck()
	}
	admit := func(ctx context.Context, submission Submission, raw []byte) error {
		if _, err := backend.Recheck(ctx, lease, before); err != nil {
			return err
		}
		if err := a.Admit(ctx, submission, raw); err != nil {
			return err
		}
		return verify(ctx)
	}
	if !publish {
		return out, admit(ctx, s, pack)
	}
	svc := Service{journal: j, repo: guardedGit{GitRepository: a.Repository, current: p.recheck, verify: verify}, admit: admit, requirePolicy: true}
	out, err = svc.Submit(ctx, s, pack)
	if err != nil {
		return out, err
	}
	if err = p.recheck(ctx); err != nil {
		return out, fmt.Errorf("retain Git result %s and inspect generation: %w", s.RequestID, err)
	}
	return out, lease.Recheck()
}
