package kukulocal

import (
	"context"
	"errors"
	"reflect"
	"sort"
	"time"

	"github.com/prismyard/kukunochi/internal/jj"
	"github.com/prismyard/kukunochi/internal/land"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
)

var errSettleHold = errors.New("HOLD: cannot prove that single local move; retain the original evidence and do not replay it")
var errSettleWorkspace = errors.New("cannot prove continuous workspace membership during the local move and reobservation")

// SettleLocal is a metadata operation only. Both file digests must come
// from the caller's prior inspection. It has no reference writer, check
// runner, working-copy mutation, queue authority or fallback to tip equality.
func SettleLocal(ctx context.Context, reference, transaction, intentSHA, terminalSHA string) (name string, err error) {
	if ctx == nil || !state.Hex(intentSHA, 64) || !state.Hex(terminalSHA, 64) {
		return "", errSettleHold
	}
	b, e := Open(ctx, reference)
	if e != nil {
		return "", e
	}
	defer func() { err = errors.Join(err, b.Close()) }()
	d := b.Configuration.View()
	if d.Policy != "wild" || d.Mode() != settings.LandingLocal || d.StonesMode() != settings.StonesOff ||
		d.RepositoryIdentity == nil || d.JJ.Provenance != settings.LocalBytePin {
		return "", errSettleHold
	}
	o := ReadOnlyObserver(b.Configuration, b.Reader)
	if o.PhysicalGit == nil {
		return "", errSettleHold
	}
	p := receipt.ValidationPolicy{ReceiptRoot: d.Roots.Receipts, RepositoryRoot: d.Roots.Repository, PrimaryReference: d.Lines().Primary, HistoricalMain: d.HistoricalMain}
	store, e := receipt.OpenExistingStore(p.ReceiptRoot)
	if e != nil {
		return "", e
	}
	defer func() { err = errors.Join(err, store.Close()) }()
	release, e := store.Acquire(ctx)
	if e != nil {
		return "", e
	}
	defer func() { err = errors.Join(err, release()) }()
	recheck := func() error {
		if e := ctx.Err(); e != nil {
			return e
		}
		if e := b.Recheck(ctx); e != nil {
			return e
		}
		if b.CheckDefaultNow != nil {
			if e := b.CheckDefaultNow(ctx); e != nil {
				return e
			}
		}
		return store.Recheck()
	}
	if e = recheck(); e != nil {
		return "", e
	}
	base, e := receipt.ReadRootSnapshot(p.ReceiptRoot, 16<<20)
	if e != nil {
		return "", e
	}
	pairs, e := receipt.ClassifyPairs(base)
	if e != nil {
		return "", e
	}
	var pair receipt.Pair
	for _, x := range pairs {
		if x.Transaction == transaction {
			pair = x
		}
	}
	if pair.Settlement.Name != "" || state.Digest(pair.Intent.Raw) != intentSHA || state.Digest(pair.Terminal.Raw) != terminalSHA {
		return "", errSettleHold
	}
	i, t, e := receipt.HeldLocalInput(pair, p)
	if e != nil || i.SettingsSHA256 != b.Configuration.Digest() {
		return "", errors.Join(errSettleHold, e)
	}
	prior := base
	prior.Records = nil
	for _, r := range base.Records {
		if r.Name != pair.Terminal.Name && r.Name != pair.Intent.Name {
			prior.Records = append(prior.Records, r)
		}
	}
	if len(prior.Records) == 0 {
		prior.State = receipt.PairNoLocalEvidence
	}
	if e = receipt.ValidateLocalPredecessor(i, prior, p); e != nil {
		return "", e
	}
	proof, e := proveLocalEffect(ctx, o, i, *t.Observed)
	if e != nil {
		return "", e
	}
	proof.Schema = receipt.LocalSettlementSchema
	proof.State = receipt.LocalReobserved
	proof.Transaction = i.Transaction
	proof.SettingsSHA256 = i.SettingsSHA256
	proof.IntentSHA256 = intentSHA
	proof.TerminalSHA256 = terminalSHA
	proof.CreatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	return publishSettlement(store, p, base, proof, func() error {
		if err := recheck(); err != nil {
			return err
		}
		now, err := o.Observe(ctx, land.LocalRequest{Expected: i.Expected, Candidate: i.Candidate})
		if err != nil || !reflect.DeepEqual(now, proof.Current) {
			return errors.Join(errSettleHold, err)
		}
		if err := CheckSettledGitEdge(o.Repository, i.PrimaryRef, i.Expected, i.Candidate); err != nil {
			return errors.Join(errSettleHold, err)
		}
		return ctx.Err()
	})
}

func proveLocalEffect(ctx context.Context, o land.LocalObserver, i receipt.LocalIntent, last receipt.LocalObservation) (s receipt.LocalSettlement, err error) {
	if o.PhysicalGit == nil {
		return s, errSettleHold
	}
	req := land.LocalRequest{Expected: i.Expected, Candidate: i.Candidate}
	s.Current, err = o.Observe(ctx, req)
	if err != nil {
		return s, err
	}
	if err = o.VerifyHistory(ctx, req, last, s.Current, false); err != nil {
		return s, err
	}
	var d string
	for _, w := range i.Qualified.WorkspaceTargets {
		if w.Name == "default" && w.Root == i.Repository {
			d = w.Target
		}
	}
	if d == "" {
		return s, errSettleHold
	}
	s.ParentOperation, s.MoveOperation, err = o.Reader.LocalMoveEdge(ctx, i.Repository, i.PrimaryRef, i.Qualified.Operation, last.Operation, i.Expected, i.Candidate, d)
	if err != nil {
		return s, err
	}
	err = o.Reader.LocalWorkspaceInterval(ctx, i.Repository, i.Qualified.Operation, s.Current.Operation, func(op string, rooms []jj.RegisteredRoom) error {
		var got []receipt.LocalWorkspace
		for _, r := range rooms {
			if r.Root == nil {
				return errSettleWorkspace
			}
			got = append(got, receipt.LocalWorkspace{Name: r.Name, Root: *r.Root, Target: r.Target})
		}
		sort.Slice(got, func(a, b int) bool { return got[a].Name < got[b].Name })
		if !i.SameSettlementMembers(got) ||
			op == i.Qualified.Operation && !reflect.DeepEqual(got, i.Qualified.WorkspaceTargets) ||
			op == last.Operation && !reflect.DeepEqual(got, last.WorkspaceTargets) ||
			op == s.Current.Operation && !reflect.DeepEqual(got, s.Current.WorkspaceTargets) {
			return errSettleWorkspace
		}
		if op == s.ParentOperation {
			s.BeforeMove = got
		}
		if op == s.MoveOperation {
			s.AfterMove = got
		}
		return nil
	})
	if err != nil || len(s.BeforeMove) == 0 || !reflect.DeepEqual(s.BeforeMove, s.AfterMove) {
		return s, errors.Join(errSettleHold, errSettleWorkspace, err)
	}
	s.PhysicalGit, err = o.PhysicalGit(ctx)
	if err == nil {
		err = CheckSettledGitEdge(o.Repository, i.PrimaryRef, i.Expected, i.Candidate)
	}
	return s, err
}

func publishSettlement(store *receipt.Store, policy receipt.ValidationPolicy, before receipt.RootSnapshot, proof receipt.LocalSettlement, recheck func() error) (string, error) {
	raw, err := state.Encode(proof)
	if err != nil {
		return "", err
	}
	name := proof.Name()
	after := before
	after.Records = append(append([]receipt.RootRecord{}, before.Records...), receipt.RootRecord{Name: name, Raw: raw})
	if report := receipt.ValidateSnapshot(after, policy); report.PairState != receipt.PairClear {
		return "", errors.Join(errSettleHold, report.Err)
	}
	if err = recheck(); err != nil {
		return "", err
	}
	fresh, err := receipt.ReadRootSnapshot(policy.ReceiptRoot, 16<<20)
	if err != nil || !reflect.DeepEqual(before, fresh) {
		return "", errors.Join(errSettleHold, err)
	}
	old := map[string][]byte{}
	for _, r := range before.Records {
		old[r.Name] = r.Raw
	}
	if err = store.ConfirmDurableRecords(old); err != nil {
		return "", err
	}
	if err = recheck(); err != nil {
		return "", err
	}

	fresh, err = receipt.ReadRootSnapshot(policy.ReceiptRoot, 16<<20)
	if err != nil || !reflect.DeepEqual(before, fresh) {
		return "", errors.Join(errSettleHold, err)
	}
	if err = store.Publish(name, raw); err != nil {
		return name, errors.Join(errSettleHold, err)
	}
	all := map[string][]byte{}
	for _, r := range after.Records {
		all[r.Name] = r.Raw
	}
	if err = store.ConfirmDurableRecords(all); err != nil {
		return name, errors.Join(errSettleHold, err)
	}
	sort.Slice(after.Records, func(a, b int) bool { return after.Records[a].Name < after.Records[b].Name })
	got, err := receipt.ReadRootSnapshot(policy.ReceiptRoot, 16<<20)
	if err != nil || !reflect.DeepEqual(got, after) || receipt.ValidateSnapshot(got, policy).PairState != receipt.PairClear {
		return name, errors.Join(errSettleHold, err)
	}
	if err := recheck(); err != nil {
		return name, errors.Join(errSettleHold, err)
	}
	return name, nil
}
