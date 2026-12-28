package rescue

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"

	"github.com/prismyard/kukunochi/internal/kukulocal"
	"github.com/prismyard/kukunochi/internal/kukutrain/journal"
	"github.com/prismyard/kukunochi/internal/rawtree"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/rescue/capture"
	"github.com/prismyard/kukunochi/internal/rescue/decision"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
)

// LocalJJ admits only the explicit standalone local profile. A site queue or
// sealed installation needs its own adapter and cannot inherit this decision.
func LocalJJ(ref string) Acquire {
	return func(ctx context.Context) (Lease, error) {
		if ctx == nil || ctx.Err() != nil {
			return nil, errRecovery
		}
		b, err := kukulocal.Open(ctx, ref)
		if err != nil {
			return nil, err
		}
		l := &localLease{b: b}
		if err = l.open(ctx); err != nil {
			return nil, errors.Join(err, l.Close())
		}
		return l, nil
	}
}

type localLease struct {
	leafPin string
	opened  *leafProof
	b       *kukulocal.Binding
	s       *receipt.Store
	held    *receipt.GenerationLease
	release func() error
	root    *os.Root
	info    os.FileInfo
}

var _ LeafLease = (*localLease)(nil)

func (l *localLease) open(ctx context.Context) error {
	d := l.b.Configuration.View()
	if d.Policy != "wild" || d.Mode() != settings.LandingLocal || d.JJ.Provenance != settings.LocalBytePin || d.RepositoryIdentity == nil ||
		d.StonesMode() != settings.StonesOff || kukulocal.ReadOnlyObserver(l.b.Configuration, l.b.Reader).PhysicalGit == nil {
		return errRecovery
	}
	var err error
	if l.s, err = receipt.OpenExistingStore(d.Roots.Receipts); err != nil {
		return err
	}
	if l.release, err = l.s.Acquire(ctx); err != nil {
		return err
	}
	if l.held, err = l.s.HeldLease(); err != nil {
		return err
	}
	if l.root, l.info, err = state.OpenReadRoot(d.Roots.State); err != nil {
		return err
	}
	return l.check(ctx)
}

func (l *localLease) LeafBinding() (*kukulocal.Binding, *receipt.Store) { return l.b, l.s }

func (l *localLease) Close() (err error) {
	if l.root != nil {
		err = l.root.Close()
	}
	if l.release != nil {
		err = errors.Join(err, l.release())
	}
	if l.s != nil {
		err = errors.Join(err, l.s.Close())
	}
	if l.b != nil {
		err = errors.Join(err, l.b.Close())
	}
	*l = localLease{}
	return err
}

func (l *localLease) check(ctx context.Context) error {
	if ctx == nil || ctx.Err() != nil || l == nil || l.root == nil || l.b == nil || l.b.Recheck == nil || l.s == nil || l.held == nil {
		return errRecovery
	}
	r := l.b.Configuration.View().Roots
	if !l.held.BoundToRoot(r.Receipts) || l.held.Recheck() != nil || l.s.Recheck() != nil || l.b.Recheck(ctx) != nil {
		return errRecovery
	}
	current, fi, err := state.OpenReadRoot(r.State)
	if err != nil {
		return err
	}
	if current.Close() != nil || !os.SameFile(l.info, fi) || fi.Mode() != os.ModeDir|0700 {
		return errRecovery
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() {
		return errRecovery
	}
	return ctx.Err()
}

func (l *localLease) Read(ctx context.Context) (Context, error) {
	var zero Context
	if err := l.check(ctx); err != nil {
		return zero, err
	}
	b := l.b
	observer := kukulocal.ReadOnlyObserver(b.Configuration, b.Reader)
	tip, err := observer.ObserveTip(ctx)
	if err != nil || tip.Primary != tip.Git {
		return zero, errRecovery
	}
	origin, err := kukulocal.TipOriginObserved(ctx, b.Configuration, tip, b.Reader)
	if err != nil || (origin != kukulocal.TipAtInit && origin != kukulocal.TipLanded) {
		return zero, errRecovery
	}
	r := b.Configuration.View().Roots
	wc, err := b.Reader.RoomWorkingCopy(ctx, r.Repository, tip.Operation)
	if err != nil {
		return zero, err
	}
	st, ok := l.info.Sys().(*syscall.Stat_t)
	if !ok {
		return zero, errRecovery
	}
	c := Context{State: r.State, StateDevice: uint64(st.Dev), StateInode: st.Ino, Receipts: r.Receipts, Boughs: r.Boughs,
		Workspaces: r.Workspaces, Install: r.Install, Plans: r.Plans, View: decision.View{
			RepoID: state.Digest([]byte(r.Repository)), Generation: b.Configuration.Digest(), Operation: tip.Operation,
			Base: tip.Primary, ExpectedTree: wc.Tree, Checkout: r.Repository, GitDir: filepath.Join(r.Repository, ".git")}}
	if _, err = projectLocalJJ(ctx, c, b, l.held, l); err != nil {
		return zero, err
	}
	if err = l.check(ctx); err != nil {
		return zero, err
	}
	return c, nil
}

func (l *localLease) Admission(ctx context.Context, want capture.Binding) (decision.Admission, error) {
	var zero decision.Admission
	c, err := l.Read(ctx)
	if err != nil {
		return zero, err
	}
	v := c.View
	if want.RepoID != v.RepoID || want.Generation != v.Generation || !state.Hex(want.Operation, 128) {
		return zero, errRecovery
	}

	v.Operation, v.Base, v.ExpectedTree = want.Operation, want.Base, want.ExpectedTree
	got, err := decision.Resolve(ctx, v, want.Path)
	if err != nil || got != want || rawtree.RescueIncluded(ctx, v.GitDir, want.Base, want.ExpectedTree, want.Path) != nil {
		return zero, errRecovery
	}
	snapshot, err := l.s.Snapshot()
	if err != nil {
		return zero, err
	}
	d := l.b.Configuration.View()
	report := receipt.ValidateSnapshot(snapshot, receipt.ValidationPolicy{ReceiptRoot: c.Receipts, RepositoryRoot: v.Checkout,
		PrimaryReference: d.Lines().Primary, HistoricalMain: d.HistoricalMain})
	if report.Err != nil || (report.PairState != receipt.PairClear && report.PairState != receipt.PairNoLocalEvidence) {
		return zero, errRecovery
	}

	if err = journal.CheckClear(l.held, c.Receipts); err != nil {
		return zero, err
	}
	if err = l.check(ctx); err != nil {
		return zero, err
	}
	return decision.Admission{Root: string(report.PairState), Queue: []string{}, GenerationHeld: true, QueueComplete: true, ScopeIncluded: true, IgnoreChecked: true}, nil
}
