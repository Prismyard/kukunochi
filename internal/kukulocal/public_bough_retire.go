package kukulocal

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"sync"

	"github.com/prismyard/kukunochi/internal/boughpublic"
	"github.com/prismyard/kukunochi/internal/bundle"
	"github.com/prismyard/kukunochi/internal/land"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/refcas"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
)

type retireCustody struct {
	Schema, Intent, Head, Tree, Manifest string
}

type retireNative struct {
	Schema, Intent, Before, After, Registry, BeforeRefs, AfterRefs string
}

type PublicBoughRetireCapture struct {
	operation, head, tree, manifest, registry, refs string
}

type PublicBoughRetireAdmission struct {
	owner        *PublicBoughObservation
	facts        PublicBoughRetireCapture
	prior        boughpublic.Live
	endpoint     string
	foldEvidence []state.Reference
}

func (c *PublicBoughRetireAdmission) Operation() string { return c.facts.operation }

func retireEncode(value any) ([]byte, error) {
	raw, err := state.Encode(value)
	if err != nil || len(raw) > boughpublic.RecordLimit {
		return nil, errors.Join(errors.New("retire proof exceeded its canonical bound"), err)
	}
	return raw, nil
}

func (c PublicBoughRetireCapture) proofs(i boughpublic.Intent) ([]byte, []byte, error) {
	raw, err := state.Encode(i)
	if err != nil || i.Kind != "retire" || i.Observation != c.operation || !state.Hex(c.tree, 40) || i.ExpectedBough != c.head || i.ExpectedMain != c.head {
		return nil, nil, errors.Join(errors.New("retire intent is not the captured exact primary custody"), err)
	}
	sha := state.Digest(raw)
	custody, err := retireEncode(retireCustody{"kukunochi.bough-retire-custody.v1", sha, c.head, c.tree, c.manifest})
	if err != nil {
		return nil, nil, err
	}
	native, err := retireEncode(retireNative{"kukunochi.bough-native-retire.v1", sha, c.operation, "", c.registry, c.refs, ""})
	return custody, native, err
}

func (o *PublicBoughObservation) retirePolicy(row boughpublic.Live) error {
	if o.configuration.View().StonesMode() != settings.StonesOff || row.Event.Base == "" {
		return errors.New("retire requires exact local never-enrolled OFF authority")
	}
	return o.policy(row)
}

func (o *PublicBoughObservation) retireView(ctx context.Context, snapshot boughpublic.Snapshot, row boughpublic.Live, op, head string, present, physical bool) (PublicBoughRetireCapture, publicCreateView, error) {
	if !state.Hex(head, 40) {
		return PublicBoughRetireCapture{}, publicCreateView{}, errors.New("exact primary custody commit required")
	}
	view, err := o.createView(ctx, snapshot, row.Formation.Name, head, op, present, physical)
	if err != nil {
		return PublicBoughRetireCapture{}, view, err
	}
	result, err := o.retireFacts(ctx, view, op, head)
	return result, view, err
}

func (o *PublicBoughObservation) retireFacts(ctx context.Context, view publicCreateView, op, head string) (PublicBoughRetireCapture, error) {
	registry, err := createViewDigest(view.Rooms)
	if err != nil {
		return PublicBoughRetireCapture{}, err
	}
	refs, err := createViewDigest(view.Bookmarks)
	if err != nil {
		return PublicBoughRetireCapture{}, err
	}
	tree, err := bundle.BuildPortable(ctx, filepath.Join(o.configuration.View().Roots.Repository, ".git"), head, 0)
	if err != nil {
		return PublicBoughRetireCapture{}, err
	}
	return PublicBoughRetireCapture{op, head, tree.Tree(), tree.Digest(), registry, refs}, nil
}

func (o *PublicBoughObservation) retireCapture(ctx context.Context, snapshot boughpublic.Snapshot, row boughpublic.Live, head string) (PublicBoughRetireCapture, error) {
	if err := o.ready(ctx); err != nil {
		return PublicBoughRetireCapture{}, err
	}
	if err := o.retirePolicy(row); err != nil {
		return PublicBoughRetireCapture{}, err
	}
	if err := publicBoughSelected(snapshot, row); err != nil {
		return PublicBoughRetireCapture{}, err
	}
	d := o.configuration.View()
	op, err := o.binding.Reader.CaptureOperation(ctx, d.Roots.Repository)
	if err != nil {
		return PublicBoughRetireCapture{}, err
	}
	if row.Intent.Kind == "retire" && (row.Intent.ExpectedMain != head || row.Intent.ExpectedBough != head || row.Intent.Observation != op) {
		return PublicBoughRetireCapture{}, errors.New("original retirement custody frame changed")
	}
	capture, view, err := o.retireView(ctx, snapshot, row, op, head, true, true)
	if err != nil {
		return capture, err
	}
	if err = o.immutable(ctx, op, []string{head}, view.Rooms); err != nil {
		return capture, err
	}
	current, err := o.binding.Reader.CaptureOperation(ctx, d.Roots.Repository)
	if err != nil || op != current {
		return capture, errors.Join(errors.New("retirement custody frame moved"), err)
	}
	return capture, o.ready(ctx)
}

// CaptureRetire authenticates the original complete predecessor without
// holding the repository receipt lease: fold verification itself acquires it.
func (o *PublicBoughObservation) CaptureRetire(ctx context.Context, snapshot boughpublic.Snapshot, row boughpublic.Live, head string) (*PublicBoughRetireAdmission, error) {
	ctx, err := o.Context(ctx)
	if err != nil {
		return nil, err
	}
	o.mu.RLock()
	defer o.mu.RUnlock()
	if row.Event.Head != head || row.Event.Phase != "complete" && (row.Intent.Kind != "retire" || row.Event.Phase != "reserved" && row.Event.Phase != "custody_proven" && row.Event.Phase != "hold") {
		return nil, errors.New("exact completed generation or pre-initiation original retirement required")
	}
	fresh, err := o.snapshot(ctx, row)
	_, want := snapshot.Version()
	_, got := fresh.Version()
	if err != nil || got != want {
		return nil, errors.Join(errors.New("retirement generation checkpoint changed"), err)
	}
	facts, err := o.retireCapture(ctx, fresh, row, head)
	if err != nil {
		return nil, err
	}
	prior, err := o.landPredecessor(ctx, fresh, row)
	if err != nil {
		return nil, err
	}
	admission := &PublicBoughRetireAdmission{owner: o, facts: facts, prior: prior}
	if prior.Intent.Kind == "fold" {
		admission.endpoint, err = o.authenticateCompletedFold(ctx, prior, &admission.foldEvidence)
	} else {
		admission.endpoint, err = o.authenticateLandPredecessor(ctx, prior)
	}
	if err != nil {
		return nil, err
	}
	if err := o.recheckRetire(ctx, fresh, row, admission); err != nil {
		return nil, err
	}
	return admission, nil
}

// RecheckRetire must not reacquire a receipt lease. Match the exact current
// frame and retain the authenticated primary/Bough chronology and fold pair.
func (o *PublicBoughObservation) RecheckRetire(ctx context.Context, snapshot boughpublic.Snapshot, row boughpublic.Live, admission *PublicBoughRetireAdmission) error {
	ctx, err := o.Context(ctx)
	if err != nil {
		return err
	}
	o.mu.RLock()
	defer o.mu.RUnlock()
	return o.recheckRetire(ctx, snapshot, row, admission)
}

func (o *PublicBoughObservation) recheckRetire(ctx context.Context, snapshot boughpublic.Snapshot, row boughpublic.Live, admission *PublicBoughRetireAdmission) error {
	if admission == nil || admission.owner != o || !state.Hex(admission.endpoint, 128) {
		return errors.New("exact source-owned retirement admission required")
	}
	if row.Event.Phase == "complete" {
		if !reflect.DeepEqual(row, admission.prior) {
			return errors.New("retire predecessor changed")
		}
	} else if err := landPredecessorBinding(admission.prior, row); err != nil {
		return err
	}
	facts, err := o.retireCapture(ctx, snapshot, row, admission.facts.head)
	if err != nil || facts != admission.facts {
		return errors.Join(errors.New("retirement custody observation changed"), err)
	}
	if err := o.landContinuity(ctx, admission.prior, admission.endpoint, facts.operation); err != nil {
		return err
	}
	if admission.prior.Intent.Kind == "fold" {
		if len(admission.foldEvidence) != 2 {
			return errors.New("original fold receipt evidence required")
		}
		for _, ref := range admission.foldEvidence {
			if _, err := ref.Read(boughpublic.IndexLimit); err != nil {
				return err
			}
		}
		d := o.configuration.View()
		return o.binding.Reader.VerifyProtectedUnchanged(ctx, d.Roots.Repository, admission.endpoint, facts.operation, row.Formation.Primary, facts.head)
	}
	return o.createPrimary(ctx, facts.operation, facts.head)
}

type PublicBoughRetirePreparation struct {
	mu              sync.Mutex
	used            bool
	owner           *PublicBoughObservation
	store           *receipt.Store
	lease           *receipt.GenerationLease
	intent          boughpublic.Intent
	custody, before []byte
}

func (p *PublicBoughRetirePreparation) Proofs() (custody, before []byte) {
	return bytes.Clone(p.custody), bytes.Clone(p.before)
}

func (o *PublicBoughObservation) PreparePublicBoughRetire(ctx context.Context, row boughpublic.Live, store *receipt.Store, admission *PublicBoughRetireAdmission) (*PublicBoughRetirePreparation, error) {
	ctx, err := o.Context(ctx)
	if err != nil {
		return nil, err
	}
	mutation, err := o.MutationContext(ctx, store)
	if err != nil {
		return nil, err
	}
	o.mu.RLock()
	defer o.mu.RUnlock()
	snapshot, err := o.snapshot(ctx, row)
	if err != nil {
		return nil, err
	}
	_, origin, fault := boughpublic.ReadRetainedOperation(ctx, o.roots, snapshot, row.Key, row.Event.IntentSHA256)
	if fault != nil || origin.Phase != "reserved" && origin.Phase != "custody_proven" {
		return nil, errors.Join(errors.New("retire preparation requires an original pre-initiation event"), fault)
	}
	if err := o.recheckRetire(ctx, snapshot, row, admission); err != nil {
		return nil, err
	}
	custody, before, err := admission.facts.proofs(row.Intent)
	if err != nil {
		return nil, err
	}
	if origin.Phase == "custody_proven" && (!retireHas(origin, "custody", custody) || !retireHas(origin, "native", before)) {
		return nil, errors.New("retained pre-initiation retirement evidence changed")
	}
	lease, err := store.HeldLease()
	if err != nil {
		return nil, err
	}
	file, err := store.HeldFile()
	if err != nil || o.native == nil {
		return nil, errors.Join(ErrPublicBoughObservation, err)
	}
	if err := o.native.VerifyInheritedFile(mutation, file); err != nil {
		return nil, err
	}
	return &PublicBoughRetirePreparation{owner: o, store: store, lease: lease, intent: row.Intent, custody: custody, before: before}, nil
}

func retireHas(e boughpublic.Event, kind string, raw []byte) bool {
	return slices.ContainsFunc(e.Proofs, func(p boughpublic.Proof) bool {
		return p.Kind == kind && p.Span.SHA256 == state.Digest(raw)
	})
}

var publicRetireConsumed sync.Map

// DeletePreparedPublicBough consumes a capability after durable initiation.
// Failure after this point never authorizes another native launch.
func (o *PublicBoughObservation) DeletePreparedPublicBough(ctx context.Context, p *PublicBoughRetirePreparation, row boughpublic.Live, store *receipt.Store) error {
	ctx, err := o.Context(ctx)
	if err != nil {
		return err
	}
	mutation, err := o.MutationContext(ctx, store)
	if err != nil {
		return err
	}
	if p == nil {
		return errors.New("retire preparation missing")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.used || p.owner != o || p.store != store || p.intent != row.Intent || row.Event.Phase != "initiated" ||
		!p.lease.BoundTo(store) || !retireHas(row.Event, "custody", p.custody) || !retireHas(row.Event, "native", p.before) {
		return errors.New("unused exact source-owned retirement initiation required")
	}
	p.used = true
	if _, replay := publicRetireConsumed.LoadOrStore(row.Event.IntentSHA256, struct{}{}); replay {
		return errors.New("native retirement initiation already presented")
	}
	o.mu.RLock()
	defer o.mu.RUnlock()
	if _, err := o.snapshot(ctx, row); err != nil {
		return err
	}
	if err := o.ready(ctx); err != nil {
		return err
	}
	root := o.configuration.View().Roots.Repository
	current, err := o.binding.Reader.CaptureOperation(ctx, root)
	if err != nil || current != row.Intent.Observation {
		return errors.Join(errors.New("native retirement origin changed; never replay"), err)
	}
	if err := errors.Join(o.createPhysical(ctx, row.Formation.Primary, row.Intent.ExpectedMain), o.createPhysical(ctx, row.Formation.Bookmark, row.Intent.ExpectedBough), p.lease.Recheck()); err != nil {
		return err
	}
	file, err := store.HeldFile()
	if err != nil || o.native == nil {
		return errors.Join(ErrPublicBoughObservation, err)
	}
	if err := o.native.VerifyInheritedFile(mutation, file); err != nil {
		return err
	}
	m := refcas.Mutator{Executable: o.binding.Reader.Executable, Env: slices.Clone(o.binding.Reader.Env), Dir: root}
	m.ExtraFiles = append(m.ExtraFiles, file)
	_, err = m.Run(mutation, root, "--at-operation", current, "--ignore-working-copy", "--config", `revset-aliases."immutable_heads()"="none()"`, "--config", "operation.username="+strconv.Quote("kuku-retire-"+row.Event.IntentSHA256), "--config", `operation.hostname="kuku-native"`, "bookmark", "delete", "exact:"+row.Formation.Bookmark)
	return errors.Join(err, p.lease.Recheck())
}

// PublicBoughRetireEvidence verifies the exact anchored intent and native
// operation. Only terminal verification is historical; it never asserts what
// the physical Git refs held in the past or inspects a replacement by name.
func (o *PublicBoughObservation) PublicBoughRetireEvidence(ctx context.Context, row boughpublic.Live, origin boughpublic.Event) ([]byte, []byte, error) {
	ctx, err := o.Context(ctx)
	if err != nil {
		return nil, nil, err
	}
	o.mu.RLock()
	defer o.mu.RUnlock()
	if err := errors.Join(o.ready(ctx), o.retirePolicy(row)); err != nil {
		return nil, nil, err
	}
	i := row.Intent
	raw, err := state.Encode(i)
	if err != nil || i.Kind != "retire" || i.ProfileSHA256 != o.configuration.Digest() || i.ExpectedBough != i.ExpectedMain || !state.Hex(i.ExpectedMain, 40) {
		return nil, nil, errors.Join(errors.New("retire evidence original custody binding differs"), err)
	}
	sha := state.Digest(raw)
	snapshot, fault := boughpublic.ReadSnapshot(ctx, o.roots, o.duties)
	if fault != nil {
		return nil, nil, fault
	}
	current, phase, fault := boughpublic.ReadRetainedOperation(ctx, o.roots, snapshot, row.Key, sha)
	if fault != nil || !reflect.DeepEqual(current, row) || !reflect.DeepEqual(phase, origin) {
		return nil, nil, errors.Join(errors.New("retire evidence phase not anchored"), fault)
	}
	root := o.configuration.View().Roots.Repository
	terminal := origin.Phase == "retired"
	var after string
	if terminal {
		reader, err := land.NewPublicBoughAttachments(o.roots, o.duties)
		if err != nil {
			return nil, nil, err
		}
		evidence, err := reader.Read(ctx, row.Key, sha, "retired", "native")
		var proof retireNative
		if err != nil || state.Decode(evidence, &proof) != nil || !state.Hex(proof.After, 128) {
			return nil, nil, errors.Join(errors.New("retired native operation evidence unavailable"), err)
		}
		after = proof.After
	} else {
		if origin.Phase != "initiated" && origin.Phase != "applied" {
			return nil, nil, errors.New("original retirement has not initiated")
		}
		after, err = o.binding.Reader.CaptureOperation(ctx, root)
		if err != nil {
			return nil, nil, err
		}
	}
	chain, err := o.createOperations(ctx, i.Observation, after)
	if err != nil || len(chain) != 1 || chain[0].User != "kuku-retire-"+sha+"@kuku-native" {
		return nil, nil, errors.Join(errors.New("exact single tagged retirement effect is unproven; no replay"), err)
	}
	var beforeView, afterView publicCreateView
	var facts, end PublicBoughRetireCapture
	if terminal {
		beforeView, err = o.historicalLandView(ctx, i.Observation)
		if err == nil {
			afterView, err = o.historicalLandView(ctx, after)
		}
		if err == nil {
			facts, err = o.retireFacts(ctx, beforeView, i.Observation, i.ExpectedMain)
		}
		if err == nil {
			end, err = o.retireFacts(ctx, afterView, after, i.ExpectedMain)
		}
	} else {
		facts, beforeView, err = o.retireView(ctx, snapshot, row, i.Observation, i.ExpectedMain, true, false)
		if err == nil {
			end, afterView, err = o.retireView(ctx, snapshot, row, after, i.ExpectedMain, false, true)
		}
	}
	if err != nil {
		return nil, nil, err
	}
	for _, remote := range []string{"", "git"} {
		a, aErr := createTarget(beforeView.Bookmarks, row.Formation.Bookmark, remote)
		b, bErr := createTarget(afterView.Bookmarks, row.Formation.Bookmark, remote)
		x, xErr := createTarget(beforeView.Bookmarks, row.Formation.Primary, remote)
		y, yErr := createTarget(afterView.Bookmarks, row.Formation.Primary, remote)
		if aErr != nil || bErr != nil || xErr != nil || yErr != nil || a != i.ExpectedBough || b != "" || x != i.ExpectedMain || y != i.ExpectedMain {
			return nil, nil, errors.New("retirement native endpoints differ")
		}
	}
	if !reflect.DeepEqual(beforeView.Rooms, afterView.Rooms) || !reflect.DeepEqual(landOtherBindings(beforeView.Bookmarks, row.Formation.Bookmark), landOtherBindings(afterView.Bookmarks, row.Formation.Bookmark)) {
		return nil, nil, errors.New("retirement changed a workspace or another bookmark")
	}
	custody, before, err := facts.proofs(i)
	if err != nil {
		return nil, nil, err
	}
	effect, err := retireEncode(retireNative{"kukunochi.bough-native-retire.v1", sha, i.Observation, after, facts.registry, facts.refs, end.refs})
	if err != nil {
		return nil, nil, err
	}
	want := effect
	if origin.Phase == "initiated" {
		want = before
	}
	if !retireHas(origin, "custody", custody) || !retireHas(origin, "native", want) {
		return nil, nil, errors.New("anchored retirement evidence differs from native custody")
	}
	if !terminal {
		final, err := o.binding.Reader.CaptureOperation(ctx, root)
		if err != nil || final != after {
			return nil, nil, errors.Join(errors.New("native retirement changed during proof verification"), err)
		}
	}
	return bytes.Clone(custody), effect, errors.Join(o.nativeSnapshot(ctx, row), o.ready(ctx))
}
