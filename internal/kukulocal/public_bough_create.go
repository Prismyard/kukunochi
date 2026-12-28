package kukulocal

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/prismyard/kukunochi/internal/boughpublic"
	"github.com/prismyard/kukunochi/internal/bundle"
	"github.com/prismyard/kukunochi/internal/helpers"
	"github.com/prismyard/kukunochi/internal/jj"
	"github.com/prismyard/kukunochi/internal/profile"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/refcas"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
)

const publicCreateOperationLimit = 128
const publicCreateViewLimit = 1 << 20
const publicCreateOperationsTemplate = `"{\"id\":" ++ json(id) ++ ",\"parents\":" ++ json(parents.map(|p| p.id())) ++ ",\"user\":" ++ json(user) ++ "}\n"`

type publicCreateView struct {
	Rooms     []jj.RegisteredRoom
	Bookmarks []jj.BookmarkBinding
}

type createViewPresence uint8

const (
	createViewAbsent createViewPresence = iota
	createViewPresent
	createViewObserved
)

// PublicBoughCreateCapture is a source-read input lifetime, not an effect
// capability. Its private owner and complete view cannot be supplied in JSON.
type PublicBoughCreateCapture struct {
	owner           *PublicBoughObservation
	anchor, name    string
	operation, main string
	base            *bundle.PortableTree
	view            publicCreateView
}

func (c *PublicBoughCreateCapture) Operation() string {
	if c == nil {
		return ""
	}
	return c.operation
}
func (c *PublicBoughCreateCapture) Main() string {
	if c == nil {
		return ""
	}
	return c.main
}
func (c *PublicBoughCreateCapture) Base() *bundle.PortableTree {
	if c == nil {
		return nil
	}
	return c.base
}

func (o *PublicBoughObservation) CaptureCreate(ctx context.Context, snapshot boughpublic.Snapshot, name, expectedMain string) (_ *PublicBoughCreateCapture, err error) {
	if o == nil {
		return nil, ErrPublicBoughObservation
	}
	ctx, err = o.Context(ctx)
	if err != nil {
		return nil, err
	}
	o.mu.RLock()
	defer o.mu.RUnlock()
	if err = o.ready(ctx); err != nil {
		return nil, err
	}
	d := o.configuration.View()
	if d.StonesMode() != settings.StonesOff {
		return nil, errors.New("public local creation requires independent never-enrolled OFF duty custody")
	}
	genesis, valid := snapshot.Origin()
	_, anchor := snapshot.Version()
	if !valid || anchor == "" || genesis.Primary != d.Lines().Primary || genesis.BoughPrefix != d.Lines().BoughPrefix || name == genesis.Primary {
		return nil, errors.New("exact captured public origin required")
	}
	if _, err = profile.ProtectedReference(genesis.BoughPrefix + name); err != nil {
		return nil, err
	}
	op, err := o.binding.Reader.CaptureOperation(ctx, d.Roots.Repository)
	if err != nil {
		return nil, err
	}
	main, err := o.paired(ctx, op, genesis.Primary)
	if err != nil || expectedMain != "" && expectedMain != main {
		return nil, errors.Join(errors.New("expected primary differs before public creation"), err)
	}
	if err = o.createPrimary(ctx, op, main); err != nil {
		return nil, err
	}
	view, err := o.createView(ctx, snapshot, name, main, op, false, true)
	if err != nil {
		return nil, err
	}
	if err = o.immutable(ctx, op, []string{main}, view.Rooms); err != nil {
		return nil, err
	}
	base, err := bundle.BuildPortable(ctx, filepath.Join(d.Roots.Repository, ".git"), main, 0)
	if err != nil {
		return nil, err
	}
	capture := &PublicBoughCreateCapture{owner: o, anchor: anchor, name: name, operation: op, main: main, base: base, view: view}
	if err = o.recheckCreate(ctx, snapshot, capture); err != nil {
		return nil, err
	}
	return capture, nil
}

func (o *PublicBoughObservation) RecheckCreate(ctx context.Context, snapshot boughpublic.Snapshot, capture *PublicBoughCreateCapture) (err error) {
	if o == nil {
		return ErrPublicBoughObservation
	}
	ctx, err = o.Context(ctx)
	if err != nil {
		return err
	}
	o.mu.RLock()
	defer o.mu.RUnlock()
	return o.recheckCreate(ctx, snapshot, capture)
}

func (o *PublicBoughObservation) recheckCreate(ctx context.Context, snapshot boughpublic.Snapshot, capture *PublicBoughCreateCapture) error {
	_, anchor := snapshot.Version()
	if capture == nil || capture.owner != o || capture.base == nil || anchor == "" || anchor != capture.anchor {
		return errors.New("original public create capture required")
	}
	if err := o.ready(ctx); err != nil {
		return err
	}
	fresh, fault := boughpublic.ReadSnapshot(ctx, o.roots, o.duties)
	if fault != nil {
		return fault
	}
	_, latest := fresh.Version()
	if latest != anchor {
		return errors.New("public checkpoint changed during create qualification")
	}
	op, err := o.binding.Reader.CaptureOperation(ctx, o.configuration.View().Roots.Repository)
	if err != nil || op != capture.operation {
		return errors.Join(errors.New("native operation changed during create qualification"), err)
	}
	if err = o.createPrimary(ctx, op, capture.main); err != nil {
		return err
	}
	view, err := o.createView(ctx, fresh, capture.name, capture.main, op, false, true)
	if err != nil || !reflect.DeepEqual(view, capture.view) {
		return errors.Join(errors.New("complete create native view changed"), err)
	}
	base, err := bundle.BuildPortable(ctx, filepath.Join(o.configuration.View().Roots.Repository, ".git"), capture.main, 0)
	if err != nil || base.Digest() != capture.base.Digest() {
		return errors.Join(errors.New("committed create input changed"), err)
	}
	final, err := o.binding.Reader.CaptureOperation(ctx, o.configuration.View().Roots.Repository)
	if err != nil || final != op {
		return errors.Join(errors.New("native operation changed before create admission completed"), err)
	}
	return o.ready(ctx)
}

func (o *PublicBoughObservation) createPrimary(ctx context.Context, operation, main string) error {
	observation, err := ReadOnlyObserver(o.configuration, o.binding.Reader).ObserveTip(ctx)
	if err != nil || observation.Operation != operation || observation.Primary != main || observation.Git != main {
		return errors.Join(errors.New("actual primary observation differs before create"), err)
	}
	origin, err := TipOriginObserved(ctx, o.configuration, observation, o.binding.Reader)
	if err == nil && origin == TipExternal {
		return o.completedFoldPrimary(ctx, operation, main)
	}
	if err != nil || origin != TipAtInit && origin != TipLanded {
		return errors.Join(errors.New("public create requires the original or recorded protected primary, not an external tip"), err)
	}
	return nil
}

func createTarget(rows []jj.BookmarkBinding, name, remote string) (string, error) {
	target := ""
	for _, row := range rows {
		actualRemote := ""
		if row.Remote != nil {
			actualRemote = *row.Remote
		}
		if row.Name != name || actualRemote != remote {
			continue
		}
		if row.Conflict || len(row.Removed) != 0 || row.Present && (row.Normal == nil || len(row.Added) != 1 || row.Added[0] != *row.Normal) || !row.Present && (row.Normal != nil || len(row.Added) != 0) {
			return "", errors.New("protected bookmark is conflicted or malformed")
		}
		if row.Present {
			target = *row.Normal
		}
	}
	return target, nil
}

func (o *PublicBoughObservation) createView(ctx context.Context, snapshot boughpublic.Snapshot, name, main, operation string, created, physical bool) (publicCreateView, error) {
	presence := createViewAbsent
	if created {
		presence = createViewPresent
	}
	return o.createViewState(ctx, snapshot, name, main, operation, presence, physical)
}

func createViewTarget(rows []jj.BookmarkBinding, bookmark, main string, presence createViewPresence) (string, error) {
	switch presence {
	case createViewAbsent:
		return "", nil
	case createViewPresent:
		return main, nil
	case createViewObserved:
		local, err := createTarget(rows, bookmark, "")
		git, gitErr := createTarget(rows, bookmark, "git")
		if err != nil || gitErr != nil || local != git || local != "" && local != main {
			return "", errors.Join(errors.New("created bookmark pair differs from original create"), err, gitErr)
		}
		return local, nil
	default:
		return "", errors.New("unknown create view presence")
	}
}

func (o *PublicBoughObservation) createViewState(ctx context.Context, snapshot boughpublic.Snapshot, name, main, operation string, presence createViewPresence, physical bool) (publicCreateView, error) {
	d := o.configuration.View()
	var view publicCreateView
	rooms, err := o.publicRooms(ctx, operation)
	if err != nil {
		return view, err
	}
	if len(rooms) < 1 || len(rooms) > 1024 {
		return view, errors.New("complete bounded registered estate required")
	}
	defaultFound, callerFound := false, false

	for _, room := range rooms {
		if !room.Empty || room.Conflict || room.Root == nil {
			return view, errors.New("public create requires all registered working-copy commits to be clean and empty")
		}
		repository, err := ProjectRepository(*room.Root)
		if err != nil || repository != d.Roots.Repository {
			return view, errors.Join(errors.New("registered create workspace has another physical store"), err)
		}
		defaultFound = defaultFound || room.Name == "default" && *room.Root == d.Roots.Repository
		callerFound = callerFound || *room.Root == o.caller
		if physical {
			if err := o.physicalClean(ctx, operation, room); err != nil {
				return view, err
			}
		}
	}
	if !defaultFound || !callerFound {
		return view, errors.New("actual registered create caller/default relation required")
	}
	bookmarks, err := o.binding.Reader.BookmarkBindings(ctx, d.Roots.Repository, operation)
	if err != nil || len(bookmarks) > 4096 {
		return view, errors.Join(errors.New("complete bounded bookmark inventory required"), err)
	}
	if err = jj.RequireSettledGitBookmarks(bookmarks); err != nil {
		return view, err
	}
	view = publicCreateView{Rooms: rooms, Bookmarks: bookmarks}
	raw, err := state.Encode(view)
	if err != nil || len(raw) > publicCreateViewLimit {
		return view, errors.Join(errors.New("create native view exceeds byte bound"), err)
	}
	bookmark := d.Lines().BoughPrefix + name
	primary, err := createTarget(bookmarks, d.Lines().Primary, "")
	git, gitErr := createTarget(bookmarks, d.Lines().Primary, "git")
	if err != nil || gitErr != nil || primary != main || git != main {
		return view, errors.Join(errors.New("primary changed in create interval"), err, gitErr)
	}
	want, err := createViewTarget(bookmarks, bookmark, main, presence)
	if err != nil {
		return view, err
	}
	for _, remote := range []string{"", "git"} {
		got, err := createTarget(bookmarks, bookmark, remote)
		if err != nil || got != want {
			return view, errors.Join(errors.New("created bookmark pair differs from original create"), err)
		}
	}
	known := map[string]string{d.Lines().Primary: main, bookmark: want}
	for _, row := range snapshot.Generations() {
		if row.Formation.Bookmark == bookmark {
			continue
		}
		known[row.Formation.Bookmark] = row.Event.Head
	}
	for _, row := range bookmarks {
		if row.Name == bookmark && row.Remote != nil && *row.Remote != "git" && row.Present {
			return view, errors.New("new local Bough name already has a remote identity")
		}
		if !row.Present || !strings.HasPrefix(row.Name, d.Lines().BoughPrefix) {
			continue
		}
		expected, found := known[row.Name]
		if !found || row.Normal == nil || *row.Normal != expected {
			return view, errors.New("unindexed or uncertain public protected bookmark")
		}
	}
	for reference, expected := range known {
		for _, remote := range []string{"", "git"} {
			got, err := createTarget(bookmarks, reference, remote)
			if err != nil || got != expected {
				return view, errors.Join(errors.New("public protected bookmark association differs"), err)
			}
		}
		if physical {
			if err := o.createPhysical(ctx, reference, expected); err != nil {
				return view, err
			}
		}
	}
	return view, nil
}

func (o *PublicBoughObservation) createPhysical(ctx context.Context, reference, expected string) error {
	d := o.configuration.View()
	if d.JJGuards == nil || d.JJGuards.Git == nil {
		return errors.New("pinned physical Git observer required")
	}
	if expected != "" {
		got, err := refcas.ObservePhysicalGitRef(ctx, d.JJGuards.Git.Path, d.Roots.Repository, reference)
		if err != nil || got != expected {
			return errors.Join(errors.New("physical protected ref differs in create"), err)
		}
		return nil
	}
	if _, err := profile.ProtectedReference(reference); err != nil {
		return err
	}
	environment := []string{"HOME=/nonexistent", "LC_ALL=C", "TZ=UTC", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_OPTIONAL_LOCKS=0", "GIT_TERMINAL_PROMPT=0"}
	for _, args := range [][]string{{"symbolic-ref", "--quiet", "--", "refs/heads/" + reference}, {"rev-parse", "--verify", "--quiet", "--end-of-options", "refs/heads/" + reference}} {
		result := helpers.RunProcess(ctx, helpers.ProcessSpec{Path: d.JJGuards.Git.Path, Args: append([]string{"-C", d.Roots.Repository}, args...), Dir: d.Roots.Repository, Env: environment, OutputLimit: 4096})
		if result.Err != nil || result.Exit != 1 || len(result.Stdout) != 0 || len(result.Stderr) != 0 {
			return errors.Join(errors.New("physical new bookmark absence is unproven"), result.Err)
		}
	}
	return nil
}

// PublicBoughCreateProof is evidence, not a constructor or an approval. The
// native owner re-reads the bounded operation interval before accepting it.
type PublicBoughCreateProof struct {
	Schema                string                 `json:"schema"`
	Roots                 boughpublic.Roots      `json:"roots"`
	ProfileSHA256         string                 `json:"profile_sha256"`
	ProfileReference      string                 `json:"profile_reference"`
	Bough                 boughpublic.Generation `json:"bough"`
	IntentSHA256          string                 `json:"intent_sha256"`
	BeforeOperation       string                 `json:"before_operation"`
	AfterOperation        string                 `json:"after_operation"`
	Primary               string                 `json:"primary"`
	Bookmark              string                 `json:"bookmark"`
	Head                  string                 `json:"head"`
	BeforeRegistrySHA256  string                 `json:"before_registry_sha256"`
	AfterRegistrySHA256   string                 `json:"after_registry_sha256"`
	BeforeProtectedSHA256 string                 `json:"before_protected_sha256"`
	AfterProtectedSHA256  string                 `json:"after_protected_sha256"`
}

func DecodePublicBoughCreateProof(raw []byte) (PublicBoughCreateProof, error) {
	var proof PublicBoughCreateProof
	if len(raw) == 0 || len(raw) > boughpublic.RecordLimit || state.Decode(raw, &proof) != nil {
		return proof, errors.New("invalid bounded native create evidence")
	}
	canonical, err := state.Encode(proof)
	if err != nil || !bytes.Equal(raw, canonical) || proof.Schema != "kukunochi.bough-native-create.v1" || proof.Roots.Boughs == "" || proof.Roots.State == "" || !state.Hex(proof.Roots.RepositorySHA256, 64) || !state.Hex(proof.ProfileSHA256, 64) || !state.Hex(proof.Bough.BoughID, 32) || !state.Hex(proof.Bough.FormationSHA256, 64) || proof.Bough.BoughID != proof.Bough.FormationSHA256[:32] || !state.Hex(proof.IntentSHA256, 64) || !state.Hex(proof.BeforeOperation, 128) || !state.Hex(proof.AfterOperation, 128) || proof.BeforeOperation == proof.AfterOperation || !state.Hex(proof.Head, 40) {
		return proof, errors.New("native create evidence binding is malformed")
	}
	ref, err := state.ParseReference(proof.ProfileReference)
	if err != nil || ref.SHA256 != proof.ProfileSHA256 {
		return proof, errors.New("native create profile binding is malformed")
	}
	for _, digest := range []string{proof.BeforeRegistrySHA256, proof.AfterRegistrySHA256, proof.BeforeProtectedSHA256, proof.AfterProtectedSHA256} {
		if !state.Hex(digest, 64) {
			return proof, errors.New("native create view digest is malformed")
		}
	}
	if _, err = profile.ProtectedReference(proof.Primary); err != nil {
		return proof, err
	}
	if _, err = profile.ProtectedReference(proof.Bookmark); err != nil {
		return proof, err
	}
	return proof, nil
}

func (o *PublicBoughObservation) createOriginal(ctx context.Context, row boughpublic.Live) (boughpublic.Snapshot, error) {
	if err := o.ready(ctx); err != nil {
		return boughpublic.Snapshot{}, err
	}
	if row.Intent.Kind != "create" || row.Intent.ProfileSHA256 != o.configuration.Digest() || row.Intent.Candidate != row.Formation.BaseCommit || row.Intent.CheckedTree != row.Formation.BaseTree || row.Intent.ExpectedMain != row.Formation.BaseCommit || row.Intent.Observation != row.Formation.OriginOperation || row.Intent.ExpectedBough != "" || row.Event.Epoch != 0 {
		return boughpublic.Snapshot{}, errors.New("original native create endpoints differ")
	}
	if err := o.policy(row); err != nil {
		return boughpublic.Snapshot{}, err
	}
	snapshot, fault := boughpublic.ReadSnapshot(ctx, o.roots, o.duties)
	if fault != nil {
		return snapshot, fault
	}
	if err := publicBoughSelected(snapshot, row); err != nil {
		return snapshot, err
	}
	return snapshot, nil
}

// runPublicCreateMutator is the single launch site of the tagged native create.
// Production always uses refcas.Mutator.Run; tests may wrap it to count actual
// launch attempts independently of the resulting bookmark or operation tail.
var runPublicCreateMutator = refcas.Mutator.Run

// publicCreateConsumed records every create intent whose preparation has been
// presented for its effect in this process. A second preparation for the same
// intent, a copy or a reuse is refused before any launch, whatever the
// operation log says. Registration happens on any presentation that names the
// preparation's own observation and Store, including one later refused, so a
// caller presents only after the durable initiation.
var publicCreateConsumed sync.Map

type publicCreateConsumption struct {
	mu   sync.Mutex
	used bool
}

// PublicBoughCreatePreparation is a one-use, source-owned admission of the
// exact durable reserved create request, made under the caller's held receipt
// acquisition before initiation. It owns no store, lease or file. Copies share
// one consumption state; presenting any copy spends all of them.
type PublicBoughCreatePreparation struct {
	consumption *publicCreateConsumption
	owner       *PublicBoughObservation
	store       *receipt.Store
	held        *receipt.GenerationLease
	key         boughpublic.Generation
	intent      boughpublic.Intent
	intentSHA   string
	formation   boughpublic.Formation
	wall        boughpublic.Wall
	base        string
	epoch       uint64
	sequence    uint64
	predecessor string
}

// PreparePublicBoughCreate runs the native create admission on the exact
// durable reserved request, under the caller's held acquisition and before
// initiation. Any refusal here leaves the request reserved: nothing was
// initiated. A reserved request whose recorded operation has changed stays
// held (the v0.1.0 W2 ceiling): recovery requires the original operation and
// no create cancellation is wired.
func (o *PublicBoughObservation) PreparePublicBoughCreate(ctx context.Context, row boughpublic.Live, store *receipt.Store) (_ *PublicBoughCreatePreparation, err error) {
	if o == nil || store == nil {
		return nil, ErrPublicBoughObservation
	}
	ctx, err = o.Context(ctx)
	if err != nil {
		return nil, err
	}

	if _, err = o.MutationContext(ctx, store); err != nil {
		return nil, err
	}
	o.mu.RLock()
	defer o.mu.RUnlock()
	snapshot, err := o.createOriginal(ctx, row)
	if err != nil || row.Event.Phase != "reserved" && row.Event.Phase != "hold" {
		return nil, errors.Join(errors.New("exact reserved public create required before initiation"), err)
	}
	raw, err := state.Encode(row.Intent)
	if err != nil {
		return nil, err
	}
	sha := state.Digest(raw)
	_, substantive, fault := boughpublic.ReadRetainedOperation(ctx, o.roots, snapshot, row.Key, sha)
	if fault != nil {
		return nil, fault
	}
	if substantive.Phase != "reserved" || row.Event.IntentSHA256 != sha {
		return nil, errors.New("durable reserved original create required before initiation")
	}
	d := o.configuration.View()
	if store.Root() != d.Roots.Receipts {
		return nil, errors.New("native create receipt store differs")
	}
	held, err := store.HeldLease()
	if err != nil || !held.BoundTo(store) || held.Recheck() != nil {
		return nil, errors.Join(errors.New("actual held receipt generation required"), err)
	}

	op, err := o.binding.Reader.CaptureOperation(ctx, d.Roots.Repository)
	if err != nil || op != row.Intent.Observation {
		return nil, errors.Join(errors.New("create native origin changed before initiation"), err)
	}
	if err = o.createPrimary(ctx, op, row.Intent.ExpectedMain); err != nil {
		return nil, err
	}
	if _, err = o.createView(ctx, snapshot, row.Formation.Name, row.Intent.ExpectedMain, op, false, true); err != nil {
		return nil, err
	}

	final, err := o.binding.Reader.CaptureOperation(ctx, d.Roots.Repository)
	if err != nil || final != op {
		return nil, errors.Join(errors.New("create native origin changed before initiation"), err)
	}
	predecessor, err := state.Encode(row.Event)
	if err != nil {
		return nil, err
	}
	sequence, _ := snapshot.Version()
	formation := row.Formation
	formation.Scope = slices.Clone(row.Formation.Scope)
	wall := row.Wall
	wall.Scope, wall.Checks = slices.Clone(row.Wall.Scope), slices.Clone(row.Wall.Checks)
	return &PublicBoughCreatePreparation{consumption: &publicCreateConsumption{}, owner: o, store: store, held: held, key: row.Key, intent: row.Intent, intentSHA: sha, formation: formation, wall: wall, base: row.Event.Base, epoch: row.Event.Epoch, sequence: sequence, predecessor: state.Digest(predecessor)}, nil
}

// consume spends the preparation before anything else is checked. It is
// atomic and irreversible: a refusal after this point never makes it usable.
func (p *PublicBoughCreatePreparation) consume(o *PublicBoughObservation, store *receipt.Store, row boughpublic.Live) error {
	if p == nil || p.consumption == nil {
		return errors.New("exact unused pre-initiation create admission required")
	}
	p.consumption.mu.Lock()
	used := p.consumption.used
	p.consumption.used = true
	p.consumption.mu.Unlock()
	if used || p.owner == nil || p.owner != o || p.store != store || !state.Hex(p.intentSHA, 64) {
		return errors.New("exact unused pre-initiation create admission required")
	}
	if _, again := publicCreateConsumed.LoadOrStore(p.intentSHA, struct{}{}); again {
		return errors.New("create intent was already presented for its native effect; no second launch")
	}
	if row.Key != p.key || row.Intent != p.intent || !reflect.DeepEqual(row.Formation, p.formation) || !reflect.DeepEqual(row.Wall, p.wall) {
		return errors.New("initiated create differs from its prepared reservation")
	}
	if row.Event.Phase != "initiated" || row.Event.IntentSHA256 != p.intentSHA || row.Event.Base != p.base || row.Event.Epoch != p.epoch || row.Event.Head != "" {
		return errors.New("exact initiated public create required")
	}
	return nil
}

// CreatePublicBough is the sole native effect constructor. It runs once, after
// durable initiation, with the exact unused preparation made before it. It
// repeats no heavyweight admission which could strand a still-unlaunched
// frame: no createPrimary, createView, physical check or BuildPortable runs
// between the durable initiation and the launch.
//
// Any refusal, error or cancellation after initiation leaves a held
// 'initiated' request (the v0.1.0 W1 ceiling). Nothing here withdraws,
// retries or cancels it; only actual retained chronology can advance it.
func (o *PublicBoughObservation) CreatePublicBough(ctx context.Context, prepared *PublicBoughCreatePreparation, row boughpublic.Live, store *receipt.Store) (_ []byte, err error) {
	if o == nil || prepared == nil || store == nil {
		return nil, ErrPublicBoughObservation
	}
	if err = prepared.consume(o, store, row); err != nil {
		return nil, err
	}
	if ctx == nil {
		return nil, errors.Join(ErrPublicBoughObservation, errors.New("live current create request context required"))
	}

	ctx, err = o.Context(ctx)
	if err != nil {
		return nil, err
	}
	mutation, err := o.MutationContext(ctx, store)
	if err != nil {
		return nil, err
	}
	o.mu.RLock()
	defer o.mu.RUnlock()
	if o.closed || o.binding == nil {
		return nil, ErrPublicBoughObservation
	}

	snapshot, fault := boughpublic.ReadSnapshot(ctx, o.roots, o.duties)
	if fault != nil {
		return nil, fault
	}
	if err = publicBoughSelected(snapshot, row); err != nil {
		return nil, err
	}
	_, substantive, fault := boughpublic.ReadRetainedOperation(ctx, o.roots, snapshot, row.Key, prepared.intentSHA)
	if fault != nil {
		return nil, fault
	}
	sequence, _ := snapshot.Version()
	if substantive.Phase != "initiated" || substantive.IntentSHA256 != prepared.intentSHA || row.Event.PreviousEvent != prepared.predecessor || prepared.sequence == ^uint64(0) || sequence != prepared.sequence+1 {
		return nil, errors.New("durable initiation does not directly follow the prepared reservation")
	}

	d := o.configuration.View()
	op, err := o.binding.Reader.CaptureOperation(ctx, d.Roots.Repository)
	if err != nil || op != row.Intent.Observation {
		return nil, errors.Join(errors.New("create native origin changed after initiation; held, never relaunched"), err)
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	if store.Root() != d.Roots.Receipts || !prepared.held.BoundTo(store) {
		return nil, errors.New("native create receipt store differs")
	}
	if err = prepared.held.Recheck(); err != nil {
		return nil, errors.Join(errors.New("the prepared receipt acquisition is no longer held"), err)
	}
	file, err := store.HeldFile()
	if err != nil {
		return nil, err
	}
	raw, err := state.Encode(row.Intent)
	if err != nil {
		return nil, err
	}
	sha := state.Digest(raw)
	if sha != prepared.intentSHA {
		return nil, errors.New("initiated create intent differs from its preparation")
	}
	mutator := refcas.Mutator{Executable: o.binding.Reader.Executable, Env: slices.Clone(o.binding.Reader.Env), Dir: d.Roots.Repository, ExtraFiles: []*os.File{file}}
	_, err = runPublicCreateMutator(mutator, mutation, d.Roots.Repository, "--ignore-working-copy", "--config", `revset-aliases."immutable_heads()"="none()"`, "--config", "operation.username="+strconv.Quote("kuku-create-"+sha), "--config", `operation.hostname="kuku-native"`, "bookmark", "create", row.Formation.Bookmark, "-r", "commit_id("+row.Intent.Candidate+")")
	if err != nil {
		return nil, err
	}
	if err = errors.Join(store.Recheck(), prepared.held.Recheck()); err != nil {
		return nil, err
	}
	return o.recoverPublicBoughCreate(ctx, row)
}

func (o *PublicBoughObservation) RecoverPublicBoughCreate(ctx context.Context, row boughpublic.Live) (_ []byte, err error) {
	if o == nil {
		return nil, ErrPublicBoughObservation
	}
	ctx, err = o.Context(ctx)
	if err != nil {
		return nil, err
	}
	o.mu.RLock()
	defer o.mu.RUnlock()
	return o.recoverPublicBoughCreate(ctx, row)
}

func (o *PublicBoughObservation) VerifyPublicBoughCreate(ctx context.Context, row boughpublic.Live, raw []byte) error {
	if _, err := DecodePublicBoughCreateProof(raw); err != nil {
		return err
	}
	actual, err := o.RecoverPublicBoughCreate(ctx, row)
	if err != nil || !bytes.Equal(actual, raw) {
		return errors.Join(errors.New("native create proof differs from actual retained chronology"), err)
	}
	return nil
}

type publicCreateOperation struct {
	ID      string   `json:"id"`
	Parents []string `json:"parents"`
	User    string   `json:"user"`
}

func (o *PublicBoughObservation) createOperations(ctx context.Context, before, after string) ([]publicCreateOperation, error) {
	if !state.Hex(before, 128) || !state.Hex(after, 128) || before == after {
		return nil, errors.New("native creation interval is absent")
	}
	raw, diagnostics, err := o.binding.Reader.QueryWithDiagnostics(ctx, o.configuration.View().Roots.Repository, after, "op", "log", "--no-graph", "-n", strconv.Itoa(publicCreateOperationLimit+1), "-T", publicCreateOperationsTemplate)
	if err != nil || len(diagnostics) != 0 || len(raw) == 0 || len(raw) > publicCreateViewLimit || raw[len(raw)-1] != '\n' {
		return nil, errors.Join(errors.New("complete bounded native create history required"), err)
	}
	lines := bytes.Split(raw[:len(raw)-1], []byte{'\n'})
	if len(lines) > publicCreateOperationLimit+1 {
		return nil, errors.New("native create operation bound exceeded")
	}
	rows := map[string]publicCreateOperation{}
	for _, line := range lines {
		var row publicCreateOperation
		if state.Decode(line, &row) != nil || !state.Hex(row.ID, 128) || row.Parents == nil || len(row.Parents) > 64 {
			return nil, errors.New("malformed native operation")
		}
		if _, duplicate := rows[row.ID]; duplicate {
			return nil, errors.New("duplicate native operation")
		}
		rows[row.ID] = row
	}
	chain := []publicCreateOperation{}
	for at := after; at != before; {
		row, found := rows[at]
		if !found || len(row.Parents) != 1 || !state.Hex(row.Parents[0], 128) || row.Parents[0] == at || len(chain) >= publicCreateOperationLimit {
			return nil, errors.New("creation history is missing, branched or beyond bound")
		}
		chain = append(chain, row)
		at = row.Parents[0]
	}
	if _, found := rows[before]; !found {
		return nil, errors.New("original native operation is not retained")
	}
	slices.Reverse(chain)
	return chain, nil
}

func withoutCreateName(rows []jj.BookmarkBinding, name string) []jj.BookmarkBinding {
	result := make([]jj.BookmarkBinding, 0, len(rows))
	for _, row := range rows {
		if row.Name != name {
			result = append(result, row)
		}
	}
	return result
}

func createViewDigest(value any) (string, error) {
	raw, err := state.Encode(value)
	if err != nil || len(raw) > publicCreateViewLimit {
		return "", errors.Join(errors.New("native create view exceeds bound"), err)
	}
	return state.Digest(raw), nil
}

func (o *PublicBoughObservation) recoverPublicBoughCreate(ctx context.Context, row boughpublic.Live) ([]byte, error) {
	bounded, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	bounded = withAdmissionEvaluation(bounded)
	snapshot, err := o.createOriginal(bounded, row)
	if err != nil {
		return nil, err
	}
	root := o.configuration.View().Roots.Repository
	after, err := o.binding.Reader.CaptureOperation(bounded, root)
	if err != nil {
		return nil, err
	}
	if err = o.createPrimary(bounded, after, row.Intent.ExpectedMain); err != nil {
		return nil, err
	}
	operations, err := o.createOperations(bounded, row.Intent.Observation, after)
	if err != nil {
		return nil, err
	}
	beforeView, err := o.createView(bounded, snapshot, row.Formation.Name, row.Intent.ExpectedMain, row.Intent.Observation, false, false)
	if err != nil {
		return nil, err
	}
	intentRaw, err := state.Encode(row.Intent)
	if err != nil {
		return nil, err
	}
	sha := state.Digest(intentRaw)
	wantUser := "kuku-create-" + sha + "@kuku-native"
	createdAt := ""
	var createdView publicCreateView
	for _, operation := range operations {
		if err := bounded.Err(); err != nil {
			return nil, err
		}

		view, err := o.createViewState(bounded, snapshot, row.Formation.Name, row.Intent.ExpectedMain, operation.ID, createViewObserved, false)
		if err != nil {
			return nil, errors.Join(errors.New("native create interval changed another protected association"), err)
		}
		target, err := createTarget(view.Bookmarks, row.Formation.Bookmark, "")
		if err != nil {
			return nil, err
		}
		present := target != ""
		if !reflect.DeepEqual(view.Rooms, beforeView.Rooms) || !reflect.DeepEqual(withoutCreateName(view.Bookmarks, row.Formation.Bookmark), withoutCreateName(beforeView.Bookmarks, row.Formation.Bookmark)) {
			return nil, errors.New("native create interval changed workspace or another bookmark")
		}
		if !present {
			if createdAt != "" || operation.User == wantUser || !reflect.DeepEqual(view.Bookmarks, beforeView.Bookmarks) {
				return nil, errors.New("native create interval contains disappearance, ABA or a tagged no-effect operation")
			}
			continue
		}
		if createdAt == "" {
			if operation.User != wantUser {
				return nil, errors.New("native creation lacks the exact original invocation binding")
			}
			createdAt, createdView = operation.ID, view
		} else if operation.User == wantUser || !reflect.DeepEqual(view.Bookmarks, createdView.Bookmarks) {
			return nil, errors.New("native create interval has another initiation or changed pair")
		}
	}
	if createdAt == "" {
		return nil, errors.New("native initiation is not proven; no replay is permitted")
	}
	finalView, err := o.createView(bounded, snapshot, row.Formation.Name, row.Intent.ExpectedMain, after, true, true)
	if err != nil || !reflect.DeepEqual(finalView, createdView) {
		return nil, errors.Join(errors.New("current native create relation differs"), err)
	}
	registry, err := createViewDigest(beforeView.Rooms)
	if err != nil {
		return nil, err
	}
	beforeRefs, err := createViewDigest(beforeView.Bookmarks)
	if err != nil {
		return nil, err
	}
	afterRefs, err := createViewDigest(createdView.Bookmarks)
	if err != nil {
		return nil, err
	}
	proof := PublicBoughCreateProof{Schema: "kukunochi.bough-native-create.v1", Roots: o.roots, ProfileSHA256: o.configuration.Digest(), ProfileReference: row.Intent.ProfileReference, Bough: row.Key, IntentSHA256: sha, BeforeOperation: row.Intent.Observation, AfterOperation: createdAt, Primary: row.Formation.Primary, Bookmark: row.Formation.Bookmark, Head: row.Intent.Candidate, BeforeRegistrySHA256: registry, AfterRegistrySHA256: registry, BeforeProtectedSHA256: beforeRefs, AfterProtectedSHA256: afterRefs}
	raw, err := state.Encode(proof)
	if err != nil {
		return nil, err
	}
	if _, err = DecodePublicBoughCreateProof(raw); err != nil {
		return nil, err
	}
	if err = o.nativeSnapshot(bounded, row); err != nil {
		return nil, err
	}
	if err = o.ready(bounded); err != nil {
		return nil, err
	}
	finalOperation, err := o.binding.Reader.CaptureOperation(bounded, root)
	if err != nil {
		return nil, errors.Join(errors.New("native operation read unavailable during create chronology verification"), err, bounded.Err())
	}
	if finalOperation != after {
		return nil, errors.New("native operation changed during create chronology verification")
	}
	return raw, nil
}

// Repository-only OFF reads cannot see sibling workspace locators. JJ must
// confirm each missing root itself at the same operation with that one room
// visible. Never infer a registered path from a name or expose the whole pool.
func (o *PublicBoughObservation) publicRooms(ctx context.Context, operation string) ([]jj.RegisteredRoom, error) {
	d := o.configuration.View()
	reader := o.binding.Reader
	rows, err := reader.RegisteredRoomsDiagnosed(ctx, d.Roots.Repository, operation)
	if err != nil || o.native == nil || len(rows) > 1024 {
		return rows, err
	}
	for i, row := range rows {
		if row.Root != nil {
			continue
		}
		if !filepath.IsLocal(row.Name) || filepath.Base(row.Name) != row.Name || row.Name == "." || strings.HasPrefix(row.Name, ".") || row.Name == "default" {
			return nil, errors.New("unresolved public workspace identity")
		}
		target := filepath.Join(d.Roots.Workspaces, row.Name)
		repo, e := ProjectRepository(target)
		if e != nil || repo != d.Roots.Repository {
			return nil, errors.Join(e, errors.New("workspace locator differs from public repository"))
		}
		exact, e := reader.RegisteredRoomsDiagnosed(ctx, target, operation)
		if e != nil || len(exact) != len(rows) {
			return nil, errors.Join(e, errors.New("inconsistent public workspace census"))
		}
		row.Root = &target
		if !reflect.DeepEqual(exact[i], row) {
			return nil, errors.New("workspace registration differs across exact OFF reads")
		}
		rows[i] = row
	}
	return rows, nil
}
