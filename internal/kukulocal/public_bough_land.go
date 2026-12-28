package kukulocal

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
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
	"github.com/prismyard/kukunochi/internal/gitobject"
	"github.com/prismyard/kukunochi/internal/jj"
	"github.com/prismyard/kukunochi/internal/land"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/refcas"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
)

const publicLandOperationLimit = 1024
const publicLandCommitLimit = 4096

var ErrPublicBoughLandContinuity = errors.New("PUBLIC_BOUGH_CONTINUITY_HOLD")

func landContinuityHold(reason string, cause error) error {
	return errors.Join(ErrPublicBoughLandContinuity, errors.New(reason), cause)
}

// PublicBoughLandCapture retains source-read inputs. No serialized value can
// supply its owner, original checkpoint or complete native view.
type PublicBoughLandCapture struct {
	owner                   *PublicBoughObservation
	anchor, operation, main string
	row                     boughpublic.Live
	prior                   boughpublic.Live
	endpoint                string
	base, head, candidate   *bundle.PortableTree
	view                    publicCreateView
	foldEvidence            []state.Reference
}

func (c *PublicBoughLandCapture) Operation() string {
	if c == nil {
		return ""
	}
	return c.operation
}
func (c *PublicBoughLandCapture) Candidate() *bundle.PortableTree {
	if c == nil {
		return nil
	}
	return c.candidate
}
func (c *PublicBoughLandCapture) Checks() BoughCheckRequest {
	if c == nil {
		return BoughCheckRequest{}
	}
	return BoughCheckRequest{Bases: []*bundle.PortableTree{c.base, c.head}, Candidate: c.candidate,
		Expected: BoughCheckTree{Commit: c.candidate.Commit(), Tree: c.candidate.Tree(), ManifestSHA256: c.candidate.Digest()},
		WallSets: [][]string{slices.Clone(c.row.Wall.Checks)}}
}

func (o *PublicBoughObservation) landTrees(ctx context.Context, row boughpublic.Live, head, candidate string) (_ *bundle.PortableTree, _ *bundle.PortableTree, _ *bundle.PortableTree, err error) {
	if !state.Hex(head, 40) || !state.Hex(candidate, 40) || head == candidate || !state.Hex(row.Event.Base, 40) {
		return nil, nil, nil, errors.New("exact distinct Bough head and candidate required")
	}
	git := filepath.Join(o.configuration.View().Roots.Repository, ".git")
	objects, err := gitobject.Open(git)
	if err != nil {
		return nil, nil, nil, err
	}
	defer func() { err = errors.Join(err, objects.Close()) }()
	commit, err := objects.Commit(ctx, candidate)
	if err != nil || len(commit.Parents) != 1 || commit.Parents[0] != head {
		return nil, nil, nil, errors.Join(errors.New("Bough candidate must have exactly the current Bough head as its sole parent"), err)
	}
	if err = publicLandAncestor(ctx, objects, row.Event.Base, head); err != nil {
		return nil, nil, nil, err
	}
	base, err := bundle.BuildPortable(ctx, git, row.Event.Base, 0)
	if err != nil {
		return nil, nil, nil, err
	}
	previous, err := bundle.BuildPortable(ctx, git, head, 0)
	if err != nil {
		return nil, nil, nil, err
	}
	next, err := bundle.BuildPortable(ctx, git, candidate, 0)
	if err != nil {
		return nil, nil, nil, err
	}
	for _, comparison := range []*bundle.PortableTree{previous, next} {
		delta, err := publicBoughChanges(base, comparison)
		if err != nil {
			return nil, nil, nil, err
		}
		if err = publicBoughOwned(row.Formation.Scope, delta); err != nil {
			return nil, nil, nil, err
		}
	}
	return base, previous, next, nil
}

func publicLandAncestor(ctx context.Context, objects *gitobject.Store, base, head string) error {
	stack, seen := []string{head}, map[string]bool{}
	for len(stack) > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		id := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if id == base {
			return nil
		}
		if seen[id] {
			continue
		}
		if len(seen) >= publicLandCommitLimit {
			return errors.New("Bough epoch ancestry exceeds commit bound")
		}
		seen[id] = true
		commit, err := objects.Commit(ctx, id)
		if err != nil {
			return err
		}
		stack = append(stack, commit.Parents...)
	}
	return errors.New("Bough head is not a proven descendant of the epoch base")
}

func (o *PublicBoughObservation) landView(ctx context.Context, snapshot boughpublic.Snapshot, row boughpublic.Live, operation, main, head string, physical bool) (publicCreateView, error) {
	d := o.configuration.View()
	var view publicCreateView
	rooms, err := o.publicRooms(ctx, operation)
	if err != nil || len(rooms) < 1 || len(rooms) > 1024 {
		return view, errors.Join(errors.New("complete bounded land workspace registry required"), err)
	}
	caller, defaultFound := false, false
	for _, room := range rooms {
		if room.Root == nil || !room.Empty || room.Conflict {
			return view, errors.New("Bough land requires every registered workspace to be empty and conflict-free; record pending work and move to an empty child before landing")
		}
		repository, err := ProjectRepository(*room.Root)
		if err != nil || repository != d.Roots.Repository {
			return view, errors.Join(errors.New("land workspace has another physical repository"), err)
		}
		caller = caller || *room.Root == o.caller
		defaultFound = defaultFound || room.Name == "default" && *room.Root == d.Roots.Repository
		if physical {
			if err := o.physicalClean(ctx, operation, room); err != nil {
				return view, errors.Join(errors.New("Bough land could not verify a clean registered workspace; pending work is preserved"), err)
			}
		}
	}
	if !caller || !defaultFound {
		return view, errors.New("registered land caller/default binding unavailable")
	}
	bookmarks, err := o.binding.Reader.BookmarkBindings(ctx, d.Roots.Repository, operation)
	if err != nil || len(bookmarks) > 4096 {
		return view, errors.Join(errors.New("complete bounded land bookmark inventory required"), err)
	}
	if err = jj.RequireSettledGitBookmarks(bookmarks); err != nil {
		return view, err
	}
	view = publicCreateView{Rooms: rooms, Bookmarks: bookmarks}
	if _, err = createViewDigest(view); err != nil {
		return view, err
	}
	known := map[string]string{d.Lines().Primary: main, row.Formation.Bookmark: head}
	for _, other := range snapshot.Generations() {
		if other.Key != row.Key {
			known[other.Formation.Bookmark] = other.Event.Head
		}
	}
	for _, bookmark := range bookmarks {
		if bookmark.Present && strings.HasPrefix(bookmark.Name, d.Lines().BoughPrefix) && (bookmark.Remote == nil || *bookmark.Remote == "git") {
			expected, ok := known[bookmark.Name]
			if !ok || bookmark.Normal == nil || *bookmark.Normal != expected {
				return view, errors.New("unindexed or uncertain protected Bough in land view")
			}
		}
	}
	for name, expected := range known {
		for _, remote := range []string{"", "git"} {
			actual, err := createTarget(bookmarks, name, remote)
			if err != nil || actual != expected {
				return view, errors.Join(errors.New("land protected bookmark association differs"), err)
			}
		}
		if physical {
			if err := o.createPhysical(ctx, name, expected); err != nil {
				return view, err
			}
		}
	}
	return view, nil
}

func (o *PublicBoughObservation) CaptureLand(ctx context.Context, snapshot boughpublic.Snapshot, row boughpublic.Live, candidate, expected string) (_ *PublicBoughLandCapture, err error) {
	ctx, err = o.Context(ctx)
	if err != nil {
		return nil, err
	}
	o.mu.RLock()
	defer o.mu.RUnlock()
	if err = o.ready(ctx); err != nil {
		return nil, err
	}
	if o.configuration.View().StonesMode() != settings.StonesOff || !state.Hex(expected, 40) || row.Event.Head != expected {
		return nil, errors.New("exact never-enrolled OFF Bough head required")
	}
	if row.Event.Phase != "complete" && !(row.Intent.Kind == "land" && (row.Event.Phase == "reserved" || row.Event.Phase == "hold")) {
		return nil, errors.New("Bough generation has an unfinished operation")
	}
	if err = publicBoughSelected(snapshot, row); err != nil {
		return nil, err
	}
	if err = o.policy(row); err != nil {
		return nil, err
	}
	root := o.configuration.View().Roots.Repository
	op, err := o.binding.Reader.CaptureOperation(ctx, root)
	if err != nil {
		return nil, err
	}
	main, err := o.paired(ctx, op, row.Formation.Primary)
	if err != nil {
		return nil, err
	}
	if err = o.createPrimary(ctx, op, main); err != nil {
		return nil, err
	}
	expression, err := publicBoughExpression(candidate)
	if err != nil {
		return nil, err
	}
	resolved, err := o.resolve(ctx, o.caller, op, expression)
	if err != nil {
		return nil, err
	}
	view, err := o.landView(ctx, snapshot, row, op, main, expected, true)
	if err != nil {
		return nil, err
	}
	if err = o.immutable(ctx, op, []string{row.Event.Base, expected, resolved}, view.Rooms); err != nil {
		return nil, err
	}
	base, head, next, err := o.landTrees(ctx, row, expected, resolved)
	if err != nil {
		return nil, err
	}
	_, anchor := snapshot.Version()
	prior, err := o.landPredecessor(ctx, snapshot, row)
	if err != nil {
		return nil, err
	}
	var foldEvidence []state.Reference
	var endpoint string
	if prior.Intent.Kind == "fold" {
		endpoint, err = o.authenticateCompletedFold(ctx, prior, &foldEvidence)
	} else {
		endpoint, err = o.authenticateLandPredecessor(ctx, prior)
	}
	if err != nil {
		return nil, err
	}
	if err = o.landContinuity(ctx, prior, endpoint, op); err != nil {
		return nil, err
	}
	capture := &PublicBoughLandCapture{owner: o, anchor: anchor, operation: op, main: main, row: row, prior: prior, endpoint: endpoint, base: base, head: head, candidate: next, view: view, foldEvidence: foldEvidence}
	if err = o.recheckLand(ctx, snapshot, row, capture); err != nil {
		return nil, err
	}
	return capture, nil
}

func (o *PublicBoughObservation) RecheckLand(ctx context.Context, snapshot boughpublic.Snapshot, row boughpublic.Live, capture *PublicBoughLandCapture) (err error) {
	ctx, err = o.Context(ctx)
	if err != nil {
		return err
	}
	o.mu.RLock()
	defer o.mu.RUnlock()
	return o.recheckLand(ctx, snapshot, row, capture)
}

// ErrLandRaced marks a recheck refusal that means only that another operation
// changed the project while this land's checks ran.
var ErrLandRaced = errors.New("another operation changed the project")

func (o *PublicBoughObservation) recheckLand(ctx context.Context, snapshot boughpublic.Snapshot, row boughpublic.Live, capture *PublicBoughLandCapture) error {
	_, anchor := snapshot.Version()
	if capture == nil || capture.owner != o || anchor == "" || anchor != capture.anchor || !reflect.DeepEqual(capture.row, row) {
		return errors.New("original land capture required")
	}
	if err := o.ready(ctx); err != nil {
		return err
	}
	fresh, fault := boughpublic.ReadSnapshot(ctx, o.roots, o.duties)
	if fault != nil {
		return fault
	}
	_, current := fresh.Version()
	if current != anchor {
		return fmt.Errorf("public generation or epoch changed during land checks: %w", ErrLandRaced)
	}
	if err := publicBoughSelected(fresh, row); err != nil {
		return err
	}
	op, err := o.binding.Reader.CaptureOperation(ctx, o.configuration.View().Roots.Repository)
	if err != nil {
		return errors.Join(errors.New("native land operation changed during checks"), err)
	}
	if op != capture.operation {
		return fmt.Errorf("native land operation changed during checks: %w", ErrLandRaced)
	}
	if err = o.createPrimary(ctx, op, capture.main); err != nil {
		return err
	}
	endpoint := capture.endpoint
	if capture.prior.Intent.Kind == "fold" {
		if len(capture.foldEvidence) != 2 {
			return landContinuityHold("PREDECESSOR_FOLD_CAPTURE_MISSING", nil)
		}
		for _, ref := range capture.foldEvidence {
			if _, err = ref.Read(boughpublic.IndexLimit); err != nil {
				return landContinuityHold("PREDECESSOR_FOLD_EVIDENCE_CHANGED", err)
			}
		}
	} else {
		endpoint, err = o.authenticateLandPredecessor(ctx, capture.prior)
	}
	if err != nil || endpoint != capture.endpoint {
		return landContinuityHold("PREDECESSOR_AUTHORIZATION_CHANGED", err)
	}
	if err = o.landContinuity(ctx, capture.prior, endpoint, op); err != nil {
		return err
	}
	view, err := o.landView(ctx, fresh, row, op, capture.main, capture.head.Commit(), true)
	if err != nil || !reflect.DeepEqual(view, capture.view) {
		return errors.Join(errors.New("complete land native view changed"), err)
	}
	base, head, candidate, err := o.landTrees(ctx, row, capture.head.Commit(), capture.candidate.Commit())
	if err != nil || base.Digest() != capture.base.Digest() || head.Digest() != capture.head.Digest() || candidate.Digest() != capture.candidate.Digest() {
		return errors.Join(errors.New("land committed input changed"), err)
	}
	final, err := o.binding.Reader.CaptureOperation(ctx, o.configuration.View().Roots.Repository)
	if err != nil || final != op {
		return errors.Join(errors.New("native land operation changed before publication"), err)
	}
	return o.ready(ctx)
}

func landPredecessorBinding(prior, row boughpublic.Live) error {
	raw, err := state.Encode(prior.Event)
	if err != nil || prior.Event.Phase != "complete" || prior.Key != row.Key || !reflect.DeepEqual(prior.Formation, row.Formation) || !reflect.DeepEqual(prior.Wall, row.Wall) || prior.Event.Base != row.Event.Base || prior.Event.Epoch != row.Intent.Epoch || prior.Event.Head != row.Intent.ExpectedBough || state.Digest(raw) != row.Intent.PreviousEvent {
		return landContinuityHold("EXACT_COMPLETED_PREDECESSOR_REQUIRED", err)
	}
	return nil
}

// The framed read only locates an intent. The shared retained reader then
// proves its actual anchored completion and exact PreviousEvent association.
func (o *PublicBoughObservation) landPredecessor(ctx context.Context, snapshot boughpublic.Snapshot, row boughpublic.Live) (boughpublic.Live, error) {
	if row.Event.Phase == "complete" {
		return row, nil
	}
	if (row.Intent.Kind != "land" && row.Intent.Kind != "retire") || !state.Hex(row.Intent.PreviousEvent, 64) {
		return boughpublic.Live{}, landContinuityHold("PREDECESSOR_REFERENCE_MISSING", nil)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_, version := snapshot.Version()
	anchorRaw, err := state.ReadPrivate(o.roots.State, "public-bough-anchor.v1.json", boughpublic.AnchorLimit)
	if err != nil {
		return boughpublic.Live{}, landContinuityHold("PREDECESSOR_ANCHOR_UNAVAILABLE", err)
	}
	var anchor boughpublic.Anchor
	if state.Decode(anchorRaw, &anchor) != nil || state.Digest(anchorRaw) != version || anchor.RepositorySHA256 != o.roots.RepositorySHA256 || anchor.History.Length > 64<<20 {
		return boughpublic.Live{}, landContinuityHold("PREDECESSOR_ANCHOR_BINDING", nil)
	}
	raw, err := state.ReadPrivate(filepath.Join(o.roots.Boughs, "public-v1"), "history", 64<<20)
	if err != nil || uint64(len(raw)) != anchor.History.Length {
		return boughpublic.Live{}, landContinuityHold("PREDECESSOR_HISTORY_UNAVAILABLE", err)
	}
	var located *boughpublic.Event
	for offset, count := uint64(0), 0; offset < uint64(len(raw)); count++ {
		if err := ctx.Err(); err != nil {
			return boughpublic.Live{}, landContinuityHold("PREDECESSOR_LOOKUP_BUDGET", err)
		}
		if count >= 65536 || uint64(len(raw))-offset < 8 {
			return boughpublic.Live{}, landContinuityHold("PREDECESSOR_FRAMING_BOUND", nil)
		}
		length := binary.BigEndian.Uint64(raw[offset : offset+8])
		if length == 0 || length > boughpublic.FormationLimit || length > uint64(len(raw))-offset-8 {
			return boughpublic.Live{}, landContinuityHold("PREDECESSOR_FRAME_INVALID", nil)
		}
		payload := raw[offset+8 : offset+8+length]
		if state.Digest(payload) == row.Intent.PreviousEvent {
			if located != nil {
				return boughpublic.Live{}, landContinuityHold("PREDECESSOR_EVENT_AMBIGUOUS", nil)
			}
			var event boughpublic.Event
			if state.Decode(payload, &event) != nil {
				return boughpublic.Live{}, landContinuityHold("PREDECESSOR_EVENT_INVALID", nil)
			}
			canonical, err := state.Encode(event)
			if err != nil || !bytes.Equal(payload, canonical) || event.Bough != row.Key || event.Phase != "complete" || !state.Hex(event.IntentSHA256, 64) {
				return boughpublic.Live{}, landContinuityHold("PREDECESSOR_EVENT_BINDING", err)
			}
			located = &event
		}
		offset += 8 + length
	}
	if located == nil {
		return boughpublic.Live{}, landContinuityHold("PREDECESSOR_EVENT_NOT_RETAINED", nil)
	}
	prior, _, fault := boughpublic.ReadRetainedOperation(ctx, o.roots, snapshot, row.Key, located.IntentSHA256)
	if fault != nil {
		return prior, landContinuityHold("PREDECESSOR_NOT_ANCHORED", fault)
	}
	if err = landPredecessorBinding(prior, row); err != nil {
		return prior, err
	}
	fresh, fault := boughpublic.ReadSnapshot(ctx, o.roots, o.duties)
	_, final := fresh.Version()
	if fault != nil || final != version {
		return prior, landContinuityHold("PREDECESSOR_CUSTODY_CHANGED", fault)
	}
	return prior, nil
}

func (o *PublicBoughObservation) historicalLandView(ctx context.Context, operation string) (publicCreateView, error) {
	var view publicCreateView
	root := o.configuration.View().Roots.Repository
	var err error
	view.Rooms, err = o.publicRooms(ctx, operation)
	if err != nil || len(view.Rooms) < 1 || len(view.Rooms) > 1024 {
		return view, errors.Join(errors.New("bounded historical registry unavailable"), err)
	}
	view.Bookmarks, err = o.binding.Reader.BookmarkBindings(ctx, root, operation)
	if err != nil || len(view.Bookmarks) > 4096 {
		return view, errors.Join(errors.New("bounded historical bookmark view unavailable"), err)
	}
	if err = jj.RequireSettledGitBookmarks(view.Bookmarks); err != nil {
		return view, err
	}
	_, err = createViewDigest(view)
	return view, err
}

func landOtherBindings(rows []jj.BookmarkBinding, name string) []jj.BookmarkBinding {
	result := make([]jj.BookmarkBinding, 0, len(rows))
	for _, row := range rows {
		if row.Name != name || row.Remote != nil && *row.Remote != "git" {
			result = append(result, row)
		}
	}
	return result
}

type landAuthorizedEndpoint struct {
	from, to, expected, head, main, tag                  string
	beforeRegistry, afterRegistry, beforeRefs, afterRefs string
}

func (o *PublicBoughObservation) authenticateLandPredecessor(ctx context.Context, prior boughpublic.Live) (string, error) {
	if prior.Intent.Kind == "fold" {
		return o.authenticateCompletedFold(ctx, prior, nil)
	}
	if prior.Intent.Kind != "create" && prior.Intent.Kind != "land" {
		return "", landContinuityHold("PREDECESSOR_NATIVE_OWNER_UNSUPPORTED", nil)
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if prior.Event.Phase != "complete" || prior.Intent.ProfileSHA256 != o.configuration.Digest() || prior.Intent.Candidate != prior.Event.Head {
		return "", landContinuityHold("PREDECESSOR_PROFILE_OR_COMPLETION_UNSUPPORTED", nil)
	}
	ref, err := state.ParseReference(prior.Intent.ProfileReference)
	if err != nil {
		return "", landContinuityHold("PREDECESSOR_PROFILE_UNAVAILABLE", err)
	}
	cfg, err := settings.Load(ref)
	if err != nil || !bytes.Equal(cfg.Bytes(), o.configuration.Bytes()) {
		return "", landContinuityHold("PREDECESSOR_PROFILE_UNAVAILABLE", err)
	}
	reader, err := land.NewPublicBoughAttachments(o.roots, o.duties)
	if err != nil {
		return "", landContinuityHold("PREDECESSOR_READER_UNAVAILABLE", err)
	}
	intentRaw, err := state.Encode(prior.Intent)
	if err != nil {
		return "", err
	}
	sha := state.Digest(intentRaw)
	raw, err := reader.Read(ctx, prior.Key, sha, "complete", "native")
	if err != nil {
		return "", landContinuityHold("PREDECESSOR_NATIVE_EVIDENCE_MISSING", err)
	}
	var endpoint landAuthorizedEndpoint
	switch prior.Intent.Kind {
	case "create":
		p, err := DecodePublicBoughCreateProof(raw)
		if err != nil || p.Roots != o.roots || p.ProfileSHA256 != prior.Intent.ProfileSHA256 || p.ProfileReference != prior.Intent.ProfileReference || p.Bough != prior.Key || p.IntentSHA256 != sha || p.BeforeOperation != prior.Intent.Observation || p.Head != prior.Event.Head || p.Bookmark != prior.Formation.Bookmark || p.Primary != prior.Formation.Primary || prior.Event.Epoch != 0 || prior.Event.Base != prior.Formation.BaseCommit || prior.Intent.ExpectedMain != prior.Event.Base {
			return "", landContinuityHold("PREDECESSOR_CREATE_BINDING", err)
		}
		endpoint = landAuthorizedEndpoint{p.BeforeOperation, p.AfterOperation, "", p.Head, prior.Intent.ExpectedMain, "kuku-create-" + sha + "@kuku-native", p.BeforeRegistrySHA256, p.AfterRegistrySHA256, p.BeforeProtectedSHA256, p.AfterProtectedSHA256}
	case "land":
		p, err := DecodePublicBoughLandProof(raw)
		if err != nil || p.Roots != o.roots || p.ProfileSHA256 != prior.Intent.ProfileSHA256 || p.ProfileReference != prior.Intent.ProfileReference || p.Bough != prior.Key || p.IntentSHA256 != sha || p.BeforeOperation != prior.Intent.Observation || p.Candidate != prior.Event.Head || p.Expected != prior.Intent.ExpectedBough || p.Bookmark != prior.Formation.Bookmark || p.Primary != prior.Formation.Primary || prior.Intent.Epoch != prior.Event.Epoch {
			return "", landContinuityHold("PREDECESSOR_LAND_BINDING", err)
		}
		qualification, err := o.landQualification(ctx, prior)
		if err != nil || state.Digest(qualification) != p.QualificationSHA256 {
			return "", landContinuityHold("PREDECESSOR_QUALIFICATION_UNAVAILABLE", err)
		}
		endpoint = landAuthorizedEndpoint{p.BeforeOperation, p.AfterOperation, p.Expected, p.Candidate, p.Main, "kuku-land-" + sha + "@kuku-native", p.BeforeRegistrySHA256, p.AfterRegistrySHA256, p.BeforeProtectedSHA256, p.AfterProtectedSHA256}
	default:
		return "", landContinuityHold("PREDECESSOR_NATIVE_OWNER_UNSUPPORTED", nil)
	}
	before, err := o.historicalLandView(ctx, endpoint.from)
	if err != nil {
		return "", landContinuityHold("PREDECESSOR_BEFORE_VIEW_UNAVAILABLE", err)
	}
	after, err := o.historicalLandView(ctx, endpoint.to)
	if err != nil {
		return "", landContinuityHold("PREDECESSOR_AFTER_VIEW_UNAVAILABLE", err)
	}
	for _, item := range []struct {
		value  any
		digest string
	}{{before.Rooms, endpoint.beforeRegistry}, {after.Rooms, endpoint.afterRegistry}, {before.Bookmarks, endpoint.beforeRefs}, {after.Bookmarks, endpoint.afterRefs}} {
		digest, err := createViewDigest(item.value)
		if err != nil || digest != item.digest {
			return "", landContinuityHold("PREDECESSOR_NATIVE_VIEW_DIGEST", err)
		}
	}
	if !reflect.DeepEqual(before.Rooms, after.Rooms) {
		return "", landContinuityHold("PREDECESSOR_CHANGED_WORKSPACES", nil)
	}
	if prior.Intent.Kind == "create" {
		if !reflect.DeepEqual(landOtherBindings(before.Bookmarks, prior.Formation.Bookmark), landOtherBindings(after.Bookmarks, prior.Formation.Bookmark)) {
			return "", landContinuityHold("PREDECESSOR_CHANGED_OTHER_BOOKMARK", nil)
		}
	} else if !reflect.DeepEqual(landUnmovedBindings(before.Bookmarks, prior.Formation.Bookmark), landUnmovedBindings(after.Bookmarks, prior.Formation.Bookmark)) {
		return "", landContinuityHold("PREDECESSOR_CHANGED_OTHER_BOOKMARK", nil)
	}
	for _, remote := range []string{"", "git"} {
		old, e1 := createTarget(before.Bookmarks, prior.Formation.Bookmark, remote)
		next, e2 := createTarget(after.Bookmarks, prior.Formation.Bookmark, remote)
		m1, e3 := createTarget(before.Bookmarks, prior.Formation.Primary, remote)
		m2, e4 := createTarget(after.Bookmarks, prior.Formation.Primary, remote)
		if e1 != nil || e2 != nil || e3 != nil || e4 != nil || old != endpoint.expected || next != endpoint.head || m1 != endpoint.main || m2 != endpoint.main {
			return "", landContinuityHold("PREDECESSOR_NATIVE_ENDPOINTS", errors.Join(e1, e2, e3, e4))
		}
	}
	graph, err := o.landOperations(ctx, endpoint.from, endpoint.to)
	if err != nil {
		return "", landContinuityHold("PREDECESSOR_NATIVE_DAG_UNAVAILABLE", err)
	}
	states, active := map[string]int{endpoint.from: 0}, map[string]bool{}
	effect := ""
	var visit func(string) (int, error)
	visit = func(id string) (int, error) {
		if value, ok := states[id]; ok {
			return value, nil
		}
		operation, ok := graph[id]
		if !ok || active[id] || len(operation.Parents) == 0 {
			return 0, landContinuityHold("PREDECESSOR_DAG_FORK_OR_CYCLE", nil)
		}
		active[id] = true
		parentState := -1
		for _, parent := range operation.Parents {
			value, err := visit(parent)
			if err != nil {
				return 0, err
			}
			if parentState < 0 {
				parentState = value
			} else if parentState != value {
				return 0, landContinuityHold("PREDECESSOR_DAG_MERGED_STAGES", nil)
			}
		}
		view, err := o.historicalLandView(ctx, id)
		if err != nil {
			return 0, err
		}
		stage := 0
		if !reflect.DeepEqual(view, before) {
			if !reflect.DeepEqual(view, after) {
				return 0, landContinuityHold("PREDECESSOR_DAG_THIRD_VIEW", nil)
			}
			stage = 1
		}
		if stage < parentState {
			return 0, landContinuityHold("PREDECESSOR_DAG_ABA", nil)
		}
		if stage > parentState {
			if effect != "" || len(operation.Parents) != 1 || operation.User != endpoint.tag {
				return 0, landContinuityHold("PREDECESSOR_DAG_EFFECT_TAG", nil)
			}
			effect = id
		} else if operation.User == endpoint.tag {
			return 0, landContinuityHold("PREDECESSOR_DAG_REPEATED_TAG", nil)
		}
		active[id] = false
		states[id] = stage
		return stage, nil
	}
	stage, err := visit(endpoint.to)
	if err != nil || stage != 1 || effect != endpoint.to || len(states) != len(graph) {
		return "", landContinuityHold("PREDECESSOR_AUTHORIZED_EFFECT_UNPROVEN", err)
	}
	return endpoint.to, nil
}

// A fold's completed head is its successor, not the original Bough tip.
// Both native effects must be re-proven by their original owners; a public
// complete event or equal trees alone is not authorization for continued LAND.
func (o *PublicBoughObservation) authenticateCompletedFold(ctx context.Context, prior boughpublic.Live, evidence *[]state.Reference) (_ string, err error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	i := prior.Intent
	if i.Kind != "fold" || prior.Event.Phase != "complete" || i.ProfileSHA256 != o.configuration.Digest() || prior.Event.Head != i.Candidate || prior.Event.Base != i.Candidate || prior.Event.Epoch != i.Epoch+1 || i.Epoch == ^uint64(0) {
		return "", landContinuityHold("PREDECESSOR_FOLD_COMPLETION_BINDING", nil)
	}
	ref, err := state.ParseReference(i.ProfileReference)
	if err != nil {
		return "", landContinuityHold("PREDECESSOR_PROFILE_UNAVAILABLE", err)
	}
	cfg, err := settings.Load(ref)
	if err != nil || !bytes.Equal(cfg.Bytes(), o.configuration.Bytes()) {
		return "", landContinuityHold("PREDECESSOR_PROFILE_UNAVAILABLE", err)
	}
	attachments, err := land.NewPublicBoughAttachments(o.roots, o.duties)
	if err != nil {
		return "", err
	}
	raw, err := state.Encode(i)
	if err != nil {
		return "", err
	}
	sha := state.Digest(raw)
	native, err := attachments.NativeRequest(ctx, prior.Key, sha, "primary")
	if err != nil {
		return "", landContinuityHold("PREDECESSOR_FOLD_PRIMARY_REQUEST", err)
	}
	observer, err := o.nativeObserver(ctx, prior)
	if err != nil {
		return "", err
	}
	d := o.configuration.View()
	observer.Reader, err = land.NewPublicBoughReadPort(o.binding.Reader, &foldContinuityReader{life: o.native, repository: d.Roots.Repository})
	if err != nil {
		return "", err
	}
	store, err := receipt.OpenExistingStore(d.Roots.Receipts)
	if err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, store.Close()) }()
	policy := receipt.ValidationPolicy{ReceiptRoot: d.Roots.Receipts, RepositoryRoot: d.Roots.Repository, PrimaryReference: d.Lines().Primary, HistoricalMain: d.HistoricalMain}
	backend, err := land.NewPublicBoughBackend(ctx, observer, store, policy, attachments)
	if err != nil {
		return "", err
	}
	id := receipt.NativeTransactionID(sha, "primary")
	release, err := store.Acquire(ctx)
	if err != nil {
		return "", err
	}
	intent, err := store.ReadRecord(id + ".intent.json")
	err = errors.Join(err, release())
	if err != nil {
		return "", landContinuityHold("PREDECESSOR_FOLD_PRIMARY_INTENT", err)
	}
	tx := land.Transaction{Backend: backend, Store: store, Policy: policy, Mode: land.PreserveWorkspacesMode}
	proof, err := tx.VerifyRetainedNonProjecting(ctx, native, state.Reference{Path: filepath.Join(store.Root(), id+".intent.json"), SHA256: state.Digest(intent)})
	if err != nil || proof.State != receipt.NonProjectingApplied || proof.TerminalState != receipt.NonProjectingApplied {
		return "", landContinuityHold("PREDECESSOR_FOLD_PRIMARY_UNPROVEN", err)
	}
	request, err := attachments.SuccessorRequest(ctx, prior.Key, sha)
	if err != nil {
		return "", landContinuityHold("PREDECESSOR_FOLD_SUCCESSOR_REQUEST", err)
	}
	retained, err := attachments.SuccessorProof(ctx, prior.Key, sha)
	if err != nil {
		return "", landContinuityHold("PREDECESSOR_FOLD_SUCCESSOR_PROOF", err)
	}
	actual, err := backend.VerifySuccessor(ctx, request, retained)
	if err != nil || !bytes.Equal(actual, retained) {
		return "", landContinuityHold("PREDECESSOR_FOLD_SUCCESSOR_UNPROVEN", err)
	}
	successor, err := receipt.DecodeFoldSuccessorProof(actual)
	if err != nil {
		return "", err
	}
	if evidence != nil {
		*evidence = []state.Reference{proof.Intent, proof.Terminal}
	}
	return successor.To, nil
}

func (o *PublicBoughObservation) landContinuity(ctx context.Context, prior boughpublic.Live, endpoint, capture string) error {
	steps, err := o.binding.Reader.ProtectedTransitions(ctx, o.configuration.View().Roots.Repository, endpoint, capture, prior.Formation.Bookmark)
	if err != nil || len(steps) != 0 {
		return landContinuityHold("BOUGH_CHANGED_SINCE_AUTHORIZED_EFFECT", err)
	}
	return nil
}

func (o *PublicBoughObservation) landOriginal(ctx context.Context, row boughpublic.Live) (boughpublic.Snapshot, error) {
	if err := o.ready(ctx); err != nil {
		return boughpublic.Snapshot{}, err
	}
	if o.configuration.View().StonesMode() != settings.StonesOff || row.Intent.Kind != "land" || row.Intent.Bough != row.Key || row.Intent.ProfileSHA256 != o.configuration.Digest() || row.Intent.ExpectedMain != "" || row.Intent.Epoch != row.Event.Epoch {
		return boughpublic.Snapshot{}, errors.New("exact original never-enrolled OFF land required")
	}
	ref, err := state.ParseReference(row.Intent.ProfileReference)
	if err != nil || ref.SHA256 != o.configuration.Digest() {
		return boughpublic.Snapshot{}, errors.New("original land profile reference differs")
	}
	retained, err := settings.Load(ref)
	if err != nil || !bytes.Equal(retained.Bytes(), o.configuration.Bytes()) {
		return boughpublic.Snapshot{}, errors.Join(errors.New("retained land profile changed"), err)
	}
	if err = o.policy(row); err != nil {
		return boughpublic.Snapshot{}, err
	}
	snapshot, fault := boughpublic.ReadSnapshot(ctx, o.roots, o.duties)
	if fault != nil {
		return snapshot, fault
	}
	return snapshot, publicBoughSelected(snapshot, row)
}

func landCheckRequest(base, head, candidate *bundle.PortableTree, row boughpublic.Live) BoughCheckRequest {
	return BoughCheckRequest{Bases: []*bundle.PortableTree{base, head}, Candidate: candidate,
		Expected: BoughCheckTree{Commit: candidate.Commit(), Tree: candidate.Tree(), ManifestSHA256: candidate.Digest()}, WallSets: [][]string{row.Wall.Checks}}
}

// LandQualification returns the original retained initialized qualification,
// never a reconstructed or rerun replacement for an initiated operation.
func (o *PublicBoughObservation) LandQualification(ctx context.Context, row boughpublic.Live) (_ []byte, err error) {
	ctx, err = o.Context(ctx)
	if err != nil {
		return nil, err
	}
	o.mu.RLock()
	defer o.mu.RUnlock()
	if _, err = o.landOriginal(ctx, row); err != nil {
		return nil, err
	}
	return o.landQualification(ctx, row)
}

func (o *PublicBoughObservation) landQualification(ctx context.Context, row boughpublic.Live) ([]byte, error) {
	reader, err := land.NewPublicBoughAttachments(o.roots, o.duties)
	if err != nil {
		return nil, err
	}
	intent, err := state.Encode(row.Intent)
	if err != nil {
		return nil, err
	}
	raw, err := reader.Read(ctx, row.Key, state.Digest(intent), "initiated", "qualification")
	if err != nil {
		return nil, err
	}
	var run BoughCheckRun
	if err = state.Decode(raw, &run); err != nil {
		return nil, err
	}
	canonical, err := state.Encode(run)
	if err != nil || len(raw) > boughpublic.RecordLimit || !bytes.Equal(raw, canonical) {
		return nil, errors.New("original land qualification is not exact canonical bounded evidence")
	}
	base, head, candidate, err := o.landTrees(ctx, row, row.Intent.ExpectedBough, row.Intent.Candidate)
	if err != nil || candidate.Tree() != row.Intent.CheckedTree {
		return nil, errors.Join(errors.New("original checked land inputs differ"), err)
	}
	if err = ValidatePublicBoughChecks(ctx, o.configuration, landCheckRequest(base, head, candidate, row), run); err != nil {
		return nil, err
	}
	return raw, nil
}

type PublicBoughLandProof struct {
	Schema                string                 `json:"schema"`
	Roots                 boughpublic.Roots      `json:"roots"`
	ProfileSHA256         string                 `json:"profile_sha256"`
	ProfileReference      string                 `json:"profile_reference"`
	Bough                 boughpublic.Generation `json:"bough"`
	IntentSHA256          string                 `json:"intent_sha256"`
	QualificationSHA256   string                 `json:"qualification_sha256"`
	BeforeOperation       string                 `json:"before_operation"`
	AfterOperation        string                 `json:"after_operation"`
	Primary               string                 `json:"primary"`
	Main                  string                 `json:"main"`
	Bookmark              string                 `json:"bookmark"`
	Expected              string                 `json:"expected"`
	Candidate             string                 `json:"candidate"`
	BeforeRegistrySHA256  string                 `json:"before_registry_sha256"`
	AfterRegistrySHA256   string                 `json:"after_registry_sha256"`
	BeforeProtectedSHA256 string                 `json:"before_protected_sha256"`
	AfterProtectedSHA256  string                 `json:"after_protected_sha256"`
}

func DecodePublicBoughLandProof(raw []byte) (PublicBoughLandProof, error) {
	var proof PublicBoughLandProof
	if len(raw) == 0 || len(raw) > boughpublic.RecordLimit || state.Decode(raw, &proof) != nil {
		return proof, errors.New("invalid bounded native land evidence")
	}
	canonical, err := state.Encode(proof)
	if err != nil || !bytes.Equal(raw, canonical) || proof.Schema != "kukunochi.bough-native-land.v1" || !state.Hex(proof.Bough.FormationSHA256, 64) || proof.Bough.BoughID != proof.Bough.FormationSHA256[:32] || !state.Hex(proof.BeforeOperation, 128) || !state.Hex(proof.AfterOperation, 128) || proof.BeforeOperation == proof.AfterOperation || !state.Hex(proof.Main, 40) || !state.Hex(proof.Expected, 40) || !state.Hex(proof.Candidate, 40) || proof.Expected == proof.Candidate || proof.BeforeRegistrySHA256 != proof.AfterRegistrySHA256 {
		return proof, errors.New("malformed native land evidence binding")
	}
	for _, digest := range []string{proof.Roots.RepositorySHA256, proof.ProfileSHA256, proof.IntentSHA256, proof.QualificationSHA256, proof.BeforeRegistrySHA256, proof.AfterRegistrySHA256, proof.BeforeProtectedSHA256, proof.AfterProtectedSHA256} {
		if !state.Hex(digest, 64) {
			return proof, errors.New("malformed native land digest")
		}
	}
	ref, err := state.ParseReference(proof.ProfileReference)
	if err != nil || ref.SHA256 != proof.ProfileSHA256 {
		return proof, errors.New("malformed native land profile")
	}
	return proof, nil
}

// PublicBoughLandPreparation is a one-use source-owned admission made before
// initiation. It owns no new store or file; the caller retains the acquisition.
type PublicBoughLandPreparation struct {
	mu                  sync.Mutex
	owner               *PublicBoughObservation
	store               *receipt.Store
	file                *os.File
	intent              boughpublic.Intent
	base                string
	qualificationSHA256 string
	used                bool
}

func (o *PublicBoughObservation) PreparePublicBoughLand(ctx context.Context, row boughpublic.Live, store *receipt.Store, run BoughCheckRun, qualification []byte, capture *PublicBoughLandCapture) (_ *PublicBoughLandPreparation, err error) {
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
	snapshot, err := o.landOriginal(ctx, row)
	if err != nil || row.Event.Phase != "reserved" && row.Event.Phase != "hold" {
		return nil, errors.Join(errors.New("exact reserved native land required before initiation"), err)
	}
	if capture == nil || capture.owner != o || capture.operation != row.Intent.Observation || capture.candidate == nil || capture.candidate.Commit() != row.Intent.Candidate {
		return nil, landContinuityHold("ORIGINAL_PREDECESSOR_CAPTURE_REQUIRED", nil)
	}
	if err = landPredecessorBinding(capture.prior, row); err != nil {
		return nil, err
	}
	intentRaw, err := state.Encode(row.Intent)
	if err != nil {
		return nil, err
	}
	_, substantive, fault := boughpublic.ReadRetainedOperation(ctx, o.roots, snapshot, row.Key, state.Digest(intentRaw))
	if fault != nil || substantive.Phase != "reserved" {
		return nil, landContinuityHold("RESERVED_ORIGINAL_REQUIRED_BEFORE_INITIATION", fault)
	}
	rawRun, err := state.Encode(run)
	if err != nil || len(rawRun) > boughpublic.RecordLimit || !bytes.Equal(rawRun, qualification) {
		return nil, errors.New("native land did not receive its exact bounded source-run qualification")
	}
	base, head, candidate, err := o.landTrees(ctx, row, row.Intent.ExpectedBough, row.Intent.Candidate)
	if err != nil || candidate.Tree() != row.Intent.CheckedTree {
		return nil, errors.Join(errors.New("prepared checked land inputs differ"), err)
	}
	if err = ValidatePublicBoughChecks(ctx, o.configuration, landCheckRequest(base, head, candidate, row), run); err != nil {
		return nil, err
	}
	root := o.configuration.View().Roots.Repository
	op, err := o.binding.Reader.CaptureOperation(ctx, root)
	if err != nil || op != row.Intent.Observation {
		return nil, errors.Join(errors.New("native land origin changed before effect"), err)
	}
	main, err := o.paired(ctx, op, row.Formation.Primary)
	if err != nil {
		return nil, err
	}
	if err = o.createPrimary(ctx, op, main); err != nil {
		return nil, err
	}
	if err = o.landContinuity(ctx, capture.prior, capture.endpoint, op); err != nil {
		return nil, err
	}
	view, err := o.landView(ctx, snapshot, row, op, main, row.Intent.ExpectedBough, true)
	if err != nil {
		return nil, err
	}
	if err = o.immutable(ctx, op, []string{row.Event.Base, row.Intent.ExpectedBough, row.Intent.Candidate}, view.Rooms); err != nil {
		return nil, err
	}
	file, err := store.HeldFile()
	if err != nil {
		return nil, err
	}
	if o.native == nil {
		return nil, ErrPublicBoughObservation
	}
	if err = o.native.VerifyInheritedFile(mutation, file); err != nil {
		return nil, err
	}
	registry, err := createViewDigest(view.Rooms)
	if err != nil {
		return nil, err
	}
	bookmarks, err := createViewDigest(view.Bookmarks)
	if err != nil {
		return nil, err
	}

	prospectiveOperation := strings.Repeat("f", 128)
	if prospectiveOperation == row.Intent.Observation {
		prospectiveOperation = strings.Repeat("e", 128)
	}
	if _, err = o.encodeLandProof(row, state.Digest(qualification), main, prospectiveOperation, registry, bookmarks, strings.Repeat("0", 64)); err != nil {
		return nil, err
	}
	final, err := o.binding.Reader.CaptureOperation(ctx, root)
	if err != nil || final != op {
		return nil, errors.Join(errors.New("land frame changed before initiation preparation"), err)
	}
	return &PublicBoughLandPreparation{owner: o, store: store, file: file, intent: row.Intent, base: row.Event.Base, qualificationSHA256: state.Digest(qualification)}, nil
}

// MovePreparedPublicBough is called only once after durable initiation. It
// repeats no heavyweight admission which could strand a still-unlaunched frame.
// OS/capability failure after initiation is uncertain and never replayable.
func (o *PublicBoughObservation) MovePreparedPublicBough(ctx context.Context, prepared *PublicBoughLandPreparation, row boughpublic.Live, store *receipt.Store) (_ []byte, err error) {
	if o == nil || prepared == nil {
		return nil, ErrPublicBoughObservation
	}
	if ctx == nil {
		return nil, errors.Join(ErrPublicBoughObservation, errors.New("live current land request context required"))
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	mutation, err := o.MutationContext(ctx, store)
	if err != nil {
		return nil, err
	}
	prepared.mu.Lock()
	if prepared.used || prepared.owner != o || prepared.store != store || prepared.intent != row.Intent || prepared.base != row.Event.Base || row.Event.Phase != "initiated" || row.Event.Epoch != row.Intent.Epoch {
		prepared.mu.Unlock()
		return nil, errors.New("exact unused pre-initiation land admission required")
	}
	found := false
	for _, proof := range row.Event.Proofs {
		if proof.Kind == "qualification" {
			found = proof.Span.SHA256 == prepared.qualificationSHA256
		}
	}
	if !found {
		prepared.mu.Unlock()
		return nil, errors.New("initiated land did not retain its exact admitted qualification")
	}
	prepared.used = true
	prepared.mu.Unlock()
	o.mu.RLock()
	defer o.mu.RUnlock()
	if o.native == nil {
		return nil, ErrPublicBoughObservation
	}
	if err = o.native.VerifyInheritedFile(mutation, prepared.file); err != nil {
		return nil, err
	}

	snapshot, fault := boughpublic.ReadSnapshot(ctx, o.roots, o.duties)
	if fault != nil {
		return nil, fault
	}
	if err = publicBoughSelected(snapshot, row); err != nil {
		return nil, err
	}
	intent, err := state.Encode(row.Intent)
	if err != nil {
		return nil, err
	}
	sha := state.Digest(intent)
	root := o.configuration.View().Roots.Repository
	mutator := refcas.Mutator{Executable: o.binding.Reader.Executable, Env: slices.Clone(o.binding.Reader.Env), Dir: root, ExtraFiles: []*os.File{prepared.file}}
	_, err = mutator.Run(mutation, root, "--ignore-working-copy", "--config", `revset-aliases."immutable_heads()"="none()"`, "--config", "operation.username=kuku-land-"+sha, "--config", "operation.hostname=kuku-native", "bookmark", "move", row.Formation.Bookmark, "--from", "commit_id("+row.Intent.ExpectedBough+")", "--to", "commit_id("+row.Intent.Candidate+")")
	if err != nil {
		return nil, err
	}
	if err = store.Recheck(); err != nil {
		return nil, err
	}
	read, err := o.native.Context(ctx)
	if err != nil {
		return nil, err
	}
	return o.recoverPublicBoughLand(read, row)
}

func (o *PublicBoughObservation) RecoverPublicBoughLand(ctx context.Context, row boughpublic.Live) (_ []byte, err error) {
	ctx, err = o.Context(ctx)
	if err != nil {
		return nil, err
	}
	o.mu.RLock()
	defer o.mu.RUnlock()
	return o.recoverPublicBoughLand(ctx, row)
}

func (o *PublicBoughObservation) VerifyPublicBoughLand(ctx context.Context, row boughpublic.Live, raw []byte) error {
	if _, err := DecodePublicBoughLandProof(raw); err != nil {
		return err
	}
	actual, err := o.RecoverPublicBoughLand(ctx, row)
	if err != nil || !bytes.Equal(actual, raw) {
		return errors.Join(errors.New("native land evidence differs from actual retained chronology"), err)
	}
	return nil
}

func (o *PublicBoughObservation) landOperations(ctx context.Context, before, after string) (map[string]publicCreateOperation, error) {
	if !state.Hex(before, 128) || !state.Hex(after, 128) || before == after {
		return nil, errors.New("no native land operation interval; initiation may not be replayed")
	}
	raw, diagnostics, err := o.binding.Reader.QueryWithDiagnostics(ctx, o.configuration.View().Roots.Repository, after, "op", "log", "--no-graph", "-n", strconv.Itoa(publicLandOperationLimit+1), "-T", publicCreateOperationsTemplate)
	if err != nil || len(diagnostics) != 0 || len(raw) == 0 || len(raw) > publicCreateViewLimit || raw[len(raw)-1] != '\n' {
		return nil, errors.Join(errors.New("complete bounded native land DAG required"), err)
	}
	lines := bytes.Split(raw[:len(raw)-1], []byte{'\n'})
	if len(lines) > publicLandOperationLimit+1 {
		return nil, errors.New("land operation DAG exceeds bound")
	}
	const current, shared = uint8(2), uint8(3)
	frontier := map[string]uint8{after: current}
	seen := map[string]bool{}
	graph := map[string]publicCreateOperation{}
	found, unshared := false, 1
	for index, line := range lines {
		var row publicCreateOperation
		if state.Decode(line, &row) != nil || !state.Hex(row.ID, 128) || row.Parents == nil || len(row.Parents) > 64 || seen[row.ID] || index == 0 && row.ID != after || len(row.Parents) == 0 && row.ID != strings.Repeat("0", 128) {
			return nil, errors.New("malformed land operation DAG")
		}
		seen[row.ID] = true
		parents := map[string]bool{}
		for _, parent := range row.Parents {
			if !state.Hex(parent, 128) || seen[parent] || parents[parent] {
				return nil, errors.New("invalid land operation DAG parent")
			}
			parents[parent] = true
		}
		color := frontier[row.ID]
		if color == 0 {
			return nil, errors.New("unrelated land operation DAG row")
		}
		delete(frontier, row.ID)
		if color == current {
			unshared--
		}
		if row.ID == before {
			color, found = shared, true
			graph[before] = publicCreateOperation{ID: before}
		} else if color == current {
			graph[row.ID] = row
		}
		for _, parent := range row.Parents {
			prior := frontier[parent]
			frontier[parent] |= color
			if prior == 0 && frontier[parent] == current {
				unshared++
			} else if prior == current && frontier[parent] == shared {
				unshared--
			}
		}
		if found && unshared == 0 {
			if len(graph) > publicLandOperationLimit {
				return nil, errors.New("land DAG count exceeds bound")
			}
			return graph, nil
		}
	}
	return nil, errors.New("land DAG is missing, incomparable or beyond bounded history")
}

// Only the selected local/Git target fields may change. Preserve every other
// row and all metadata, including non-Git remotes sharing the selected name.
func landUnmovedBindings(rows []jj.BookmarkBinding, name string) []jj.BookmarkBinding {
	result := make([]jj.BookmarkBinding, len(rows))
	for index, row := range rows {
		if row.Name == name && (row.Remote == nil || *row.Remote == "git") {
			neutral := strings.Repeat("0", 40)
			row.Normal = &neutral
			row.Added = []string{neutral}
		}
		result[index] = row
	}
	return result
}

func (o *PublicBoughObservation) encodeLandProof(row boughpublic.Live, qualification, main, operation, registry, before, after string) ([]byte, error) {
	intent, err := state.Encode(row.Intent)
	if err != nil {
		return nil, err
	}
	proof := PublicBoughLandProof{Schema: "kukunochi.bough-native-land.v1", Roots: o.roots, ProfileSHA256: o.configuration.Digest(), ProfileReference: row.Intent.ProfileReference, Bough: row.Key, IntentSHA256: state.Digest(intent), QualificationSHA256: qualification, BeforeOperation: row.Intent.Observation, AfterOperation: operation, Primary: row.Formation.Primary, Main: main, Bookmark: row.Formation.Bookmark, Expected: row.Intent.ExpectedBough, Candidate: row.Intent.Candidate, BeforeRegistrySHA256: registry, AfterRegistrySHA256: registry, BeforeProtectedSHA256: before, AfterProtectedSHA256: after}
	raw, err := state.Encode(proof)
	if err != nil {
		return nil, err
	}
	if _, err = DecodePublicBoughLandProof(raw); err != nil {
		return nil, err
	}
	return raw, nil
}

func (o *PublicBoughObservation) recoverPublicBoughLand(ctx context.Context, row boughpublic.Live) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	snapshot, err := o.landOriginal(ctx, row)
	if err != nil {
		return nil, err
	}
	qualification, err := o.landQualification(ctx, row)
	if err != nil {
		return nil, err
	}
	root := o.configuration.View().Roots.Repository
	after, err := o.binding.Reader.CaptureOperation(ctx, root)
	if err != nil {
		return nil, err
	}
	graph, err := o.landOperations(ctx, row.Intent.Observation, after)
	if err != nil {
		return nil, err
	}
	main, err := o.paired(ctx, row.Intent.Observation, row.Formation.Primary)
	if err != nil {
		return nil, err
	}
	if err = o.createPrimary(ctx, after, main); err != nil {
		return nil, err
	}
	before, err := o.landView(ctx, snapshot, row, row.Intent.Observation, main, row.Intent.ExpectedBough, false)
	if err != nil {
		return nil, err
	}
	intent, err := state.Encode(row.Intent)
	if err != nil {
		return nil, err
	}
	sha := state.Digest(intent)
	wantUser := "kuku-land-" + sha + "@kuku-native"
	states, active := map[string]int{row.Intent.Observation: 0}, map[string]bool{}
	createdAt := ""
	var movedView publicCreateView
	var visit func(string) (int, error)
	visit = func(id string) (int, error) {
		if value, ok := states[id]; ok {
			return value, nil
		}
		operation, ok := graph[id]
		if !ok || active[id] || len(operation.Parents) == 0 {
			return 0, errors.New("land DAG has a pre-capture fork, missing parent or cycle")
		}
		active[id] = true
		parentState := -1
		for _, parent := range operation.Parents {
			value, err := visit(parent)
			if err != nil {
				return 0, err
			}
			if parentState < 0 {
				parentState = value
			} else if parentState != value {
				return 0, errors.New("land DAG merges unlike protected stages")
			}
		}
		view, oldErr := o.landView(ctx, snapshot, row, id, main, row.Intent.ExpectedBough, false)
		stateNow := 0
		if oldErr != nil {
			view, err = o.landView(ctx, snapshot, row, id, main, row.Intent.Candidate, false)
			if err != nil {
				return 0, errors.Join(errors.New("land DAG contains a third protected target"), err)
			}
			stateNow = 1
		}
		if !reflect.DeepEqual(view.Rooms, before.Rooms) || !reflect.DeepEqual(landUnmovedBindings(view.Bookmarks, row.Formation.Bookmark), landUnmovedBindings(before.Bookmarks, row.Formation.Bookmark)) {
			return 0, errors.New("land DAG changed a workspace or another bookmark")
		}
		if stateNow < parentState {
			return 0, errors.New("land DAG contains protected ABA")
		}
		if stateNow > parentState {
			if len(operation.Parents) != 1 || createdAt != "" || operation.User != wantUser {
				return 0, errors.New("land does not have exactly one original tagged conditional effect")
			}
			createdAt, movedView = id, view
		} else if operation.User == wantUser {
			return 0, errors.New("land DAG contains another tagged initiation")
		}
		active[id] = false
		states[id] = stateNow
		return stateNow, nil
	}
	stage, err := visit(after)
	if err != nil || stage != 1 || createdAt == "" {
		return nil, errors.Join(errors.New("original native land is unproven; no replay permitted"), err)
	}
	if len(states) != len(graph) {
		return nil, errors.New("land DAG did not account for every retained new operation")
	}
	finalView, err := o.landView(ctx, snapshot, row, after, main, row.Intent.Candidate, true)
	if err != nil || !reflect.DeepEqual(finalView, movedView) {
		return nil, errors.Join(errors.New("current native land view differs"), err)
	}
	registry, err := createViewDigest(before.Rooms)
	if err != nil {
		return nil, err
	}
	beforeRefs, err := createViewDigest(before.Bookmarks)
	if err != nil {
		return nil, err
	}
	afterRefs, err := createViewDigest(movedView.Bookmarks)
	if err != nil {
		return nil, err
	}
	raw, err := o.encodeLandProof(row, state.Digest(qualification), main, createdAt, registry, beforeRefs, afterRefs)
	if err != nil {
		return nil, err
	}
	if err = o.nativeSnapshot(ctx, row); err != nil {
		return nil, err
	}
	if err = o.ready(ctx); err != nil {
		return nil, err
	}
	final, err := o.binding.Reader.CaptureOperation(ctx, root)
	if err != nil || final != after {
		return nil, errors.Join(errors.New("native land operation changed during proof verification"), err)
	}
	return raw, nil
}
