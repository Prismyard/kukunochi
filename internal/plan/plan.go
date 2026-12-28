// Package plan holds immutable, canonical landing intent. A plan digest is an
// acknowledgement of its exact rows, not a qualification, receipt or authority.
package plan

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/jj"
	"github.com/prismyard/kukunochi/internal/land"
)

const Schema = "bifrost.guard-land-plan.v1"
const MaxBytes = 1 << 20

var (
	ErrPlan      = errors.New("landing plan refused")
	ErrDigest    = errors.New("landing plan digest mismatch")
	ErrCanonical = errors.New("landing plan is not canonical")
)

type Expected struct {
	Trunk   string `json:"trunk"`
	Git     string `json:"git"`
	Default string `json:"default"`
}

type HashRow struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type Predecessor struct {
	QualificationSHA256 string `json:"qualification_sha256"`
	PlanSHA256          string `json:"plan_sha256"`
	Carrier             string `json:"carrier"`
	Base                string `json:"base"`
}

// PendingPredecessor links a speculatively stacked train to a predecessor whose
// qualification digest does not yet exist while that predecessor is QUALIFYING.
// Fold-time RebindQueued resolves RowID to its LANDED queue row and verifies
// the predecessor's qualification record and receipt-bound annex.
//
// Rollback contract: this field is omitted (omitempty) when QualificationConcurrency <= 1.
// Older guards' strict plan.Decode (DisallowUnknownFields) rejects plans carrying
// pending_predecessor, so rolling back below this guard version after enabling
// QualificationConcurrency > 1 requires draining all in-flight
// QUALIFYING/QUALIFIED stacked trains to terminal states first.
type PendingPredecessor struct {
	RowID      string `json:"row_id"`
	PlanSHA256 string `json:"plan_sha256"`
	Carrier    string `json:"carrier"`
	Base       string `json:"base"`
}

type TrainBinding struct {
	Composition  jj.TrainComposition `json:"composition"`
	PhysicalBase string              `json:"physical_base"`
}

// View is a detached, machine-readable snapshot. Mutating it cannot change a
// Plan. AdmissionOrigin is caller_declared for explicit, validated declarations;
// W3 never labels an observed merge guard_composed or derives its admissions.
type View struct {
	Schema             string              `json:"schema"`
	Enforcement        string              `json:"enforcement"`
	Repository         string              `json:"repository"`
	CallerRoot         string              `json:"caller_root"`
	CallerTarget       string              `json:"caller_target"`
	Operation          string              `json:"operation"`
	Candidate          string              `json:"candidate"`
	CandidateTree      string              `json:"candidate_tree"`
	BaseTree           string              `json:"base_tree"`
	Expected           Expected            `json:"expected"`
	Actor              string              `json:"actor"`
	ActorIdentity      string              `json:"actor_identity"`
	ChangedPaths       []string            `json:"changed_paths"`
	Scopes             []string            `json:"scopes"`
	SHA256Rows         []HashRow           `json:"sha256_rows"`
	ReviewedDigests    string              `json:"reviewed_digests,omitempty"`
	Deletes            []string            `json:"deletes"`
	Artifacts          []string            `json:"artifacts"`
	Resolutions        []string            `json:"resolutions"`
	Admits             []string            `json:"admits"`
	AdmitMerges        []string            `json:"admit_merges"`
	AdmissionOrigin    string              `json:"admission_origin"`
	Checks             []string            `json:"checks"`
	Profile            Profile             `json:"profile"`
	ProfileSHA256      string              `json:"profile_sha256"`
	PathClasses        []PathSelection     `json:"path_classes"`
	CheckSets          []CheckSet          `json:"check_sets"`
	Train              *TrainBinding       `json:"train,omitempty"`
	Predecessor        *Predecessor        `json:"predecessor,omitempty"`
	PendingPredecessor *PendingPredecessor `json:"pending_predecessor,omitempty"`
}

type Options struct {
	ResolvePaths []string
	Profile      Profile
}

// Plan has no exported mutable fields or importing constructor without a
// digest. All byte/slice getters return copies. JSON is the committed payload.
type Plan struct {
	canonical string
	digest    string
}

// New consumes the completed pre-lock ladder. Expected pointers and file hashes
// come from observations, never caller expected-* strings or block parsing.
// Root must call ObservePlan/Observe first; New is not another eligibility check.
func New(prepared land.Prepared, options Options) (*Plan, error) {
	view, err := newView(prepared, options)
	if err != nil {
		return nil, err
	}
	return encode(view)
}

// newView constructs canonical metadata without publishing a Plan. Admission
// belongs to encode, after each constructor attaches its final execution form.
func newView(prepared land.Prepared, options Options) (View, error) {
	observation := prepared.Observation
	request := prepared.Request
	profile, err := canonicalProfile(options.Profile)
	if err != nil {
		return View{}, err
	}
	resolutions, err := pathSet(options.ResolvePaths)
	if err != nil {
		return View{}, err
	}
	declaredResolutions, err := pathSet(request.Resolutions)
	if err != nil || !reflect.DeepEqual(resolutions, declaredResolutions) {
		return View{}, invalid("resolve paths must be supplied explicitly before the pre-lock ladder")
	}
	view := View{
		Schema: Schema, Enforcement: "cooperative", Repository: observation.Repository,
		CallerRoot: observation.CallerRoot, CallerTarget: observation.CallerTarget,
		Operation: observation.Operation, Candidate: observation.Candidate,
		CandidateTree: observation.CandidateTree, BaseTree: observation.BaseTree,
		Expected: Expected{Trunk: observation.ExpectedTrunk, Git: observation.ExpectedGit, Default: observation.ExpectedDefault},
		Actor:    request.Actor, ActorIdentity: "declared", ChangedPaths: append([]string{}, prepared.ChangedPaths...),
		Scopes: append([]string{}, request.Scopes...), SHA256Rows: []HashRow{}, ReviewedDigests: request.ReviewedDigests,
		Deletes: append([]string{}, prepared.ActualDeletes...), Artifacts: append([]string{}, request.Artifacts...),
		Resolutions: resolutions, Admits: append([]string{}, request.Admits...),
		AdmitMerges: append([]string{}, request.AdmitMerges...), AdmissionOrigin: "none",
		Checks: append([]string{}, request.Checks...), Profile: profile,
	}
	if request.Candidate != observation.Candidate {
		return View{}, invalid("candidate does not match the pinned observation")
	}
	if len(view.Admits)+len(view.AdmitMerges) != 0 {
		view.AdmissionOrigin = "caller_declared"
	}
	for _, row := range prepared.SHA256Rows {
		view.SHA256Rows = append(view.SHA256Rows, HashRow{Path: row.Path, SHA256: row.SHA256})
	}
	return canonicalView(view)
}

// NewTrain consumes the same completed ladder, with its separately observed
// physical base, and the closed JJ composition's exact creation proof.
func NewTrain(prepared land.Prepared, options Options, composition jj.TrainComposition, physicalBase string, predecessor *Predecessor) (*Plan, error) {
	v, err := newView(prepared, options)
	if err != nil {
		return nil, err
	}
	v.Train = &TrainBinding{Composition: composition, PhysicalBase: physicalBase}
	v.Predecessor = predecessor
	v.AdmissionOrigin = "guard_composed"
	v, err = canonicalView(v)
	if err != nil {
		return nil, err
	}
	return encode(v)
}

// NewStackedTrain consumes the same completed ladder as NewTrain, binding a
// speculative pending predecessor link whose qualification digest does not yet
// exist. Fold-time RebindQueued resolves the predecessor's LANDED queue row and
// validates its qualification record and receipt-bound annex.
// Only emitted when QualificationConcurrency > 1; rolling back below this
// guard version requires draining all in-flight QUALIFYING/QUALIFIED stacked
// trains to terminal states first (older guards reject pending_predecessor).
func NewStackedTrain(prepared land.Prepared, options Options, composition jj.TrainComposition, physicalBase string, pending *PendingPredecessor) (*Plan, error) {
	if pending == nil {
		return nil, invalid("pending predecessor is required")
	}
	v, err := newView(prepared, options)
	if err != nil {
		return nil, err
	}
	v.Train = &TrainBinding{Composition: composition, PhysicalBase: physicalBase}
	v.PendingPredecessor = pending
	v.AdmissionOrigin = "guard_composed"
	v, err = canonicalView(v)
	if err != nil {
		return nil, err
	}
	return encode(v)
}

func (p *Plan) Digest() string {
	if p == nil {
		return ""
	}
	return p.digest
}

func (p *Plan) CanonicalJSON() []byte {
	if p == nil {
		return nil
	}
	return []byte(p.canonical)
}

func (p *Plan) View() View {
	var view View
	if p != nil {
		_ = json.Unmarshal([]byte(p.canonical), &view)
	}
	return view
}

// LandRequest is structured input for fresh W4 revalidation. It is not proof
// that repository state still matches the plan or that checks have run.
func (p *Plan) LandRequest() land.Request {
	v := p.View()
	rows := make([]land.HashRow, 0, len(v.SHA256Rows))
	for _, row := range v.SHA256Rows {
		rows = append(rows, land.HashRow{Path: row.Path, SHA256: row.SHA256})
	}
	return land.Request{
		Candidate: v.Candidate, Actor: v.Actor, ExpectedTrunk: v.Expected.Trunk,
		ExpectedGit: v.Expected.Git, ExpectedDefault: v.Expected.Default,
		Scopes: v.Scopes, SHA256Count: len(rows), SHA256Rows: rows, ReviewedDigests: v.ReviewedDigests,
		Deletes: v.Deletes, Artifacts: v.Artifacts, Resolutions: v.Resolutions,
		Admits: v.Admits, AdmitMerges: v.AdmitMerges, Checks: v.Checks,
	}
}

// Decode requires the externally acknowledged digest and exact canonical bytes.
// Empty, unknown-field, duplicate-field, reordered and tampered inputs refuse.
// A freshly computed digest does not let a caller assert guard composition.
func Decode(raw []byte, expectedSHA256 string) (*Plan, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, invalid("empty plan")
	}
	if len(raw) > MaxBytes {
		return nil, invalid("plan exceeds byte bound")
	}
	if !hexID(expectedSHA256, 64) || digest(raw) != expectedSHA256 {
		return nil, ErrDigest
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var view View
	if err := decoder.Decode(&view); err != nil {
		return nil, invalid("malformed plan: " + err.Error())
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return nil, invalid("plan has trailing data")
	}
	canonical, err := canonicalView(view)
	if err != nil {
		return nil, err
	}
	plan, err := encode(canonical)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(raw, plan.CanonicalJSON()) {
		return nil, ErrCanonical
	}
	return plan, nil
}

func encode(view View) (*Plan, error) {
	raw, err := json.Marshal(view)
	if err != nil {
		return nil, err
	}
	raw = append(raw, '\n')
	if len(raw) > MaxBytes {
		return nil, invalid("plan exceeds byte bound")
	}
	p := &Plan{canonical: string(raw), digest: digest(raw)}

	if view.Profile.Qualification != nil {
		if _, err := RequiredChecks(p, view.Profile); err != nil {
			return nil, err
		}
	}
	return p, nil
}

func canonicalView(view View) (View, error) {
	if view.Schema != Schema || view.Enforcement != "cooperative" || view.ActorIdentity != "declared" {
		return View{}, invalid("schema or identity labels are invalid")
	}
	if !absolute(view.Repository) || !absolute(view.CallerRoot) || !hexID(view.CallerTarget, 40) || !hexID(view.Operation, 128) ||
		!hexID(view.Candidate, 40) || !hexID(view.CandidateTree, 40) || !hexID(view.BaseTree, 40) {
		return View{}, invalid("pinned repository, caller, candidate or tree binding is invalid")
	}
	if !hexID(view.Expected.Trunk, 40) || view.Expected.Trunk != view.Expected.Git || view.Expected.Trunk != view.Expected.Default || view.Candidate == view.Expected.Trunk {
		return View{}, invalid("observed expected pointers are unequal or candidate is already trunk")
	}
	if !singleLine(view.Actor, 128, true) {
		return View{}, invalid("actor is invalid")
	}
	if view.ReviewedDigests != "" && !validPath(view.ReviewedDigests) {
		return View{}, invalid("reviewed digest record path is invalid")
	}
	var err error
	for _, paths := range []*[]string{&view.ChangedPaths, &view.Scopes, &view.Deletes, &view.Artifacts, &view.Resolutions} {
		*paths, err = pathSet(*paths)
		if err != nil {
			return View{}, err
		}
	}
	if len(view.ChangedPaths) == 0 || len(view.Scopes) == 0 {
		return View{}, invalid("plan has no changed paths or scopes")
	}
	for _, path := range append(append([]string{}, view.Deletes...), view.Artifacts...) {
		if !contains(view.ChangedPaths, path) {
			return View{}, invalid("delete or artifact does not name a changed path")
		}
	}
	if view.SHA256Rows == nil {
		view.SHA256Rows = []HashRow{}
	}
	sort.Slice(view.SHA256Rows, func(i, j int) bool { return view.SHA256Rows[i].Path < view.SHA256Rows[j].Path })
	for index, row := range view.SHA256Rows {
		if !validPath(row.Path) || !hexID(row.SHA256, 64) || !contains(view.ChangedPaths, row.Path) || contains(view.Deletes, row.Path) || index > 0 && view.SHA256Rows[index-1].Path == row.Path {
			return View{}, invalid("file fingerprint row is invalid or duplicated")
		}
	}
	view.Admits, err = stringSet(view.Admits, func(value string) bool { return hexID(value, 40) })
	if err != nil {
		return View{}, err
	}

	seen := map[string]bool{}
	view.AdmitMerges = append([]string{}, view.AdmitMerges...)
	if len(view.AdmitMerges) > 1 {
		sort.Strings(view.AdmitMerges[1:])
	}
	for _, id := range view.AdmitMerges {
		if !hexID(id, 40) || seen[id] {
			return View{}, invalid("admit-merge row is invalid or duplicated")
		}
		seen[id] = true
	}
	wantOrigin := "none"
	if len(view.Admits)+len(view.AdmitMerges) != 0 {
		wantOrigin = "caller_declared"
	}
	if view.Train != nil {
		c := view.Train.Composition
		if !hexID(view.Train.PhysicalBase, 40) || c.Candidate != view.Candidate || c.Base != view.Expected.Trunk || !hexID(c.Before, 128) || !hexID(c.AggregateOperation, 128) || !hexID(c.CandidateOperation, 128) || !hexID(c.BookmarkOperation, 128) || len(c.Heads) < 1 || len(c.Heads) > jj.MaxTrainHeads || len(view.Admits) != 1 || view.Admits[0] != c.Aggregate || view.AdmissionOrigin != "guard_composed" {
			return View{}, invalid("invalid guard train composition binding")
		}
		carriers := map[string]bool{}
		for _, id := range append(append(append([]string{}, view.Admits...), view.AdmitMerges...), c.Heads...) {
			if id != view.Candidate {
				carriers[id] = true
			}
		}
		if len(carriers) > jj.MaxTrainCarriers {
			return View{}, invalid("train exceeds the complete 64-carrier qualification scope")
		}
		wantOrigin = "guard_composed"
	}
	if view.Predecessor != nil {
		p := view.Predecessor
		if view.Train == nil || !hexID(p.QualificationSHA256, 64) || !hexID(p.PlanSHA256, 64) || !hexID(p.Carrier, 40) || !hexID(p.Base, 40) || p.Carrier != view.Expected.Trunk {
			return View{}, invalid("invalid stacked predecessor binding")
		}
	}
	if view.PendingPredecessor != nil {
		p := view.PendingPredecessor
		if view.Train == nil || view.Predecessor != nil || !hexID(p.RowID, 32) || !hexID(p.PlanSHA256, 64) || !hexID(p.Carrier, 40) || !hexID(p.Base, 40) || p.Carrier != view.Expected.Trunk {
			return View{}, invalid("invalid pending stacked predecessor binding")
		}
	}
	if view.AdmissionOrigin != wantOrigin {
		return View{}, invalid("admission provenance is not validated caller declarations; guard composition is unavailable in W3")
	}
	view.Checks = append([]string{}, view.Checks...)
	for _, check := range view.Checks {
		if !singleLine(check, 4096, false) {
			return View{}, invalid("declared check is invalid")
		}
	}
	view.Profile, err = canonicalProfile(view.Profile)
	if err != nil {
		return View{}, err
	}
	profileJSON, err := json.Marshal(view.Profile)
	if err != nil {
		return View{}, err
	}
	view.ProfileSHA256 = digest(profileJSON)
	view.PathClasses, view.CheckSets = selectChecks(view.Profile, view.ChangedPaths)
	return view, nil
}

func digest(raw []byte) string {
	value := sha256.Sum256(raw)
	return hex.EncodeToString(value[:])
}

func invalid(cause string) error { return fmt.Errorf("%w: %s", ErrPlan, cause) }

func hexID(value string, width int) bool {
	if len(value) != width {
		return false
	}
	for _, c := range value {
		if c < '0' || c > '9' {
			if c < 'a' || c > 'f' {
				return false
			}
		}
	}
	return true
}

func absolute(value string) bool {
	return filepath.IsAbs(value) && filepath.Clean(value) == value && !strings.ContainsAny(value, "\x00\n\r\t")
}

func singleLine(value string, maximum int, optional bool) bool {
	return (optional || value != "") && utf8.ValidString(value) && utf8.RuneCountInString(value) <= maximum && !strings.ContainsAny(value, "\x00\n\r\t")
}

func validPath(value string) bool {
	if !singleLine(value, 1024, false) || strings.HasPrefix(value, "/") || value == "." || value == ".." {
		return false
	}
	for _, component := range strings.Split(value, "/") {
		if component == "." || component == ".." {
			return false
		}
	}
	return true
}

func pathSet(values []string) ([]string, error) { return stringSet(values, validPath) }
