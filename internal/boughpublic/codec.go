// Package boughpublic defines the local public Bough record and custody format.
package boughpublic

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

const (
	WallLimit      = 1 << 20
	FormationLimit = WallLimit + 4096
	RecordLimit    = 16 << 10
	IndexLimit     = 256 << 10
	AnchorLimit    = 4096
	MaxLive        = 256
)

// ErrPublicBoughsUnavailable means the platform cannot establish the store's
// required filesystem custody. Setup can retain a separate main-line result.
var ErrPublicBoughsUnavailable = errors.New("public Bough storage is unavailable on this platform")

type Wall struct {
	Bough  string   `json:"bough"`
	Checks []string `json:"checks"`
	Schema string   `json:"schema"`
	Scope  []string `json:"scope"`
}

type Formation struct {
	BaseCommit                string   `json:"base_commit"`
	BaseTree                  string   `json:"base_tree"`
	Bookmark                  string   `json:"bookmark"`
	ExecutionSHA256           string   `json:"execution_sha256"`
	Name                      string   `json:"name"`
	Nonce                     string   `json:"nonce"`
	OriginOperation           string   `json:"origin_operation"`
	Primary                   string   `json:"primary"`
	ProjectID                 string   `json:"project_id"`
	QualificationPolicySHA256 string   `json:"qualification_policy_sha256"`
	Schema                    string   `json:"schema"`
	Scope                     []string `json:"scope"`
	WallSHA256                string   `json:"wall_sha256"`
}

type Generation struct {
	BoughID         string `json:"bough_id"`
	FormationSHA256 string `json:"formation_sha256"`
}

type Span struct {
	Length uint64 `json:"length"`
	Offset uint64 `json:"offset"`
	SHA256 string `json:"sha256"`
}

type Proof struct {
	Kind string `json:"kind"`
	Span Span   `json:"span"`
}

type Intent struct {
	Bough            Generation `json:"bough"`
	Candidate        string     `json:"candidate,omitempty"`
	CheckedTree      string     `json:"checked_tree,omitempty"`
	Epoch            uint64     `json:"epoch"`
	ExpectedBough    string     `json:"expected_bough,omitempty"`
	ExpectedMain     string     `json:"expected_main,omitempty"`
	HostID           string     `json:"host_id"`
	Kind             string     `json:"kind"`
	Nonce            string     `json:"nonce"`
	Observation      string     `json:"observation"`
	PreviousEvent    string     `json:"previous_event,omitempty"`
	ProfileReference string     `json:"profile_reference"`
	ProfileSHA256    string     `json:"profile_sha256"`
	ProjectID        string     `json:"project_id"`
	Schema           string     `json:"schema"`
}

type Event struct {
	Base          string     `json:"base"`
	Bough         Generation `json:"bough"`
	Epoch         uint64     `json:"epoch"`
	Head          string     `json:"head,omitempty"`
	IntentSHA256  string     `json:"intent_sha256"`
	Phase         string     `json:"phase"`
	PreviousEvent string     `json:"previous_event,omitempty"`
	Proofs        []Proof    `json:"proofs"`
	Schema        string     `json:"schema"`
}

type Row struct {
	Adoption  *Span `json:"adoption,omitempty"`
	Event     Span  `json:"event"`
	Formation Span  `json:"formation"`
	Intent    Span  `json:"intent"`
	Wall      Span  `json:"wall"`
}

type Index struct {
	Genesis       Span   `json:"genesis"`
	Live          []Row  `json:"live"`
	PreviousIndex string `json:"previous_index,omitempty"`
	Schema        string `json:"schema"`
	Sequence      uint64 `json:"sequence"`
}

type Genesis struct {
	BoughPrefix      string `json:"bough_prefix"`
	InitMain         string `json:"init_main"`
	InitOperation    string `json:"init_operation"`
	Primary          string `json:"primary"`
	ProjectID        string `json:"project_id"`
	RepositorySHA256 string `json:"repository_sha256"`
	Schema           string `json:"schema"`
}

type Stamp struct {
	CtimeNS int64  `json:"ctime_ns"`
	Device  uint64 `json:"device"`
	Inode   uint64 `json:"inode"`
	Length  uint64 `json:"length"`
	MtimeNS int64  `json:"mtime_ns"`
}

type Anchor struct {
	GenesisSHA256    string `json:"genesis_sha256"`
	History          Stamp  `json:"history"`
	Index            Span   `json:"index"`
	RepositorySHA256 string `json:"repository_sha256"`
	Schema           string `json:"schema"`
	Sequence         uint64 `json:"sequence"`
}

type Roots struct{ Boughs, State, RepositorySHA256 string }
type Live struct {
	Key       Generation
	Formation Formation
	Wall      Wall
	Intent    Intent
	Event     Event
}

// The validated index and live rows correspond by position. No field aliases caller-owned data.
type Snapshot struct {
	valid        bool
	anchorSHA256 string
	anchor       Anchor
	index        Index
	genesis      Genesis
	live         []Live
	evidence     DutyVerifier
	prepared     createExclusion
	cancelReplay cancellationReplay
}

type createExclusion struct {
	roots        Roots
	anchorSHA256 string
	history      Stamp
	key          Generation
}

type cancellationReplay struct {
	capture                                      createExclusion
	intentSHA256, eventSHA256, reservationSHA256 string
}
type Fault struct{ Code, Reason string }

func (f *Fault) Error() string { return f.Code + ": " + f.Reason }

// DutyVerifier checks the exact local checkpoint against independent duty
// custody, including completed removals. At publication it must be able to
// verify the proposed next index. All calls are bounded and offline.
type DutyVerifier interface {
	VerifyCheckpoint(Checkpoint) error
}

// Checkpoint is the in-process candidate passed to the independent duty owner.
// The package binds the same canonical bytes and typed rows used for capture
// or publication. A prospective decision does not commit either store.
type Checkpoint struct {
	valid               bool
	roots               Roots
	genesis             Genesis
	anchor              Anchor
	current, next       Index
	currentRaw, nextRaw string
}

func (c Checkpoint) Binding() (Roots, Genesis, Anchor, bool) {
	return c.roots, c.genesis, c.anchor, c.valid
}

func (c Checkpoint) IndexBytes() (anchored, prospective string) {
	return c.currentRaw, c.nextRaw
}

func (c Checkpoint) Indexes() (anchored, next Index, hasNext bool) {
	return cloneCheckpointIndex(c.current), cloneCheckpointIndex(c.next), c.nextRaw != ""
}

func cloneCheckpointIndex(i Index) Index {
	i.Live = slices.Clone(i.Live)
	for j := range i.Live {
		if i.Live[j].Adoption != nil {
			proof := *i.Live[j].Adoption
			i.Live[j].Adoption = &proof
		}
	}
	return i
}

func captureCheckpoint(r Roots, g Genesis, a Anchor, index Index, indexRaw []byte) (Checkpoint, error) {
	if !filepath.IsAbs(r.Boughs) || filepath.Clean(r.Boughs) != r.Boughs || r.Boughs == "/" ||
		!filepath.IsAbs(r.State) || filepath.Clean(r.State) != r.State || r.State == "/" || overlap(r.Boughs, r.State) ||
		validateGenesis(g) != nil || g.RepositorySHA256 != r.RepositorySHA256 || a.RepositorySHA256 != r.RepositorySHA256 ||
		a.Schema != schema("anchor") || a.Sequence != index.Sequence || a.GenesisSHA256 != index.Genesis.SHA256 ||
		!validSpan(a.Index, IndexLimit) || a.Index.Offset+a.Index.Length != a.History.Length ||
		uint64(len(indexRaw)) != a.Index.Length || digest(indexRaw) != a.Index.SHA256 {
		return Checkpoint{}, errors.New("duty checkpoint differs from the retained anchor")
	}
	genesisRaw, err := encode(g)
	if err != nil || digest(genesisRaw) != a.GenesisSHA256 {
		return Checkpoint{}, errors.New("duty checkpoint genesis differs")
	}
	if err := bindCheckpointIndex(index, indexRaw); err != nil {
		return Checkpoint{}, err
	}
	return Checkpoint{valid: true, roots: r, genesis: g, anchor: a, current: cloneCheckpointIndex(index), currentRaw: string(indexRaw)}, nil
}

func bindCheckpointIndex(index Index, raw []byte) error {
	if index.Schema != schema("index") || index.Live == nil || len(index.Live) > MaxLive || len(raw) > IndexLimit {
		return errors.New("invalid duty checkpoint index")
	}
	canonical, err := encode(index)
	if err != nil || !bytes.Equal(raw, canonical) {
		return errors.New("duty checkpoint index bytes differ")
	}
	return nil
}

// Held belongs to the caller's already-acquired repository serialization.
// The caller keeps that guard for the entire publication.
type Held interface{ Recheck() error }

// CreateCancellation is an in-process binding for the native chronology and
// independent duty owners. Only their separate positive decisions allow the
// original never-initiated create reservation to become terminal.
type CreateCancellation struct {
	Roots                                                                   Roots
	Intent                                                                  Intent
	IntentSHA256, GenesisSHA256, ReservationSHA256                          string
	PreviousEventSHA256, PreviousIndexSHA256, NextIndexSHA256, NativeSHA256 string
}

type NoCreateInitiationVerifier interface {
	VerifyNoCreateInitiation(CreateCancellation, []byte) error
}

type NoCreateDutyVerifier interface {
	VerifyNoCreateDuties(CreateCancellation) error
}
type Change struct{ Path, BeforeType, AfterType string }
type Attachment struct {
	Kind  string
	Bytes []byte
}
type PhaseUpdate struct {
	Phase      string
	Epoch      uint64
	Base, Head string
	Proofs     []Attachment
}

func schema(kind string) string { return "kukunochi.bough-" + kind + ".v1" }
func digest(raw []byte) string  { h := sha256.Sum256(raw); return hex.EncodeToString(h[:]) }
func isHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, c := range []byte(s) {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
func encode(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// Exact round-trip rejects unknown, aliased, duplicate and missing keys. Typed
// validators separately reject null for required slices.
func decode(raw []byte, limit int, dst any) error {
	if len(raw) == 0 || len(raw) > limit || !utf8.Valid(raw) {
		return errors.New("invalid record length or UTF-8")
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return err
	}
	want, err := encode(dst)
	if err != nil || !bytes.Equal(want, raw) {
		return errors.New("noncanonical record")
	}
	return nil
}

var nameRE = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)
var checkNameRE = regexp.MustCompile(`^[a-z0-9_.-]+$`)

func validRef(name string) bool {
	if name == "" || len(name) > 128 || strings.Contains(name, "..") {
		return false
	}
	for _, p := range strings.Split(name, "/") {
		if p == "" || strings.HasPrefix(p, ".") || strings.HasSuffix(p, ".lock") || strings.HasSuffix(p, ".") {
			return false
		}
	}
	for i, c := range name {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
			continue
		}
		if i == 0 || !strings.ContainsRune("._-/", c) {
			return false
		}
	}
	return true
}
func within(path, prefix string) bool { return path == prefix || strings.HasPrefix(path, prefix+"/") }
func overlap(a, b string) bool        { return within(a, b) || within(b, a) }
func validScope(scope []string) bool {
	if len(scope) == 0 || !slices.IsSorted(scope) {
		return false
	}
	for i, p := range scope {
		if i > 0 && scope[i-1] == p {
			return false
		}
		for _, part := range strings.Split(p, "/") {
			if part == "" || part == "." || part == ".." {
				return false
			}
		}
		for _, c := range p {
			if c <= 32 || c >= 127 || strings.ContainsRune(`\:*?"<>|`, c) {
				return false
			}
		}
		for _, reserved := range []string{"kuku.toml", ".jj", ".git"} {
			if overlap(p, reserved) {
				return false
			}
		}
	}
	return true
}

// EncodeWall emits the same canonical document accepted at the immutable
// input boundary. It does not normalize or silently change caller policy.
func EncodeWall(v Wall) ([]byte, error) {
	raw, err := encode(v)
	if err != nil {
		return nil, err
	}
	if _, err = DecodeWall(raw); err != nil {
		return nil, err
	}
	return raw, nil
}

func DecodeWall(raw []byte) (Wall, error) {
	var v Wall
	if err := decode(raw, WallLimit, &v); err != nil {
		return Wall{}, err
	}
	if v.Schema != schema("wall") || !nameRE.MatchString(v.Bough) || !validScope(v.Scope) || len(v.Checks) == 0 || !slices.IsSorted(v.Checks) {
		return Wall{}, errors.New("invalid wall")
	}
	for i, c := range v.Checks {
		if !checkNameRE.MatchString(c) || i > 0 && c == v.Checks[i-1] {
			return Wall{}, errors.New("invalid check selection")
		}
	}
	return v, nil
}

// EncodeFormation returns the exact public bytes and their local generation.
func EncodeFormation(v Formation) ([]byte, Generation, error) {
	raw, err := encode(v)
	if err != nil {
		return nil, Generation{}, err
	}
	_, key, err := DecodeFormation(raw)
	if err != nil {
		return nil, Generation{}, err
	}
	return raw, key, nil
}

func DecodeFormation(raw []byte) (Formation, Generation, error) {
	var v Formation
	if err := decode(raw, FormationLimit, &v); err != nil {
		return Formation{}, Generation{}, err
	}
	if v.Schema != schema("formation") || !isHex(v.BaseCommit, 40) || !isHex(v.BaseTree, 40) || !isHex(v.ExecutionSHA256, 64) || !isHex(v.Nonce, 32) || !isHex(v.OriginOperation, 128) || !isHex(v.ProjectID, 64) || !isHex(v.QualificationPolicySHA256, 64) || !isHex(v.WallSHA256, 64) || !validScope(v.Scope) || !nameRE.MatchString(v.Name) || v.Name == v.Primary || !validRef(v.Primary) || !validRef(v.Bookmark) || !strings.HasSuffix(v.Bookmark, "/"+v.Name) || overlap(v.Primary, v.Bookmark) {
		return Formation{}, Generation{}, errors.New("invalid formation")
	}
	sha := digest(raw)
	return v, Generation{sha[:32], sha}, nil
}

func validateGenesis(g Genesis) error {
	prefix := strings.TrimSuffix(g.BoughPrefix, "/")
	if g.Schema != schema("genesis") || len(g.BoughPrefix) > 64 || prefix == g.BoughPrefix || !validRef(prefix) || !validRef(g.Primary) || overlap(prefix, g.Primary) || !isHex(g.ProjectID, 64) || !isHex(g.InitMain, 40) || !isHex(g.InitOperation, 128) || !isHex(g.RepositorySHA256, 64) {
		return errors.New("invalid genesis")
	}
	return nil
}
func validateKey(k Generation) bool {
	return isHex(k.FormationSHA256, 64) && k.BoughID == k.FormationSHA256[:32]
}
func validProfile(i Intent) bool {

	k := strings.LastIndexByte(i.ProfileReference, '@')
	if k < 1 {
		return false
	}
	path, sha := i.ProfileReference[:k], i.ProfileReference[k+1:]
	return isHex(sha, 64) && sha == i.ProfileSHA256 && utf8.ValidString(path) && filepath.IsAbs(path) && filepath.Clean(path) == path && path != "/" && !strings.ContainsAny(path, "\x00\r\n")
}
func validateIntent(i Intent) error {
	if i.Schema != schema("intent") || !validateKey(i.Bough) || !isHex(i.ProjectID, 64) || !isHex(i.Observation, 128) || !isHex(i.HostID, 32) || !isHex(i.Nonce, 32) || !validProfile(i) {
		return errors.New("invalid intent pins")
	}
	if i.Kind != "create" && !isHex(i.PreviousEvent, 64) {
		return errors.New("missing predecessor")
	}
	b, m, c, t := isHex(i.ExpectedBough, 40), isHex(i.ExpectedMain, 40), isHex(i.Candidate, 40), isHex(i.CheckedTree, 40)
	switch i.Kind {
	case "create":
		if i.Epoch == 0 && i.PreviousEvent == "" && i.ExpectedBough == "" && m && i.Candidate == i.ExpectedMain && (i.CheckedTree == "" || t) {
			return nil
		}
	case "land":
		if b && c && t && i.ExpectedMain == "" && i.ExpectedBough != i.Candidate {
			return nil
		}
	case "fold":
		if b && m && c && t {
			return nil
		}
	case "retire":
		if b && m && i.Candidate == "" && i.CheckedTree == "" {
			return nil
		}
	}
	return fmt.Errorf("invalid %q intent endpoints", i.Kind)
}
