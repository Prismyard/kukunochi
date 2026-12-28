package kukusetup

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"github.com/prismyard/kukunochi/internal/boughpublic"
	"github.com/prismyard/kukunochi/internal/kukustate"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
	"github.com/prismyard/kukunochi/internal/sysport"
	"github.com/prismyard/kukunochi/switchgate"
)

const publicAttemptName = "public-bough-setup-attempt.v1.json"
const publicJournalLimit = 256 << 10

// ErrPublicBoughsHeld is a completed reporting result, never permission by
// itself. Only its positive disposition may supply an empty reservation set.
type ErrPublicBoughsHeld struct {
	NoPublicBoughEverCreated bool
	Path                     string
	Check                    string
	Cause                    error
}

func (e *ErrPublicBoughsHeld) Error() string { return "public Boughs held: " + e.Check + ": " + e.Path }
func (e *ErrPublicBoughsHeld) Unwrap() error { return e.Cause }

func publicHold(path, check string, empty bool, cause error) error {
	var witness *switchgate.NeverEnrolledError
	if errors.As(cause, &witness) {
		path, check = witness.Path, witness.Reason+"/"+witness.Check
	}
	return &ErrPublicBoughsHeld{NoPublicBoughEverCreated: empty, Path: path, Check: check, Cause: cause}
}

type publicAttempt struct {
	Schema         string                      `json:"schema"`
	ID             string                      `json:"attempt_id"`
	Version        uint64                      `json:"journal_version"`
	Identity       settings.RepositoryIdentity `json:"repository_identity"`
	Home           string                      `json:"home"`
	HomeIdentity   settings.ConfigHomeIdentity `json:"home_identity"`
	Roots          settings.Roots              `json:"roots"`
	StateIdentity  settings.DirectoryIdentity  `json:"state_identity"`
	BoughsIdentity settings.DirectoryIdentity  `json:"boughs_identity"`
	Genesis        boughpublic.Genesis         `json:"genesis"`
	BaselineSHA256 string                      `json:"baseline_sha256"`
	WitnessKind    string                      `json:"witness_kind" enum:"PERMANENT_PARENTS_NEVER_CREATED|ROOT_CUSTODY_NO_REPOSITORY_HISTORY"`
	Result         Result                      `json:"result"`
}

type publicOrigin struct {
	ProjectID     string `json:"project_id"`
	GenesisSHA256 string `json:"genesis_sha256"`
	IndexSHA256   string `json:"index_sha256"`
	IndexBytes    string `json:"index_bytes"`
}

type publicJournalEntry struct {
	Schema  string         `json:"schema"`
	Version uint64         `json:"journal_version"`
	Kind    string         `json:"kind" enum:"attempt|started|done|checkpoint"`
	Attempt *publicAttempt `json:"attempt" nullable:"true"`
	Origin  *publicOrigin  `json:"checkpoint" nullable:"true"`
}

type publicJournal struct {
	root          *os.Root
	dirInfo       os.FileInfo
	file          *os.File
	info          os.FileInfo
	path          string
	attempt       publicAttempt
	started, done bool
	origin        *publicOrigin
	entries       int
}

func journalCustody(info os.FileInfo) bool {
	s, ok := info.Sys().(*syscall.Stat_t)
	return ok && info.Mode().IsRegular() && s.Uid == uint32(os.Geteuid()) && s.Nlink == 1 && s.Mode&07777 == 0600 && info.Size() > 0 && info.Size() <= publicJournalLimit
}

func sameJournal(a, b os.FileInfo) bool {
	if a == nil || b == nil || !os.SameFile(a, b) || a.Mode() != b.Mode() || a.Size() != b.Size() || !a.ModTime().Equal(b.ModTime()) {
		return false
	}
	x, ok1 := a.Sys().(*syscall.Stat_t)
	y, ok2 := b.Sys().(*syscall.Stat_t)
	return ok1 && ok2 && x.Uid == y.Uid && x.Gid == y.Gid && x.Nlink == y.Nlink && sysport.Ctim(x) == sysport.Ctim(y)
}

func (j *publicJournal) recheck() error {
	named, e1 := os.Lstat(filepath.Dir(j.path))
	retained, e2 := j.root.Stat(".")
	if e1 != nil || e2 != nil || !os.SameFile(j.dirInfo, named) || !os.SameFile(j.dirInfo, retained) {
		return errors.New("journal directory replaced")
	}
	for _, info := range []os.FileInfo{named, retained} {
		s, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.IsDir() || s.Uid != uint32(os.Geteuid()) || s.Mode&07777 != 0700 {
			return errors.New("journal directory custody changed")
		}
	}
	named, e1 = j.root.Lstat(publicAttemptName)
	retained, e2 = j.file.Stat()
	if e1 != nil || e2 != nil || !journalCustody(named) || !journalCustody(retained) || !sameJournal(j.info, named) || !sameJournal(j.info, retained) {
		return errors.New("journal file changed")
	}
	return nil
}

func (j *publicJournal) close() error {
	if j == nil {
		return nil
	}
	return errors.Join(j.file.Close(), j.root.Close())
}

func readPublicJournal(directory string, writable bool) (j *publicJournal, err error) {
	root, di, err := state.OpenReadRoot(directory)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, root.Close())
		}
	}()
	before, err := root.Lstat(publicAttemptName)
	if err != nil {
		return nil, err
	}
	if !journalCustody(before) {
		return nil, errors.New("journal custody invalid")
	}
	flags := os.O_RDONLY
	if writable {
		flags = os.O_RDWR | os.O_APPEND
	}
	f, err := root.OpenFile(publicAttemptName, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, f.Close())
		}
	}()
	opened, err := f.Stat()
	if err != nil || !sameJournal(before, opened) {
		return nil, errors.New("journal changed at open")
	}
	raw, err := io.ReadAll(io.LimitReader(f, publicJournalLimit+1))
	if err != nil || len(raw) > publicJournalLimit || len(raw) == 0 || raw[len(raw)-1] != '\n' {
		return nil, errors.New("journal incomplete or over bound")
	}
	lines := bytes.Split(raw[:len(raw)-1], []byte{'\n'})
	if len(lines) > 4 {
		return nil, errors.New("journal has later or unknown initiation")
	}
	j = &publicJournal{root: root, dirInfo: di, file: f, info: opened, path: filepath.Join(directory, publicAttemptName)}
	for i, line := range lines {
		var entry publicJournalEntry
		if e := state.Decode(append(append([]byte(nil), line...), '\n'), &entry); e != nil {
			return nil, e
		}
		canonical, e := state.Encode(entry)
		if e != nil || !bytes.Equal(canonical, append(append([]byte(nil), line...), '\n')) || entry.Schema != "kukunochi.public-bough-setup-journal.v1" || entry.Version != 1 {
			return nil, errors.New("journal encoding/version invalid")
		}
		kinds := []string{"attempt", "started", "done", "checkpoint"}
		if entry.Kind != kinds[i] || (i == 0) != (entry.Attempt != nil) || (i == 3) != (entry.Origin != nil) {
			return nil, errors.New("journal chronology invalid")
		}
		switch i {
		case 0:
			j.attempt = *entry.Attempt
		case 1:
			j.started = true
		case 2:
			j.done = true
		case 3:
			j.origin = entry.Origin
		}
		j.entries++
	}
	if err = j.recheck(); err != nil {
		return nil, err
	}
	a := j.attempt
	if a.Schema != "kukunochi.public-bough-setup-attempt.v1" || a.Version != 1 || !state.Hex(a.ID, 64) || !state.Hex(a.Genesis.ProjectID, 64) || !state.Hex(a.Genesis.RepositorySHA256, 64) || a.WitnessKind == "" {
		return nil, errors.New("attempt binding invalid")
	}
	ref, refErr := state.ParseReference(a.Result.ProfileReference)
	if refErr != nil || ref != a.Result.Profile || a.Result.Schema != "kuku.init-result.v1" || a.Result.Authority || a.Result.Activated || a.BaselineSHA256 != "ABSENT" || a.Genesis.Schema != "kukunochi.bough-genesis.v1" || !state.Hex(a.Genesis.InitMain, 40) || !state.Hex(a.Genesis.InitOperation, 128) || a.StateIdentity.Path != a.Roots.State || a.BoughsIdentity.Path != a.Roots.Boughs || a.StateIdentity.Device == 0 || a.StateIdentity.Inode == 0 || a.BoughsIdentity.Device == 0 || a.BoughsIdentity.Inode == 0 {
		return nil, errors.New("attempt fields invalid")
	}
	if j.origin != nil && (j.origin.ProjectID != a.Genesis.ProjectID || !state.Hex(j.origin.GenesisSHA256, 64) || !state.Hex(j.origin.IndexSHA256, 64) || state.Digest([]byte(j.origin.IndexBytes)) != j.origin.IndexSHA256) {
		return nil, errors.New("origin checkpoint invalid")
	}
	return j, nil
}

func syncPublicAncestors(directory, home string) error {
	if directory != home && !strings.HasPrefix(directory, home+string(os.PathSeparator)) {
		return errors.New("setup state is outside retained home")
	}
	for path := directory; ; path = filepath.Dir(path) {
		d, _, err := state.OpenReadRoot(path)
		if err != nil {
			return err
		}
		f, err := d.Open(".")
		if err != nil {
			return errors.Join(err, d.Close())
		}
		err = errors.Join(f.Sync(), f.Close(), d.Close())
		if err != nil {
			return err
		}
		if path == home {
			return nil
		}
	}
}

func createPublicJournal(a publicAttempt) (err error) {
	root, _, err := state.OpenReadRoot(a.Roots.State)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	entry := publicJournalEntry{Schema: "kukunochi.public-bough-setup-journal.v1", Version: 1, Kind: "attempt", Attempt: &a}
	raw, err := state.Encode(entry)
	if err != nil {
		return err
	}
	f, err := root.OpenFile(publicAttemptName, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	n, e := f.Write(raw)
	if e == nil && n != len(raw) {
		e = io.ErrShortWrite
	}
	if err = errors.Join(e, f.Sync(), f.Close()); err != nil {
		return err
	}
	return syncPublicAncestors(a.Roots.State, a.Home)
}

func (j *publicJournal) append(kind string, origin *publicOrigin) error {
	if err := j.recheck(); err != nil {
		return err
	}
	order := []string{"attempt", "started", "done", "checkpoint"}
	if j.entries >= len(order) || kind != order[j.entries] {
		return errors.New("journal append out of order")
	}
	raw, err := state.Encode(publicJournalEntry{Schema: "kukunochi.public-bough-setup-journal.v1", Version: 1, Kind: kind, Origin: origin})
	if err != nil {
		return err
	}
	if j.info.Size()+int64(len(raw)) > publicJournalLimit {
		return errors.New("journal bound exceeded")
	}
	n, e := j.file.Write(raw)
	if e == nil && n != len(raw) {
		e = io.ErrShortWrite
	}
	if e = errors.Join(e, j.file.Sync()); e != nil {
		return e
	}
	j.info, err = j.file.Stat()
	if err != nil {
		return err
	}
	j.entries++
	j.started = j.entries >= 2
	j.done = j.entries >= 3
	j.origin = origin
	return j.recheck()
}

type publicWitness interface {
	Kind() string
	Recheck() error
	Close() error
}
type publicBoughServices struct {
	platform   string
	witness    func(context.Context, string) (publicWitness, error)
	classify   func(boughpublic.Roots) (boughpublic.InitState, error)
	initialize func(boughpublic.Roots, boughpublic.Held, boughpublic.Genesis) error
	confirm    func(boughpublic.Roots, boughpublic.Genesis) (boughpublic.Checkpoint, error)
	hook       func(string) error
}

func standardPublicBoughServices() publicBoughServices {
	return publicBoughServices{platform: runtime.GOOS, witness: func(ctx context.Context, digest string) (publicWitness, error) {
		return switchgate.CaptureNeverEnrolled(ctx, digest)
	}, classify: boughpublic.ClassifyInit, initialize: boughpublic.Initialize, confirm: boughpublic.ConfirmInitOrigin, hook: func(string) error { return nil }}
}

func randomPublicID() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func publicDirectoryIdentity(path string) (settings.DirectoryIdentity, error) {
	r, info, err := state.OpenReadRoot(path)
	if err != nil {
		return settings.DirectoryIdentity{}, err
	}
	if err = r.Close(); err != nil {
		return settings.DirectoryIdentity{}, err
	}
	s, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || s.Uid != uint32(os.Geteuid()) || s.Mode&07777 != 0700 {
		return settings.DirectoryIdentity{}, errors.New("private setup directory custody invalid")
	}
	return settings.DirectoryIdentity{Path: path, Device: uint64(s.Dev), Inode: s.Ino}, nil
}

func publicMetadataPresent(roots settings.Roots) bool {
	for _, name := range []string{publicAttemptName, "public-bough-init.v1.json", "public-bough-anchor.v1.json"} {
		if _, err := os.Lstat(filepath.Join(roots.State, name)); !errors.Is(err, os.ErrNotExist) {
			return true
		}
	}
	return false
}

// A negative result grants nothing. In particular, no missing current-profile
// is reconstructed merely because its journal can still report a frozen ref.
func publicSetupPreflight(d settings.DTO, identity settings.RepositoryIdentity) (Result, error) {
	if !publicMetadataPresent(d.Roots) {
		return Result{}, nil
	}
	_, currentErr := kukustate.ReadCurrentProfile(d.Roots.State)
	path := filepath.Join(d.Roots.State, "current-profile")
	j, err := readPublicJournal(d.Roots.State, false)
	if err != nil {
		if currentErr == nil {
			return Result{}, nil
		}
		return Result{}, publicHold(path, "JOURNAL_WITHOUT_CURRENT_PROFILE", false, err)
	}
	a := j.attempt
	bindingOK := attemptMatches(a, d, identity, a.Genesis.InitMain, a.Genesis.InitOperation)
	if err = j.close(); err != nil {
		return Result{}, publicHold(path, "JOURNAL_CLOSE", false, err)
	}
	if currentErr == nil && bindingOK {
		return Result{}, nil
	}
	ref, err := state.ParseReference(a.Result.ProfileReference)
	if err != nil {
		return Result{}, publicHold(path, "RETAINED_PROFILE_INVALID", false, err)
	}
	c, err := settings.Load(ref)
	if err != nil || c.View().RepositoryIdentity == nil || *c.View().RepositoryIdentity != identity || c.View().ConfigHome != d.ConfigHome {
		return Result{}, publicHold(path, "RETAINED_PROFILE_INVALID", false, err)
	}
	result := a.Result
	result.Main = a.Genesis.InitMain
	result.JJVersion = c.View().JJ.Version
	if !bindingOK {
		return result, publicHold(path, "ATTEMPT_BINDING", false, nil)
	}
	return result, publicHold(path, "JOURNAL_WITHOUT_CURRENT_PROFILE", false, nil)
}

func attemptMatches(a publicAttempt, d settings.DTO, identity settings.RepositoryIdentity, main, operation string) bool {
	raw, err := state.Encode(identity)
	si, e1 := publicDirectoryIdentity(d.Roots.State)
	bi, e2 := publicDirectoryIdentity(d.Roots.Boughs)
	return err == nil && e1 == nil && e2 == nil && a.StateIdentity == si && a.BoughsIdentity == bi && attemptBindingMatches(a, d, identity, state.Digest(raw), main, operation)
}

// The duty consumer uses only detached binding facts. Store custody belongs
// to boughpublic's reader and is not reread through this pure helper.
func attemptBindingMatches(a publicAttempt, d settings.DTO, identity settings.RepositoryIdentity, repositorySHA256, main, operation string) bool {
	return a.Identity == identity && a.Home == d.ConfigHome && d.ConfigHomeIdentity != nil && a.HomeIdentity == *d.ConfigHomeIdentity && a.Roots == d.Roots && a.Genesis.RepositorySHA256 == repositorySHA256 && a.Genesis.InitMain == main && a.Genesis.InitOperation == operation && a.Genesis.Primary == d.Lines().Primary && a.Genesis.BoughPrefix == d.Lines().BoughPrefix
}

type publicSetup struct {
	journal  *publicJournal
	services publicBoughServices
	roots    boughpublic.Roots
	created  bool
}

func preparePublicSetup(ctx context.Context, d settings.DTO, identity settings.RepositoryIdentity, result Result, main, operation string, hadCurrent bool, services publicBoughServices) (p *publicSetup, err error) {
	path := filepath.Join(d.Roots.State, publicAttemptName)
	if services.platform != "linux" && services.platform != "darwin" {
		return nil, publicHold(path, "PLATFORM_UNAVAILABLE", true, boughpublic.ErrPublicBoughsUnavailable)
	}
	idRaw, e := state.Encode(identity)
	if e != nil {
		return nil, publicHold(path, "IDENTITY_ENCODING", false, e)
	}
	roots := boughpublic.Roots{Boughs: d.Roots.Boughs, State: d.Roots.State, RepositorySHA256: state.Digest(idRaw)}
	j, e := readPublicJournal(d.Roots.State, true)
	if e != nil && !errors.Is(e, os.ErrNotExist) {
		return nil, publicHold(path, "JOURNAL_UNREADABLE", false, e)
	}
	created := j == nil
	if created {
		if hadCurrent {
			return nil, publicHold(path, "EXISTING_INSTALLATION_WITHOUT_ATTEMPT", false, nil)
		}
		observed, e := services.classify(roots)
		if e != nil || observed != boughpublic.InitNone {
			return nil, publicHold(path, "INITIAL_CUSTODY_NOT_FRESH", false, e)
		}
		w, e := services.witness(ctx, roots.RepositorySHA256)
		if e != nil {
			return nil, witnessPublicHold(path, e)
		}
		id, e := randomPublicID()
		if e != nil {
			_ = w.Close()
			return nil, publicHold(path, "PROJECT_ID", false, e)
		}
		attemptID, e := randomPublicID()
		if e != nil {
			_ = w.Close()
			return nil, publicHold(path, "ATTEMPT_ID", false, e)
		}
		si, e := publicDirectoryIdentity(d.Roots.State)
		if e != nil {
			_ = w.Close()
			return nil, publicHold(path, "STATE_CUSTODY", false, e)
		}
		bi, e := publicDirectoryIdentity(d.Roots.Boughs)
		if e != nil {
			_ = w.Close()
			return nil, publicHold(path, "BOUGHS_CUSTODY", false, e)
		}
		a := publicAttempt{Schema: "kukunochi.public-bough-setup-attempt.v1", ID: attemptID, Version: 1, Identity: identity, Home: d.ConfigHome, HomeIdentity: *d.ConfigHomeIdentity, Roots: d.Roots, StateIdentity: si, BoughsIdentity: bi, Genesis: boughpublic.Genesis{BoughPrefix: d.Lines().BoughPrefix, InitMain: main, InitOperation: operation, Primary: d.Lines().Primary, ProjectID: id, RepositorySHA256: roots.RepositorySHA256, Schema: "kukunochi.bough-genesis.v1"}, BaselineSHA256: "ABSENT", WitnessKind: w.Kind(), Result: result}
		e = w.Recheck()
		if e == nil {
			e = createPublicJournal(a)
		}
		e = errors.Join(e, w.Close())
		if e != nil {
			return nil, publicHold(path, "ATTEMPT_DURABILITY", false, e)
		}
		j, e = readPublicJournal(d.Roots.State, true)
		if e != nil {
			return nil, publicHold(path, "JOURNAL_REOPEN", false, e)
		}
	}
	if !attemptMatches(j.attempt, d, identity, main, operation) {
		_ = j.close()
		return nil, publicHold(path, "ATTEMPT_BINDING", false, nil)
	}
	if !j.done && j.attempt.Result.ProfileReference != result.ProfileReference {
		_ = j.close()
		return nil, publicHold(path, "ATTEMPT_PROFILE_CHANGED", false, nil)
	}
	if j.done && j.origin == nil {
		_ = j.close()
		return nil, publicHold(path, "ORIGIN_CHECKPOINT_MISSING", false, nil)
	}
	return &publicSetup{journal: j, services: services, roots: roots, created: created}, nil
}

func witnessPublicHold(fallback string, err error) error {
	var failure *switchgate.NeverEnrolledError
	if errors.As(err, &failure) {
		return publicHold(failure.Path, failure.Reason+"/"+failure.Check, false, err)
	}
	return publicHold(fallback, "NEVER_ENROLLED_UNPROVEN", false, err)
}

func (p *publicSetup) finish(ctx context.Context, d settings.DTO, guard boughpublic.Held) (err error) {
	j := p.journal
	defer func() {
		if e := j.close(); e != nil {
			err = publicHold(j.path, "JOURNAL_CLOSE", false, errors.Join(err, e))
		}
	}()
	if j.done {
		verifier := newOffDutyVerifier(d, p.services)
		_, fault := boughpublic.ReadSnapshot(ctx, p.roots, verifier)
		if fault != nil {
			if held := verifier.lastStructuredHold(); held != nil {
				return held
			}
			return publicHold(j.path, "ORIGIN_VERIFICATION", false, fault)
		}
		if e := guard.Recheck(); e != nil {
			return publicHold(j.path, "GUARD_RECHECK", false, e)
		}
		return nil
	}
	witnessCloseFailed := false
	defer func() {
		// This is a status disposition, not a reusable action permit. A held
		// intact attempt whose store is still positively NONE cannot have
		// created a public Bough: creation requires durable done/checkpoint.
		var held *ErrPublicBoughsHeld
		var history *switchgate.NeverEnrolledError
		knownHistory := errors.As(err, &history) && history.Reason == "ENROLLMENT_HISTORY"
		if err != nil && !j.done && !knownHistory && !witnessCloseFailed && errors.As(err, &held) && j.recheck() == nil && guard.Recheck() == nil {
			observed, captureErr := p.services.classify(p.roots)
			if captureErr == nil && observed == boughpublic.InitNone {
				copy := *held
				copy.NoPublicBoughEverCreated = true
				err = &copy
			}
		}
	}()
	w, e := p.services.witness(ctx, p.roots.RepositorySHA256)
	if e != nil {
		return witnessPublicHold(j.path, e)
	}
	defer func() {
		if e := w.Close(); e != nil {
			witnessCloseFailed = true
			err = publicHold(j.path, "WITNESS_CLOSE", false, errors.Join(err, e))
		}
	}()
	state, e := p.services.classify(p.roots)
	if e != nil {
		return publicHold(j.path, "INIT_CLASSIFICATION", false, e)
	}
	if !j.started && state != boughpublic.InitNone || j.started && state != boughpublic.InitExactBatchUnanchored && state != boughpublic.InitAnchoredSeq0Exact {
		return publicHold(j.path, "INIT_RETRY_UNCERTAIN", false, nil)
	}
	check := func() error {
		if e := settings.VerifyRepositoryIdentity(d.Roots.Repository, j.attempt.Identity); e != nil {
			return e
		}
		if e := settings.VerifyConfigHome(d); e != nil {
			return e
		}
		baseline, e := kukustate.ReadCurrentProfile(d.Roots.State)
		if e != nil || baseline.ProfileReference != j.attempt.Result.ProfileReference || baseline.InitMain != j.attempt.Genesis.InitMain || baseline.InitOperation != j.attempt.Genesis.InitOperation {
			return errors.New("setup baseline changed")
		}
		return errors.Join(guard.Recheck(), j.recheck(), w.Recheck())
	}
	if e = check(); e != nil {
		return publicHold(j.path, "PRE_INITIALIZE_RECHECK", false, e)
	}
	if e = p.services.hook("before-started"); e != nil {
		return publicHold(j.path, "INTERRUPTED", false, e)
	}
	if !j.started {
		if e = j.append("started", nil); e != nil {
			return publicHold(j.path, "STARTED_DURABILITY", false, e)
		}
	}
	if e = p.services.hook("after-started"); e != nil {
		return publicHold(j.path, "INTERRUPTED", false, e)
	}
	if state != boughpublic.InitAnchoredSeq0Exact {
		if e = check(); e == nil {
			e = p.services.initialize(p.roots, guard, j.attempt.Genesis)
		}
		if e != nil {
			return publicHold(j.path, "INITIALIZE_UNCERTAIN", false, e)
		}
	}
	if e = p.services.hook("after-initialize"); e != nil {
		return publicHold(j.path, "INTERRUPTED", false, e)
	}
	if e = check(); e != nil {
		return publicHold(j.path, "PRE_CONFIRM_RECHECK", false, e)
	}
	checkpoint, e := p.services.confirm(p.roots, j.attempt.Genesis)
	if e != nil {
		return publicHold(j.path, "ORIGIN_CONFIRMATION", false, e)
	}
	r, g, a, valid := checkpoint.Binding()
	anchored, prospective := checkpoint.IndexBytes()
	if !valid || r != p.roots || g != j.attempt.Genesis || a.Sequence != 0 || prospective != "" || anchored == "" {
		return publicHold(j.path, "ORIGIN_BINDING", false, nil)
	}
	if e = check(); e != nil {
		return publicHold(j.path, "PRE_DONE_RECHECK", false, e)
	}
	if e = j.append("done", nil); e != nil {
		return publicHold(j.path, "DONE_DURABILITY", false, e)
	}
	if e = p.services.hook("after-done"); e != nil {
		return publicHold(j.path, "INTERRUPTED", false, e)
	}
	origin := &publicOrigin{ProjectID: g.ProjectID, GenesisSHA256: a.GenesisSHA256, IndexSHA256: a.Index.SHA256, IndexBytes: anchored}
	if e = j.append("checkpoint", origin); e != nil {
		return publicHold(j.path, "CHECKPOINT_DURABILITY", false, e)
	}
	if e := errors.Join(guard.Recheck(), w.Recheck()); e != nil {
		return publicHold(j.path, "FINAL_RECHECK", false, e)
	}
	return nil
}

// SwitchCensus maps the local formation reader's census onto the switch
// contract, field for field. It adds no fact and repairs none: a fault code
// the contract does not know travels unchanged, and the gate reads it as
// unverified. Nothing calls it yet; the enrollment cut is its first caller.
func SwitchCensus(local boughpublic.LocalCensusFacts) *switchgate.LocalCensusFacts {
	mapped := &switchgate.LocalCensusFacts{Complete: local.Complete, Fault: local.Fault, Boughs: make([]switchgate.LocalBoughFacts, 0, len(local.Boughs))}
	for _, bough := range local.Boughs {
		mapped.Boughs = append(mapped.Boughs, switchgate.LocalBoughFacts{
			Bookmark: bough.Bookmark, BoughID: bough.BoughID,
			FormationSHA256: bough.FormationSHA256, Verified: bough.Verified,
		})
	}
	return mapped
}
