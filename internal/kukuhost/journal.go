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
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/prismyard/kukunochi/internal/state"
)

const (
	maxJournalRecord       = 16 << 10
	journalVersion         = 1
	journalVersionRecovery = 2
	pendingName            = ".stones-request.pending"
)

type journalPhase string

const (
	phaseReceived journalPhase = "received"
	phaseAdmitted journalPhase = "admitted"
	phaseIntent   journalPhase = "intent"
	phaseTerminal journalPhase = "terminal"
)

// A record carries the wire Result and, beside it, the host-local facts reconciliation needs. The repository
// identity and the fence flag belong to the intent, the identity and the operator to a RECONCILED terminal, and no
// other record carries any of them. The version follows the content: 1 for every shape that existed before
// reconciliation, 2 for the shapes that carry any of these fields or recovery evidence.
type journalRecord struct {
	Version            int    `json:"version"`
	Result             Result `json:"result"`
	RepositoryIdentity string `json:"repository_identity,omitempty"`
	MoverFenced        bool   `json:"mover_fenced,omitempty"`
	Operator           string `json:"operator,omitempty"`
}

func (r journalRecord) wantVersion() int {
	if r.Result.Recovery != nil || r.RepositoryIdentity != "" || r.MoverFenced || r.Operator != "" {
		return journalVersionRecovery
	}
	return journalVersion
}

func validIdentity(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func (r journalRecord) validateExtras(phase journalPhase) error {
	switch {
	case phase == phaseIntent:

		if r.Operator != "" || r.MoverFenced != (r.RepositoryIdentity != "") {
			return errors.New("invalid host-local fields on an intent record")
		}
	case phase == phaseTerminal && r.Result.State == Reconciled:
		if r.MoverFenced || r.RepositoryIdentity == "" || !portableToken(r.Operator, 64) {
			return errors.New("invalid host-local fields on a reconciled record")
		}
	default:
		if r.MoverFenced || r.RepositoryIdentity != "" || r.Operator != "" {
			return errors.New("unexpected host-local fields on a record")
		}
	}
	if r.RepositoryIdentity != "" && !validIdentity(r.RepositoryIdentity) {
		return errors.New("invalid repository identity")
	}
	return nil
}

type journal struct {
	path     string
	identity os.FileInfo
}

func openJournal(path string) (journal, error) {
	writer, err := state.OpenWriter(path, nil)
	if err != nil {
		return journal{}, err
	}
	root, info, err := state.OpenReadRoot(path)
	if err == nil {

		parent, _, openErr := state.OpenReadRoot(filepath.Dir(path))
		if openErr == nil {
			openErr = errors.Join(syncJournalParent(parent), parent.Close())
		}
		err = errors.Join(openErr, writer.Recheck(), root.Close())
	}
	if err = errors.Join(err, writer.Close()); err != nil {
		return journal{}, err
	}
	return journal{path: path, identity: info}, nil
}

// Inspect the final name relative to its already configured private parent.
// Only a missing child of that physical parent proves an absent journal.
func existingJournal(path string) (j journal, err error) {
	parentPath := filepath.Dir(path)
	parent, before, err := state.OpenReadRoot(parentPath)
	if err != nil {
		return journal{}, err
	}
	defer func() {
		if closeErr := parent.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()
	if !ownedInfo(before, false) || before.Mode().Perm()&0077 != 0 {
		return journal{}, errors.New("Stones journal parent is not private")
	}
	info, lookupErr := parent.Lstat(filepath.Base(path))
	reopened, named, err := state.OpenReadRoot(parentPath)
	if err != nil {
		return journal{}, err
	}
	if err := reopened.Close(); err != nil {
		return journal{}, err
	}
	if !os.SameFile(before, named) || before.Mode() != named.Mode() || !ownedInfo(named, false) {
		return journal{}, state.ErrRootIdentityChanged
	}
	if errors.Is(lookupErr, os.ErrNotExist) {
		return journal{}, ErrNotFound
	}
	if lookupErr != nil {
		return journal{}, lookupErr
	}

	if err := syncJournalParent(parent); err != nil {
		return journal{}, err
	}
	return journal{path: path, identity: info}, nil
}

func syncJournalParent(parent *os.Root) error {
	dir, err := parent.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}

// Cooperating host invocations lock the directory inode itself. Opening "."
// for each transaction gives flock independent ownership across goroutines,
// Service handles and processes. A process exit releases the descriptor.
type lockedJournal struct {
	root   *os.Root
	dir    *os.File
	store  *state.Store
	locked bool
	// keepLock is set when a ref mover could not be confirmed gone: it may still hold this lock through its
	// inherited copy of the descriptor, so close must not unlock through ours.
	keepLock bool
}

func (j journal) lock(ctx context.Context) (*lockedJournal, error) {
	store, err := state.OpenExistingWriter(j.path, nil)
	if err != nil {
		return nil, err
	}
	root, info, err := state.OpenReadRoot(j.path)
	if err != nil {
		return nil, errors.Join(err, store.Close())
	}
	if !os.SameFile(info, j.identity) {
		return nil, errors.Join(state.ErrRootIdentityChanged, root.Close(), store.Close())
	}
	dir, err := root.Open(".")
	if err != nil {
		return nil, errors.Join(err, root.Close(), store.Close())
	}
	tx := &lockedJournal{root: root, dir: dir, store: store}
	for {
		if err = ctx.Err(); err != nil {
			break
		}
		err = syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(10 * time.Millisecond):
		}
	}
	if err == nil {
		tx.locked = true
		// Join both independently obtained roots to the configured name again
		// after waiting. Keep this descriptor for every replace and fsync.
		var named os.FileInfo
		var check *os.Root
		check, named, err = state.OpenReadRoot(j.path)
		if err == nil {
			err = errors.Join(check.Close(), store.Recheck())
			if !os.SameFile(info, named) {
				err = errors.Join(err, state.ErrRootIdentityChanged)
			}
		}
	}
	if err == nil {

		err = tx.healLinkedPending()
	}
	if err != nil {
		return nil, errors.Join(err, tx.close())
	}
	return tx, nil
}

func (tx *lockedJournal) close() error {
	var unlockErr error
	if tx.locked && !tx.keepLock {
		unlockErr = syscall.Flock(int(tx.dir.Fd()), syscall.LOCK_UN)
	}
	return errors.Join(unlockErr, tx.dir.Close(), tx.root.Close(), tx.store.Close())
}

func phaseName(requestHash string, phase journalPhase) string {
	return "request-" + requestHash + "." + string(phase) + ".json"
}

func requestHash(requestID string) string {
	return state.Digest([]byte(requestID))
}

func parsePhaseName(name string) (hash string, phase journalPhase, ok bool) {
	rest, hasPrefix := strings.CutPrefix(name, "request-")
	if !hasPrefix {
		return "", "", false
	}
	for _, candidate := range []journalPhase{phaseReceived, phaseAdmitted, phaseIntent, phaseTerminal} {
		suffix := "." + string(candidate) + ".json"
		if h, found := strings.CutSuffix(rest, suffix); found && state.Hex(h, 64) {
			return h, candidate, true
		}
	}
	return "", "", false
}

func phaseForState(st State) (journalPhase, error) {
	switch st {
	case Received:
		return phaseReceived, nil
	case Admitted:
		return phaseAdmitted, nil
	case Uncertain:
		return phaseIntent, nil
	case Landed, Refused, Reconciled:
		return phaseTerminal, nil
	default:
		return "", errors.New("unknown host result state")
	}
}

func (tx *lockedJournal) readVerifiedRecord(name, hash, wantID string, phase journalPhase) (journalRecord, bool, error) {
	raw, err := tx.store.Read(name, maxJournalRecord)
	if errors.Is(err, os.ErrNotExist) {
		return journalRecord{}, false, nil
	}
	if err != nil {
		return journalRecord{}, false, err
	}
	var record journalRecord
	if err := json.Unmarshal(raw, &record); err != nil {
		return journalRecord{}, false, fmt.Errorf("invalid host journal %s: %w", name, err)
	}
	canonical, err := json.Marshal(record)
	if err != nil || !bytes.Equal(canonical, raw) || record.Version != record.wantVersion() {
		return journalRecord{}, false, fmt.Errorf("noncanonical host record %s", name)
	}
	actualPhase, err := phaseForState(record.Result.State)
	if err != nil || actualPhase != phase {
		return journalRecord{}, false, fmt.Errorf("host phase mismatch in %s", name)
	}
	if err := record.validateExtras(phase); err != nil {
		return journalRecord{}, false, fmt.Errorf("%w in %s", err, name)
	}
	if wantID != "" && record.Result.Submission.RequestID != wantID {
		return journalRecord{}, false, fmt.Errorf("misbound host record %s", name)
	}
	if requestHash(record.Result.Submission.RequestID) != hash {
		return journalRecord{}, false, fmt.Errorf("request hash mismatch in %s", name)
	}
	if err := record.Result.Validate(); err != nil {
		return journalRecord{}, false, err
	}

	if err := tx.store.ConfirmDurable(name, raw); err != nil {
		return journalRecord{}, false, err
	}
	return record, true, nil
}

func (tx *lockedJournal) readVerifiedPhase(name, hash, wantID string, phase journalPhase) (Result, bool, error) {
	record, found, err := tx.readVerifiedRecord(name, hash, wantID, phase)
	return record.Result, found, err
}

func (tx *lockedJournal) read(id string) (Result, error) {
	return tx.readHash(requestHash(id), id)
}

func (tx *lockedJournal) readHash(hash, wantID string) (Result, error) {
	received, hasReceived, err := tx.readVerifiedPhase(phaseName(hash, phaseReceived), hash, wantID, phaseReceived)
	if err != nil {
		return Result{}, err
	}
	admitted, hasAdmitted, err := tx.readVerifiedPhase(phaseName(hash, phaseAdmitted), hash, wantID, phaseAdmitted)
	if err != nil {
		return Result{}, err
	}
	intentRecord, hasIntent, err := tx.readVerifiedRecord(phaseName(hash, phaseIntent), hash, wantID, phaseIntent)
	if err != nil {
		return Result{}, err
	}
	terminalRecord, hasTerminal, err := tx.readVerifiedRecord(phaseName(hash, phaseTerminal), hash, wantID, phaseTerminal)
	if err != nil {
		return Result{}, err
	}
	intent, terminal := intentRecord.Result, terminalRecord.Result
	if !hasReceived && !hasAdmitted && !hasIntent && !hasTerminal {
		return Result{}, ErrNotFound
	}
	if !hasReceived {
		return Result{}, errors.New("incomplete host journal history: missing RECEIVED record")
	}
	latest := received
	checkConsistent := func(r Result) error {
		if r.Submission != received.Submission || r.Fingerprint != received.Fingerprint {
			return errors.New("inconsistent submission binding across host journal history")
		}
		return nil
	}
	if hasAdmitted {
		if err := checkConsistent(admitted); err != nil {
			return Result{}, err
		}
		latest = admitted
	}
	if hasIntent {
		if !hasAdmitted {
			return Result{}, errors.New("incomplete host journal history: UNCERTAIN intent without ADMITTED record")
		}
		if err := checkConsistent(intent); err != nil {
			return Result{}, err
		}
		latest = intent
	}
	if hasTerminal {
		if err := checkConsistent(terminal); err != nil {
			return Result{}, err
		}
		if (terminal.State == Landed || terminal.State == Reconciled) && (!hasAdmitted || !hasIntent) {
			return Result{}, fmt.Errorf("incomplete host journal history: %s without ADMITTED and UNCERTAIN intent", terminal.State)
		}
		if terminal.State == Reconciled && (intentRecord.RepositoryIdentity == "" || terminalRecord.RepositoryIdentity != intentRecord.RepositoryIdentity) {
			return Result{}, errors.New("host journal reconciliation is not bound to its intent's repository")
		}
		if hasIntent && (terminal.PolicyDigest != intent.PolicyDigest || !slices.Equal(terminal.CheckIDs, intent.CheckIDs)) {
			return Result{}, errors.New("host journal terminal policy differs from UNCERTAIN intent")
		}
		latest = terminal
	}
	return latest, nil
}

// scanHold rejects new progress on the designated line while any other request is
// UNCERTAIN, with a *LineBlocked that names the first blocker for the host's own use.
// A damaged history is a hard error naming it, never a hold.
func (tx *lockedJournal) scanHold(excludeHash string) error {
	ids, err := tx.uncertainRequests(excludeHash)
	if err != nil {
		return err
	}
	if len(ids) > 0 {
		return &LineBlocked{Blocker: ids[0], Count: len(ids)}
	}
	return nil
}

// uncertainRequests verifies all retained request histories in this journal, except
// excludeHash, and returns the request IDs whose latest state is UNCERTAIN in hash order.
// Every history is read before anything is reported.
func (tx *lockedJournal) uncertainRequests(excludeHash string) ([]string, error) {
	if err := tx.store.Recheck(); err != nil {
		return nil, err
	}
	dir, err := tx.root.Open(".")
	if err != nil {
		return nil, err
	}
	names, readErr := dir.Readdirnames(-1)
	closeErr := dir.Close()
	if readErr != nil || closeErr != nil {
		return nil, errors.Join(readErr, closeErr)
	}
	hashes := make(map[string]bool)
	for _, name := range names {
		if name == pendingName {
			continue
		}
		hash, _, ok := parsePhaseName(name)
		if !ok {
			return nil, fmt.Errorf("unexpected entry in host journal: %s", name)
		}
		hashes[hash] = true
	}
	ordered := make([]string, 0, len(hashes))
	for hash := range hashes {
		if hash != excludeHash {
			ordered = append(ordered, hash)
		}
	}
	sort.Strings(ordered)
	var uncertain []string
	for _, hash := range ordered {
		latest, err := tx.readHash(hash, "")
		if err != nil {
			return nil, fmt.Errorf("damaged host journal history request-%s: %w", hash, err)
		}
		if latest.State == Uncertain {
			uncertain = append(uncertain, latest.Submission.RequestID)
		}
	}
	if err := tx.store.Recheck(); err != nil {
		return nil, err
	}
	return uncertain, nil
}

// Only one writer owns this private staging name. A crash may leave it before
// linking (one link, no published state) or between Link and Remove (two links of
// ONE inode: the pending name and the published phase). The second case is accepted
// only with an exact public sibling, the same rule the state package applies to its
// own pending publications; the pending name is then removed and the sibling
// confirmed. Anything else stays unsafe. It never authorizes a ref operation.
func (tx *lockedJournal) discardPending() error {
	info, err := tx.root.Lstat(pendingName)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || st.Uid != uint32(os.Geteuid()) {
		return errors.New("unsafe pending host record")
	}

	private := info.Mode()&^os.FileMode(0600) == 0
	switch {
	case st.Nlink == 1 && (private || info.Mode() == 0444):
	case st.Nlink == 2 && info.Mode() == 0444:
	default:
		return errors.New("unsafe pending host record")
	}
	sibling := ""
	if st.Nlink == 2 {
		if sibling, err = tx.exactPhaseSibling(info); err != nil {
			return err
		}
		if sibling == "" {
			return errors.New("unsafe pending host record: no exact public phase sibling")
		}
	}
	if err := tx.root.Remove(pendingName); err != nil {
		return err
	}
	if sibling == "" {
		return nil
	}
	return tx.verifyHealed(sibling)
}

// healLinkedPending is the lock-time half of the cure. It resolves ONLY the shape a publisher death between Link
// and Remove leaves behind: a regular pending name with two links, one of which is an exact public phase record.
// Every other pending oddity is left exactly as it was: reads do not depend on it, and write still refuses it.
func (tx *lockedJournal) healLinkedPending() error {
	info, err := tx.root.Lstat(pendingName)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || st.Nlink != 2 {
		return nil
	}
	sibling, err := tx.exactPhaseSibling(info)
	if err != nil || sibling == "" {
		return err
	}
	return tx.discardPending()
}

// exactPhaseSibling names the one directory entry that is the same file as the
// pending name and is itself a well-formed, private, published phase record. It
// returns "" (and no error) when there is no such entry, or when the entry's
// identity or multiplicity is unsafe; only I/O failures are errors.
func (tx *lockedJournal) exactPhaseSibling(pending os.FileInfo) (string, error) {
	dir, err := tx.root.Open(".")
	if err != nil {
		return "", err
	}
	names, readErr := dir.Readdirnames(-1)
	closeErr := dir.Close()
	if readErr != nil || closeErr != nil {
		return "", errors.Join(readErr, closeErr)
	}
	sort.Strings(names)
	sibling := ""
	for _, name := range names {
		if name == pendingName {
			continue
		}
		if _, _, ok := parsePhaseName(name); !ok {
			continue
		}
		candidate, err := tx.root.Lstat(name)
		if err != nil {
			return "", err
		}
		if !os.SameFile(pending, candidate) {
			continue
		}
		st, ok := candidate.Sys().(*syscall.Stat_t)
		if !ok || !candidate.Mode().IsRegular() || candidate.Mode() != 0444 || st.Uid != uint32(os.Geteuid()) {
			return "", nil
		}
		if sibling != "" {
			return "", nil
		}
		sibling = name
	}
	return sibling, nil
}

// verifyHealed reads the sibling back once its second link is gone (state.Read needs one link), with the same
// reader every query uses: canonical bytes, version, the phase and the request hash that the file's NAME claims,
// a valid result, and a durable directory entry. The pending name is gone either way. A sibling whose record does
// not match its name is an error naming the file, never a heal: the damaged phase stays where it is, and every
// verified read of it fails loudly.
func (tx *lockedJournal) verifyHealed(name string) error {
	hash, phase, ok := parsePhaseName(name)
	if !ok {
		return fmt.Errorf("healed host journal phase %s has no phase name", name)
	}
	_, found, err := tx.readVerifiedPhase(name, hash, "", phase)
	if err != nil {
		return fmt.Errorf("healed host journal phase %s failed verification: %w", name, err)
	}
	if !found {
		return fmt.Errorf("healed host journal phase %s vanished", name)
	}
	return nil
}

// Publish each phase atomically as a new 0444 no-overwrite record using hard
// link creation, preserving full request chronology without silent replacement.
func (tx *lockedJournal) write(result Result) error {
	return tx.writeRecord(journalRecord{Result: result})
}

// writeRecord publishes one phase record. The version follows the record's content, and a record whose own shape the
// reader would refuse (the result, and the host-local fields for its phase) is refused here first. The rules that bind
// one record to another (a RECONCILED terminal to its intent, say) live in readHash and in Reconcile's guards.
func (tx *lockedJournal) writeRecord(record journalRecord) error {
	result := record.Result
	if err := result.Validate(); err != nil {
		return err
	}
	phase, err := phaseForState(result.State)
	if err != nil {
		return err
	}
	if err := record.validateExtras(phase); err != nil {
		return err
	}
	record.Version = record.wantVersion()
	name := phaseName(requestHash(result.Submission.RequestID), phase)
	raw, err := json.Marshal(record)
	if err != nil || len(raw) > maxJournalRecord {
		return errors.New("host record exceeds its format bound")
	}
	if err := tx.store.Recheck(); err != nil {
		return err
	}
	if err := tx.discardPending(); err != nil {
		return err
	}
	if _, err := tx.root.Lstat(name); err == nil {
		return fmt.Errorf("refusing overwrite of existing host journal phase %s: %w", name, os.ErrExist)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := tx.root.OpenFile(pendingName, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	if _, err = f.Write(raw); err == nil {
		err = f.Chmod(0444)
	}
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err := tx.root.Link(pendingName, name); err != nil {
		return err
	}
	if err := tx.root.Remove(pendingName); err != nil {
		return err
	}
	return tx.store.ConfirmDurable(name, raw)
}
