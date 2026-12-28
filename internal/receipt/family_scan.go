package receipt

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"syscall"

	"github.com/prismyard/kukunochi/internal/sysport"
)

// PairState is the closed audit_receipt_pair_state vocabulary. It describes
// one sampled local receipt root; it never grants authority to mutate it.
type PairState string

const (
	PairNoLocalEvidence PairState = "NO_LOCAL_EVIDENCE"
	PairClear           PairState = "CLEAR"
	PairHold            PairState = "HOLD"
	PairInvalidRoot     PairState = "INVALID_ROOT"
	PairUnreadable      PairState = "UNREADABLE"
)

// Family is a filename/schema family recognized by the source guard. Trunk
// generation has three schema versions but remains one transaction family.
type Family string

const (
	FamilyDefaultDetach     Family = "default-detach"
	FamilyArchiveDetach     Family = "default-archive-detach-20261006"
	FamilyDefaultRepair     Family = "default-repair"
	FamilyProjectionRefresh Family = "default-projection-refresh"
	FamilyTrunkGeneration   Family = "trunk-generation"
	FamilyLocalRef          Family = "kuku-local-ref"
)

// RecordKind identifies one half of a receipt pair.
type RecordKind string

const (
	IntentRecord   RecordKind = "intent"
	TerminalRecord RecordKind = "terminal"
)

// RootRecord is one direct, regular, no-follow file sampled through the held
// receipt-root descriptor. Raw is exact: pair digests bind these bytes, not a
// decoded or re-encoded value.
type RootRecord struct {
	Name string
	Raw  []byte
}

// RootSnapshot is a descriptor-rooted inventory. Records contains only names
// ending in .intent.json or .terminal.json; unrelated root entries are
// deliberately ignored, as they are by the source guard's qualified globs.
type RootSnapshot struct {
	// Set only by readers that sampled the whole directory. Validation
	// of an isolated pair cannot assert absence from the full root.
	fullRoot bool
	Root     string
	State    PairState
	Records  []RootRecord
	scanErr  error
}

// Pair groups the two exact files whose basename is their transaction ID.
// Classification does not imply either record is valid.
type Pair struct {
	Family      Family
	Transaction string
	Intent      RootRecord
	Terminal    RootRecord
	Settlement  RootRecord
}

var (
	ErrReceiptRootUnreadable = errors.New("receipt root could not be sampled")
	ErrReceiptRecordUnsafe   = errors.New("receipt evidence is not a direct regular file")
	ErrReceiptInventory      = errors.New("receipt evidence inventory is not a recognized complete pair set")
)

// ReadRootSnapshot samples root without creating it and without following a
// root or evidence-file symlink. A zero maxRecordBytes means no policy cap;
// a positive cap fails closed before allocating beyond that many bytes.
//
// Root replacement between lstat and open is detected by comparing the path
// observation with the opened descriptor. The descriptor remains held while
// every evidence file is opened relative to it.
func ReadRootSnapshot(root string, maxRecordBytes int64) (RootSnapshot, error) {
	snapshot := RootSnapshot{Root: root, fullRoot: true}
	info, err := os.Lstat(root)
	if errors.Is(err, os.ErrNotExist) {
		snapshot.State = PairNoLocalEvidence
		return snapshot, nil
	}
	if err != nil {
		snapshot.State = PairUnreadable
		return snapshot, fmt.Errorf("%w: lstat root: %v", ErrReceiptRootUnreadable, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		snapshot.State = PairInvalidRoot
		return snapshot, nil
	}

	fd, err := syscall.Open(root, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		snapshot.State = PairUnreadable
		return snapshot, fmt.Errorf("%w: open root: %v", ErrReceiptRootUnreadable, err)
	}
	directory := os.NewFile(uintptr(fd), root)
	if directory == nil {
		_ = syscall.Close(fd)
		snapshot.State = PairUnreadable
		return snapshot, fmt.Errorf("%w: retain root descriptor", ErrReceiptRootUnreadable)
	}
	defer directory.Close()

	opened, err := directory.Stat()
	if err != nil || !opened.IsDir() || !os.SameFile(info, opened) {
		snapshot.State = PairInvalidRoot
		return snapshot, nil
	}
	names, err := directory.Readdirnames(-1)
	if err != nil {
		snapshot.State = PairUnreadable
		return snapshot, fmt.Errorf("%w: list root: %v", ErrReceiptRootUnreadable, err)
	}
	sort.Strings(names)
	for _, name := range names {
		if !EvidenceName(name) {
			continue
		}
		raw, err := readRootRecord(fd, name, maxRecordBytes)
		if err != nil {
			snapshot.State = PairHold
			snapshot.scanErr = err
			return snapshot, err
		}
		snapshot.Records = append(snapshot.Records, RootRecord{Name: name, Raw: raw})
	}
	if len(snapshot.Records) == 0 {
		snapshot.State = PairNoLocalEvidence
	} else {

		snapshot.State = PairHold
	}
	return snapshot, nil
}

// EvidenceName classifies direct receipt-root entries using the source guard's
// evidence globs. Matching a name does not validate its type or contents.
func EvidenceName(name string) bool {
	return strings.HasSuffix(name, ".intent.json") || strings.HasSuffix(name, ".terminal.json")
}

func readRootRecord(rootFD int, name string, maxRecordBytes int64) ([]byte, error) {
	fd, err := sysport.Openat(rootFD, name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrReceiptRecordUnsafe, name, err)
	}
	file := os.NewFile(uintptr(fd), name)
	if file == nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("%w: %s: retain descriptor", ErrReceiptRecordUnsafe, name)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || !localEvidenceSingleLink(name, info) {
		return nil, fmt.Errorf("%w: %s", ErrReceiptRecordUnsafe, name)
	}
	if maxRecordBytes > 0 && info.Size() > maxRecordBytes {
		return nil, fmt.Errorf("%w: %s: size %d exceeds %d", ErrReceiptRecordUnsafe, name, info.Size(), maxRecordBytes)
	}
	reader := io.Reader(file)
	if maxRecordBytes > 0 {
		reader = io.LimitReader(file, maxRecordBytes+1)
	}
	raw, err := io.ReadAll(reader)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrReceiptRootUnreadable, name, err)
	}
	if maxRecordBytes > 0 && int64(len(raw)) > maxRecordBytes {
		return nil, fmt.Errorf("%w: %s: grew beyond %d", ErrReceiptRecordUnsafe, name, maxRecordBytes)
	}
	after, err := file.Stat()
	if err != nil || int64(len(raw)) != info.Size() || !stableRecordSample(info, after) {
		return nil, fmt.Errorf("%w: %s: changed or short-read while sampled", ErrReceiptRecordUnsafe, name)
	}
	return raw, nil
}

// A local publication interrupted between link and unlink leaves the final
// name and a temporary alias. Stable link counts across samples alone would
// accept that incomplete publication. Apply the same rule to the original
// local records and to any settlement, without changing other families.
func localEvidenceSingleLink(name string, info os.FileInfo) bool {
	family, _, _, _ := classifyRecordName(name)
	if family != FamilyLocalRef {
		return true
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Nlink == 1
}

func stableRecordSample(before, after os.FileInfo) bool {
	if before == nil || after == nil || !before.Mode().IsRegular() || !after.Mode().IsRegular() ||
		!os.SameFile(before, after) || before.Size() != after.Size() || before.Mode() != after.Mode() ||
		!before.ModTime().Equal(after.ModTime()) {
		return false
	}
	beforeStat, beforeOK := before.Sys().(*syscall.Stat_t)
	afterStat, afterOK := after.Sys().(*syscall.Stat_t)
	return beforeOK && afterOK &&
		beforeStat.Dev == afterStat.Dev && beforeStat.Ino == afterStat.Ino &&
		beforeStat.Mode == afterStat.Mode && beforeStat.Nlink == afterStat.Nlink &&
		beforeStat.Uid == afterStat.Uid && beforeStat.Gid == afterStat.Gid &&
		beforeStat.Size == afterStat.Size &&
		sysport.Mtim(beforeStat).Sec == sysport.Mtim(afterStat).Sec && sysport.Mtim(beforeStat).Nsec == sysport.Mtim(afterStat).Nsec &&
		sysport.Ctim(beforeStat).Sec == sysport.Ctim(afterStat).Sec && sysport.Ctim(beforeStat).Nsec == sysport.Ctim(afterStat).Nsec
}

// ClassifyPairs enforces the complete recognized root-level filename set,
// refuses orphan terminals and unresolved intents, and returns deterministic
// transaction order. It does not parse JSON or validate pair relations.
func ClassifyPairs(snapshot RootSnapshot) ([]Pair, error) {
	if snapshot.State == PairNoLocalEvidence && len(snapshot.Records) == 0 {
		return nil, nil
	}
	type halves struct {
		family     Family
		intent     RootRecord
		terminal   RootRecord
		settlement RootRecord
		hasI       bool
		hasT       bool
	}
	byTransaction := make(map[string]halves)
	for _, record := range snapshot.Records {
		family, transaction, kind, ok := classifyRecordName(record.Name)
		if !ok {
			return nil, fmt.Errorf("%w: unrecognized evidence file %q", ErrReceiptInventory, record.Name)
		}
		entry := byTransaction[transaction]
		if entry.family != "" && entry.family != family {
			return nil, fmt.Errorf("%w: transaction %q crosses families", ErrReceiptInventory, transaction)
		}
		entry.family = family
		switch kind {
		case settlementRecord:
			if entry.settlement.Name != "" {
				return nil, fmt.Errorf("%w: duplicate settlement", ErrReceiptInventory)
			}
			entry.settlement = record
		case IntentRecord:
			if entry.hasI {
				return nil, fmt.Errorf("%w: duplicate intent %q", ErrReceiptInventory, record.Name)
			}
			entry.intent, entry.hasI = record, true
		case TerminalRecord:
			if entry.hasT {
				return nil, fmt.Errorf("%w: duplicate terminal %q", ErrReceiptInventory, record.Name)
			}
			entry.terminal, entry.hasT = record, true
		}
		byTransaction[transaction] = entry
	}
	transactions := make([]string, 0, len(byTransaction))
	for transaction := range byTransaction {
		transactions = append(transactions, transaction)
	}
	sort.Strings(transactions)
	pairs := make([]Pair, 0, len(transactions))
	for _, transaction := range transactions {
		entry := byTransaction[transaction]
		if !entry.hasI || !entry.hasT {
			return nil, fmt.Errorf("%w: transaction %q has intent=%t terminal=%t", ErrReceiptInventory, transaction, entry.hasI, entry.hasT)
		}
		pairs = append(pairs, Pair{
			Family:      entry.family,
			Transaction: transaction,
			Intent:      entry.intent,
			Terminal:    entry.terminal, Settlement: entry.settlement,
		})
	}
	return pairs, nil
}

func classifyRecordName(name string) (Family, string, RecordKind, bool) {
	kind := IntentRecord
	suffix := ".intent.json"
	if strings.HasSuffix(name, ".terminal.json") {
		kind, suffix = TerminalRecord, ".terminal.json"
	} else if !strings.HasSuffix(name, suffix) {
		return "", "", "", false
	}
	transaction := strings.TrimSuffix(name, suffix)
	if kind == TerminalRecord && strings.HasPrefix(transaction, settlementPrefix) {
		id := string(FamilyLocalRef) + "-" + strings.TrimPrefix(transaction, settlementPrefix)
		if localTransactionID(id) {
			return FamilyLocalRef, id, settlementRecord, true
		}
	}
	for _, candidate := range []Family{
		FamilyDefaultDetach,
		FamilyArchiveDetach,
		FamilyDefaultRepair,
		FamilyProjectionRefresh,
		FamilyTrunkGeneration,
		FamilyLocalRef,
	} {
		if strings.HasPrefix(transaction, string(candidate)+"-") {
			return candidate, transaction, kind, true
		}
	}
	if installedEvidence != nil && transaction == installedEvidence.transaction() {
		return installedEvidence.family(), transaction, kind, true
	}
	return "", "", "", false
}
