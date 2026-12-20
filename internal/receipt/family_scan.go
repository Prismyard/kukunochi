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

type PairState string

const (
	PairNoLocalEvidence PairState = "NO_LOCAL_EVIDENCE"
	PairClear           PairState = "CLEAR"
	PairHold            PairState = "HOLD"
	PairInvalidRoot     PairState = "INVALID_ROOT"
	PairUnreadable      PairState = "UNREADABLE"
)

type Family string

const (
	FamilyDefaultDetach     Family = "default-detach"
	FamilyArchiveDetach     Family = "default-archive-detach-20261006"
	FamilyDefaultRepair     Family = "default-repair"
	FamilyProjectionRefresh Family = "default-projection-refresh"
	FamilyTrunkGeneration   Family = "trunk-generation"
	FamilyLocalRef          Family = "kuku-local-ref"
)

type RecordKind string

const (
	IntentRecord   RecordKind = "intent"
	TerminalRecord RecordKind = "terminal"
)

type RootRecord struct {
	Name string
	Raw  []byte
}

type RootSnapshot struct {
	Root    string
	State   PairState
	Records []RootRecord
	scanErr error
}

type Pair struct {
	Family      Family
	Transaction string
	Intent      RootRecord
	Terminal    RootRecord
}

var (
	ErrReceiptRootUnreadable = errors.New("receipt root could not be sampled")
	ErrReceiptRecordUnsafe   = errors.New("receipt evidence is not a direct regular file")
	ErrReceiptInventory      = errors.New("receipt evidence inventory is not a recognized complete pair set")
)

func ReadRootSnapshot(root string, maxRecordBytes int64) (RootSnapshot, error) {
	snapshot := RootSnapshot{Root: root}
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
	if err != nil || !info.Mode().IsRegular() {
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

func ClassifyPairs(snapshot RootSnapshot) ([]Pair, error) {
	if snapshot.State == PairNoLocalEvidence && len(snapshot.Records) == 0 {
		return nil, nil
	}
	type halves struct {
		family   Family
		intent   RootRecord
		terminal RootRecord
		hasI     bool
		hasT     bool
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
			Terminal:    entry.terminal,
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
	return "", "", "", false
}

