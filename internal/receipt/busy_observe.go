package receipt

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/state"
)

const (
	busyEntryLimit    = 32768
	busyRecordLimit   = 16 << 20
	busySnapshotLimit = 256 << 20
)

// ObserveFamilies requires continuous caller-owned generation exclusion. It
// neither takes a second lease nor opens a writer. Each transaction counts
// once, including any validated generation intents awaiting a terminal.
// Pending IDs indicate incomplete evidence, not proof of a running writer.
func ObserveFamilies(ctx context.Context, root string, policy ValidationPolicy) (map[string]int, []string, error) {
	counts, pending, _, err := ObserveFamiliesWithSnapshot(ctx, root, policy)
	return counts, pending, err
}

// ObserveFamiliesWithSnapshot passes the very same validated raw records to
// the caller for a reconciliation join under the same generation and queue
// locks. A failed sample never returns a partial snapshot.
func ObserveFamiliesWithSnapshot(ctx context.Context, root string, policy ValidationPolicy) (map[string]int, []string, RootSnapshot, error) {
	return observeFamilies(ctx, root, policy, nil)
}

// LegacyPendingEvidence is supplied by a caller that has authenticated the
// complete historical documents and their independent pins. All three file
// digests cover exact bytes including final LF. The checkpoint is the refused
// predecessor named by the intent, not a refreshed historical-link checkpoint.
type LegacyPendingEvidence struct {
	Pins                                           LegacyPendingPins
	Checkpoint, Intent, Terminal                   []byte
	CheckpointSHA256, IntentSHA256, TerminalSHA256 string
	TransactionID                                  string
}

// ObserveRetainedFamiliesWithSnapshot requires the same continuous generation
// and queue locks as ObserveFamiliesWithSnapshot. This distinct entry also
// requires a current caller-bound proof for the entire retained cohort. It
// cannot authenticate its caller, settle an intent, or authorize a transition.
func ObserveRetainedFamiliesWithSnapshot(ctx context.Context, root string, policy ValidationPolicy, evidence LegacyPendingEvidence) (map[string]int, []string, RootSnapshot, error) {
	if ctx == nil {
		return nil, nil, RootSnapshot{}, errLegacyPending
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, RootSnapshot{}, err
	}
	extras, err := evidence.membership(ctx, root, policy)
	if err != nil {
		return nil, nil, RootSnapshot{}, err
	}
	return observeFamilies(ctx, root, policy, &retainedPending{pins: evidence.Pins, extras: extras})
}

type retainedPending struct {
	pins   LegacyPendingPins
	extras []byte
}

func observeFamilies(ctx context.Context, root string, policy ValidationPolicy, retained *retainedPending) (map[string]int, []string, RootSnapshot, error) {
	if ctx == nil || (policy.ReceiptRoot != "" && policy.ReceiptRoot != root) {
		return nil, nil, RootSnapshot{}, errors.New("invalid receipt observation context or root")
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, RootSnapshot{}, err
	}
	before, err := sampleExistingLease(root)
	if err != nil {
		return nil, nil, RootSnapshot{}, err
	}
	snapshot, err := busySnapshot(ctx, root, before, retained)
	if err != nil {
		return nil, nil, RootSnapshot{}, err
	}
	counts, pending, err := busyTransactions(ctx, snapshot, policy.normalized(snapshot))
	if err != nil {
		return nil, nil, RootSnapshot{}, err
	}
	after, err := sampleExistingLease(root)
	if err != nil {
		return nil, nil, RootSnapshot{}, err
	}
	if before != after {
		return nil, nil, RootSnapshot{}, errors.New("receipt directory or lock changed during observation")
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, RootSnapshot{}, err
	}
	return counts, pending, snapshot, nil
}

func busySnapshot(ctx context.Context, path string, expected existingLeaseSample, retained *retainedPending) (snapshot RootSnapshot, err error) {
	root, info, err := state.OpenReadRoot(path)
	if err != nil {
		return snapshot, err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	if id, ok := existingLeaseObject(info, os.ModeDir|0700); !ok || id != expected.root {
		return snapshot, errors.New("receipt root changed on open")
	}
	dir, err := root.Open(".")
	if err != nil {
		return snapshot, err
	}
	defer func() { err = errors.Join(err, dir.Close()) }()
	snapshot = RootSnapshot{Root: path, State: PairHold, fullRoot: true}
	remaining := int64(busySnapshotLimit)
	seen := map[string]bool{}
	samples := map[string]os.FileInfo{}
	var residue []LegacyPendingSample
	for {
		if err := ctx.Err(); err != nil {
			return snapshot, err
		}
		names, readErr := dir.Readdirnames(128)
		if readErr != nil && readErr != io.EOF {
			return snapshot, readErr
		}
		for _, name := range names {
			if err := ctx.Err(); err != nil {
				return snapshot, err
			}
			if len(seen) >= busyEntryLimit || seen[name] {
				return snapshot, errors.New("ambiguous or excessive receipt inventory")
			}
			seen[name] = true
			info, err := root.Lstat(name)
			if err != nil {
				return snapshot, err
			}
			if retained != nil && strings.HasPrefix(name, ".pending.") {
				if len(residue) >= legacyPendingCount || pendingName(name) != shellPendingName {
					return snapshot, errLegacyPending
				}
				row, err := readPendingSample(root, name, info)
				if err != nil {
					return snapshot, err
				}
				residue = append(residue, row)
				samples[name] = info
				continue
			}
			if info.Mode()&os.ModeSymlink != 0 || strings.HasPrefix(name, ".pending.") || strings.HasSuffix(name, ".tmp") {
				return snapshot, errors.New("unsafe or unfinished receipt publication")
			}
			if !EvidenceName(name) {
				continue
			}
			if _, _, _, ok := classifyRecordName(name); !ok {
				return snapshot, errors.New("unknown receipt family")
			}
			st, ok := info.Sys().(*syscall.Stat_t)
			if !ok || !info.Mode().IsRegular() || info.Mode().Perm()&022 != 0 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || info.Size() <= 0 || info.Size() > min(remaining, int64(busyRecordLimit)) {
				return snapshot, ErrReceiptRecordUnsafe
			}
			raw, err := busyReadRecord(root, name, info)
			if err != nil {
				return snapshot, err
			}
			remaining -= int64(len(raw))
			samples[name] = info
			snapshot.Records = append(snapshot.Records, RootRecord{Name: name, Raw: raw})
		}
		if readErr == io.EOF {
			break
		}
	}
	if !seen[".generation.lock"] {
		return snapshot, errors.New("missing generation lock during observation")
	}
	if retained != nil {
		lock, err := root.Lstat(".generation.lock")
		if err != nil {
			return snapshot, err
		}
		if id, ok := existingLockObject(lock); !ok || id != expected.lock {
			return snapshot, errLegacyPending
		}
		store := LegacyPendingStore{
			Root:           LegacyPendingObject{expected.root.dev, expected.root.ino},
			GenerationLock: LegacyPendingObject{expected.lock.dev, expected.lock.ino},
			OwnerUID:       expected.root.uid,
		}
		sort.Slice(residue, func(i, j int) bool { return residue[i].Entry.Name < residue[j].Entry.Name })
		if err := CompareLegacyPendingEvidence(retained.pins, store, residue, retained.extras); err != nil {
			return snapshot, err
		}
	}

	for name, before := range samples {
		if err := ctx.Err(); err != nil {
			return snapshot, err
		}
		after, err := root.Lstat(name)
		if err != nil || !stableRecordSample(before, after) {
			return snapshot, ErrReceiptRecordUnsafe
		}
	}
	return snapshot, nil
}

// A zero-sized stat alone does not demonstrate an empty read. Sample the
// opened descriptor on both sides of an explicit EOF and recheck its pathname
// again with the other records at the end of the directory walk.
func readPendingSample(root *os.Root, name string, before os.FileInfo) (sample LegacyPendingSample, err error) {
	id, ok := existingLeaseObject(before, 0600)
	if !ok || id.nlink != 1 || id.size != 0 {
		return sample, errLegacyPending
	}
	file, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return sample, err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	opened, err := file.Stat()
	if err != nil || !stableRecordSample(before, opened) {
		return sample, errLegacyPending
	}
	var b [1]byte
	if n, err := file.Read(b[:]); n != 0 || err != io.EOF {
		return sample, errLegacyPending
	}
	after, err := file.Stat()
	if err != nil || !stableRecordSample(before, after) {
		return sample, errLegacyPending
	}
	sample.Entry = LegacyPendingEntry{
		Name: name, Object: LegacyPendingObject{id.dev, id.ino}, Mode: opened.Mode(),
		UID: id.uid, GID: id.gid, Links: id.nlink, Size: id.size,
		MTimeNS: id.mtime.Nano(), CTimeNS: id.ctime.Nano(),
	}
	sample.Raw = []byte{}
	return sample, nil
}

func busyReadRecord(root *os.Root, name string, before os.FileInfo) (raw []byte, err error) {
	file, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	opened, err := file.Stat()
	if err != nil || !stableRecordSample(before, opened) {
		return nil, ErrReceiptRecordUnsafe
	}
	raw = make([]byte, int(before.Size()))
	if _, err = io.ReadFull(file, raw); err != nil {
		return nil, err
	}
	after, err := file.Stat()
	if err != nil || !stableRecordSample(before, after) {
		return nil, ErrReceiptRecordUnsafe
	}
	return raw, nil
}

// EmptyObservationCounts names the six H1 reporting buckets even when a
// two-edge initial census proves that no receipt directory exists.
func EmptyObservationCounts() map[string]int {
	return map[string]int{
		string(FamilyDefaultDetach): 0, string(FamilyArchiveDetach): 0, string(FamilyDefaultRepair): 0,
		string(FamilyProjectionRefresh): 0, string(FamilyTrunkGeneration): 0, string(FamilyLocalRef): 0,
	}
}

func busyTransactions(ctx context.Context, snapshot RootSnapshot, policy ValidationPolicy) (map[string]int, []string, error) {
	counts := EmptyObservationCounts()
	terminals := map[string]bool{}
	settlements := 0
	for _, record := range snapshot.Records {
		_, tx, kind, ok := classifyRecordName(record.Name)
		if !ok {
			return nil, nil, errors.New("unclassified receipt")
		}
		if kind == settlementRecord {
			settlements++
		}
		if kind == TerminalRecord {
			terminals[tx] = true
		}
	}
	complete := RootSnapshot{Root: snapshot.Root, State: PairHold, fullRoot: snapshot.fullRoot}
	var pending []string
	for _, record := range snapshot.Records {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		family, tx, kind, _ := classifyRecordName(record.Name)
		if kind == IntentRecord && !terminals[tx] {
			if err := ValidatePendingGenerationIntent(record, policy); err != nil {
				return nil, nil, err
			}

			ops := jqSubstrate{}
			raw, err := ops.decode(record.Raw, true)
			if err != nil {
				return nil, nil, err
			}
			view := jsonView{ops: ops, raw: raw}
			schema, _ := fieldString(view, "schema")
			version, _ := generationSchemas(schema)
			if version < 2 || version > 5 {
				return nil, nil, errors.New("unsupported pending generation schema")
			}
			if version == 5 {
				if _, id, _, err := DecodeNonProjectingIntent(record.Raw, policy); err != nil || id != tx {
					return nil, nil, errors.New("pending native intent binding differs")
				}
			}
			pending = append(pending, tx)
			counts[string(family)]++
			continue
		}

		if family == FamilyDefaultDetach || family == FamilyDefaultRepair {
			if _, err := (jqSubstrate{}).decode(record.Raw, true); err != nil {
				return nil, nil, err
			}
		}
		complete.Records = append(complete.Records, record)
	}
	if len(complete.Records) == 0 {
		complete.State = PairNoLocalEvidence
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	report := ValidateSnapshot(complete, policy)
	if report.Err != nil {
		return nil, nil, report.Err
	}
	if (len(complete.Records) == 0 && report.PairState != PairNoLocalEvidence) || (len(complete.Records) != 0 && report.PairState != PairClear) || len(report.Pairs)*2+settlements != len(complete.Records) {
		return nil, nil, errors.New("incomplete receipt validation")
	}
	if err := countBusyPairs(counts, report.Pairs); err != nil {
		return nil, nil, err
	}
	sort.Strings(pending)
	return counts, pending, nil
}

// Keep corroborating pairs distinct in the validated inventory. The H1
// observer reports them separately from the six transaction counters.
func countBusyPairs(counts map[string]int, pairs []ValidatedPair) error {
	if installedEvidence != nil {
		if err := installedEvidence.checkCounts(pairs); err != nil {
			return err
		}
	}
	for _, pair := range pairs {
		v := pair.SchemaVersion
		bucket := pair.Family
		supported := false
		switch pair.Family {
		case FamilyDefaultDetach, FamilyArchiveDetach, FamilyLocalRef:
			supported = v == 1
		case FamilyDefaultRepair:
			supported = v == 2
		case FamilyProjectionRefresh:
			supported = v == 1 || v == 2
		case FamilyTrunkGeneration:
			supported = v >= 2 && v <= 5
			supported = supported && (pair.TerminalState != "PARTIAL" || installedEvidence != nil)
		default:
			if installedEvidence != nil && pair.Family == installedEvidence.family() {
				supported = true
				bucket = pair.Family
			}
		}
		if !supported {
			return errors.New("unsupported receipt schema")
		}
		counts[string(bucket)]++
	}
	return nil
}

// Supplied evidence is matched by the opt-in retained path only. Ordinary
// family observation continues to refuse every unfinished publication.
const legacyPendingCount = 14

type pendingNameKind uint8

const (
	otherPendingName pendingNameKind = iota
	shellPendingName
	nativePendingName
)

// These are name shapes only. Neither shape proves which writer created a file.
func pendingName(name string) pendingNameKind {
	suffix, ok := strings.CutPrefix(name, ".pending.")
	if ok {
		switch {
		case len(suffix) == 6 && strings.Trim(suffix, "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz") == "":
			return shellPendingName
		case len(suffix) == 32 && strings.Trim(suffix, "0123456789abcdef") == "":
			return nativePendingName
		}
	}
	return otherPendingName
}

// LegacyPendingObject identifies an object in the supplied filesystem samples.
type LegacyPendingObject struct {
	Device, Inode uint64
}

// LegacyPendingStore binds the supplied receipt directory, lock and owner.
// Comparing identities cannot demonstrate that a lock was held.
type LegacyPendingStore struct {
	Root, GenerationLock LegacyPendingObject
	OwnerUID             uint32
}

// LegacyPendingEntry uses Go file modes and Unix nanoseconds. Timestamps are
// compared exactly. No age, date range or filename grants an exemption.
type LegacyPendingEntry struct {
	Name             string
	Object           LegacyPendingObject
	Mode             os.FileMode
	UID, GID         uint32
	Links            uint64
	Size             int64
	MTimeNS, CTimeNS int64
}

// LegacyPendingPins must come from an independent historical inventory.
// ExtrasSHA256 binds the exact selected census.extras JSON array bytes, not
// the checkpoint head digest or the cumulative census digest.
type LegacyPendingPins struct {
	Store        LegacyPendingStore
	Entries      []LegacyPendingEntry
	ExtrasSHA256 string
}

type LegacyPendingSample struct {
	Entry LegacyPendingEntry
	Raw   []byte
}

// CompareLegacyPendingEvidence requires exact, sorted, whole-set equality and
// a frozen extra for every supplied file. The caller must establish checkpoint
// provenance and inventory completeness independently. Success conveys no
// settlement, writer inactivity, permission to mutate, or busy observation.
func CompareLegacyPendingEvidence(pins LegacyPendingPins, store LegacyPendingStore, samples []LegacyPendingSample, extras []byte) error {
	if pins.Store != store || store.Root.Inode == 0 || store.GenerationLock.Inode == 0 || store.Root == store.GenerationLock {
		return errors.New("legacy pending store binding differs or is incomplete")
	}
	if len(pins.Entries) != legacyPendingCount || len(samples) != legacyPendingCount {
		return errors.New("legacy pending cohort is incomplete or oversized")
	}
	seen := map[LegacyPendingObject]bool{store.Root: true, store.GenerationLock: true}
	for i, entry := range pins.Entries {
		if pendingName(entry.Name) != shellPendingName || i > 0 && pins.Entries[i-1].Name >= entry.Name {
			return errors.New("legacy pending names are invalid, duplicate or unsorted")
		}
		if entry.Object.Inode == 0 || seen[entry.Object] || entry.Mode != 0600 || entry.UID != store.OwnerUID ||
			entry.Links != 1 || entry.Size != 0 || entry.MTimeNS <= 0 || entry.CTimeNS <= 0 {
			return errors.New("legacy pending file identity or metadata is invalid")
		}
		seen[entry.Object] = true
		if samples[i].Entry != entry || samples[i].Raw == nil || len(samples[i].Raw) != 0 {
			return errors.New("legacy pending sample differs or lacks empty-file bytes")
		}
	}
	if len(extras) == 0 || pins.ExtrasSHA256 == "" {
		return errors.New("frozen checkpoint extras unavailable")
	}
	if len(extras) > busyRecordLimit || state.Digest(extras) != pins.ExtrasSHA256 || !utf8.Valid(extras) {
		return errors.New("frozen checkpoint extras exceed bounds or differ from pin")
	}
	return compareLegacyPendingExtras(extras, samples)
}

// Read the ordered [name, sha256] pairs directly. A fixed-size Go array would
// silently discard extra fields. Other frozen extras do not prove membership.
func compareLegacyPendingExtras(raw []byte, samples []LegacyPendingSample) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	delim := func(want json.Delim) bool {
		tok, err := d.Token()
		return err == nil && tok == want
	}
	if !delim('[') {
		return errors.New("invalid checkpoint extras array")
	}
	matched := 0
	previous := ""
	for n := 0; d.More(); n++ {
		if n >= busyEntryLimit || !delim('[') {
			return errors.New("invalid or excessive checkpoint extras")
		}
		var name, sha string
		if d.Decode(&name) != nil || d.Decode(&sha) != nil || !delim(']') ||
			name <= previous || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") ||
			EvidenceName(name) || strings.HasSuffix(name, ".tmp") || !state.Hex(sha, 64) {
			return errors.New("invalid, duplicate or unsorted checkpoint extra")
		}
		previous = name
		if !strings.HasPrefix(name, ".pending.") {
			continue
		}
		if pendingName(name) != shellPendingName || matched >= len(samples) ||
			name != samples[matched].Entry.Name || sha != state.Digest(samples[matched].Raw) {
			return errors.New("pending checkpoint extra outside exact legacy cohort")
		}
		matched++
	}
	if !delim(']') || matched != len(samples) {
		return errors.New("incomplete pending checkpoint membership")
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("trailing checkpoint extras data")
	}
	return nil
}

var errLegacyPending = errors.New("retained pending receipt evidence differs or is incomplete")

// The checkpoint producer uses Python sort_keys, compact separators and
// ensure_ascii. Preserve arbitrary string fields (including trailing newlines
// in revset aliases), non-BMP surrogate pairs and literal HTML characters.
// The bytes returned here exclude the document LF.
func pendingCanonical(v any) []byte {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	if encoder.Encode(v) != nil {
		return nil
	}
	raw := bytes.TrimSuffix(buf.Bytes(), []byte{'\n'})
	first := bytes.IndexFunc(raw, func(r rune) bool { return r >= 0x7f })
	if first < 0 {
		return raw
	}
	out := append([]byte{}, raw[:first]...)
	const hex = "0123456789abcdef"
	escape := func(x rune) {
		out = append(out, '\\', 'u', hex[x>>12], hex[x>>8&15], hex[x>>4&15], hex[x&15])
	}
	for _, r := range string(raw[first:]) {
		switch {
		case r < 0x7f:
			out = append(out, byte(r))
		case r <= 0xffff:
			escape(r)
		default:
			r -= 0x10000
			escape(0xd800 + (r >> 10))
			escape(0xdc00 + (r & 0x3ff))
		}
	}
	return out
}

// All counts in the selected schemas are integers. Preserve exact integers
// in unrelated nested fields as well, without converting through float64.
func pendingNumbers(v any, depth int) bool {
	if depth > 128 {
		return false
	}
	switch x := v.(type) {
	case map[string]any:
		for _, item := range x {
			if !pendingNumbers(item, depth+1) {
				return false
			}
		}
	case []any:
		for _, item := range x {
			if !pendingNumbers(item, depth+1) {
				return false
			}
		}
	case json.Number:
		s := string(x)
		if !strings.ContainsAny(s, ".eE") {
			return s != "-0"
		}
		f, err := x.Float64()
		if err != nil {
			return false
		}
		magnitude := f
		if magnitude < 0 {
			magnitude = -magnitude
		}
		if magnitude >= 1e16 || magnitude > 0 && magnitude < 1e-4 {
			return s == strconv.FormatFloat(f, 'e', -1, 64)
		}
		fixed := strconv.FormatFloat(f, 'f', -1, 64)
		if !strings.Contains(fixed, ".") {
			fixed += ".0"
		}
		return s == fixed
	}
	return true
}

// Exact round trip rejects duplicate keys, alternate escaping, whitespace,
// invalid surrogate pairs and trailing documents before selecting any fields.
func pendingDocument(raw []byte) map[string]any {
	if len(raw) == 0 || len(raw) > busyRecordLimit || !utf8.Valid(raw) {
		return nil
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var m map[string]any
	if d.Decode(&m) != nil || m == nil || !pendingNumbers(m, 0) || !bytes.Equal(pendingCanonical(m), raw) {
		return nil
	}
	return m
}

func pendingMap(v any) map[string]any { m, _ := v.(map[string]any); return m }
func pendingString(v any) string      { s, _ := v.(string); return s }
func pendingHex(v any, low, high int) bool {
	s := pendingString(v)
	return len(s) >= low && len(s) <= high && state.Hex(s, len(s))
}
func pendingCount(v any) int {
	n, ok := v.(json.Number)
	if !ok {
		return -1
	}
	value, err := n.Int64()
	if err != nil || value < 0 || value > busyEntryLimit {
		return -1
	}
	return int(value)
}
func pendingKeys(m map[string]any, fields string) bool {
	keys := strings.Fields(fields)
	if len(m) != len(keys) {
		return false
	}
	for _, key := range keys {
		if _, ok := m[key]; !ok {
			return false
		}
	}
	return true
}
func pendingStringFields(v any, fields string) bool {
	m := pendingMap(v)
	if !pendingKeys(m, fields) {
		return false
	}
	for _, field := range m {
		if _, ok := field.(string); !ok {
			return false
		}
	}
	return true
}

func pendingRows(v any) ([][2]string, error) {
	values, ok := v.([]any)
	if !ok || len(values) < legacyPendingCount || len(values) > busyEntryLimit {
		return nil, errLegacyPending
	}
	rows := make([][2]string, 0, len(values))
	last := ""
	for _, value := range values {
		pair, ok := value.([]any)
		if !ok || len(pair) != 2 {
			return nil, errLegacyPending
		}
		name, sha := pendingString(pair[0]), pendingString(pair[1])
		if name <= last || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") || strings.HasSuffix(name, ".tmp") || !state.Hex(sha, 64) {
			return nil, errLegacyPending
		}
		rows = append(rows, [2]string{name, sha})
		last = name
	}
	return rows, nil
}

// Match the refused v3 checkpoint only. The current verifier owns causal
// history, alias evaluation, validator provenance and transaction semantics.
func (e LegacyPendingEvidence) checkpointExtras(ctx context.Context, root, repo string) ([]byte, error) {
	first, body, ok := bytes.Cut(e.Checkpoint, []byte{'\n'})
	if !ok || len(body) > 0 && body[len(body)-1] != '\n' {
		return nil, errLegacyPending
	}
	h := pendingDocument(first)
	if !pendingKeys(h, "anchor baseline_operation body_sha256 census checkpoint_schema head_sha256 label operation protection receipt_root records repo_root validator") ||
		h["checkpoint_schema"] != "bifrost.trunk-receipt-checkpoint.head.v3" || h["label"] != "cooperative, same-UID, not an authorization boundary" ||
		h["receipt_root"] != root || h["repo_root"] != repo || !pendingHex(h["operation"], 16, 256) || !pendingHex(h["baseline_operation"], 16, 256) ||
		!pendingStringFields(h["protection"], "builtin_immutable_heads() immutable_heads() trunk()") ||
		!pendingStringFields(h["validator"], "guard_commit guard_sha256 jj_version jq_version tool_sha256") ||
		h["body_sha256"] != state.Digest(body) {
		return nil, errLegacyPending
	}
	census, anchor := pendingMap(h["census"]), pendingMap(h["anchor"])
	rows, err := pendingRows(census["extras"])
	if err != nil || !pendingKeys(census, "entries extras sha256") || !pendingKeys(anchor, "genesis_transaction transactions head_trunk store_sha256") ||
		!pendingHex(anchor["head_trunk"], 40, 128) || !pendingHex(anchor["store_sha256"], 64, 64) {
		return nil, errLegacyPending
	}
	extras := pendingCanonical(rows)
	if state.Digest(extras) != e.Pins.ExtrasSHA256 {
		return nil, errLegacyPending
	}
	count, prefix := pendingCount(h["records"]), pendingCount(anchor["transactions"])
	if count < 0 || prefix < 0 || prefix > count || count > (busyEntryLimit-len(rows))/2 || pendingCount(census["entries"]) != len(rows)+2*count ||
		(prefix == 0 && anchor["genesis_transaction"] != "none") {
		return nil, errLegacyPending
	}
	prev := strings.Repeat("0", 64)
	seen := make(map[string]bool, count)
	for seq := 1; seq <= count; seq++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		line, rest, ok := bytes.Cut(body, []byte{'\n'})
		if !ok {
			return nil, errLegacyPending
		}
		record := pendingDocument(line)
		tid, kind := pendingString(record["transaction_id"]), pendingString(record["kind"])
		receipts, _ := record["receipts"].([]any)
		if !pendingKeys(record, "bound_trunk checkpoint_schema final_operation kind prev_checkpoint_sha256 qualified_operation receipts result_trunk seq state transaction_id") ||
			record["checkpoint_schema"] != "bifrost.trunk-receipt-checkpoint.record.v1" || pendingCount(record["seq"]) != seq ||
			record["prev_checkpoint_sha256"] != prev || !pendingTransaction(tid, kind+"-") || seen[tid] || len(receipts) != 2 ||
			!pendingHex(record["bound_trunk"], 40, 128) || !pendingHex(record["result_trunk"], 40, 128) ||
			!pendingHex(record["qualified_operation"], 16, 256) || !pendingHex(record["final_operation"], 16, 256) ||
			!pendingRecordState(kind, pendingString(record["state"])) ||
			(kind == "trunk-generation" && record["state"] == "LANDED") == (record["bound_trunk"] == record["result_trunk"]) {
			return nil, errLegacyPending
		}
		if seq == 1 && (prefix == 0 && record["bound_trunk"] != anchor["head_trunk"] || prefix > 0 && tid != anchor["genesis_transaction"]) ||
			seq == prefix && record["result_trunk"] != anchor["head_trunk"] {
			return nil, errLegacyPending
		}
		for i, suffix := range []string{".intent.json", ".terminal.json"} {
			file := pendingMap(receipts[i])
			if !pendingKeys(file, "name sha256") || file["name"] != tid+suffix || !pendingHex(file["sha256"], 64, 64) {
				return nil, errLegacyPending
			}
			rows = append(rows, [2]string{tid + suffix, pendingString(file["sha256"])})
		}
		seen[tid] = true
		prev = state.Digest(line)
		body = rest
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i][0] < rows[j][0] })
	if len(body) != 0 || h["head_sha256"] != prev || census["sha256"] != state.Digest(pendingCanonical(rows)) {
		return nil, errLegacyPending
	}
	return extras, nil
}

func pendingTransaction(tid, prefix string) bool {
	return strings.HasPrefix(tid, prefix) && len(tid) > len(prefix) &&
		strings.Trim(tid, "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._-") == ""
}

func pendingRecordState(kind, state string) bool {
	switch kind {
	case "trunk-generation":
		return state == "LANDED" || state == "ABORTED_BEFORE_MUTATION"
	case "default-repair":
		return state == "REPAIRED" || state == "ABORTED_BEFORE_MUTATION"
	case "default-projection-refresh":
		return state == "PROJECTION_REBOUND" || state == "ABORTED_BEFORE_REFRESH"
	case "default-detach":
		return state == "RECOVERED"
	case "default-archive-detach-20261006":
		return state == "RECOVERED" || state == "ABORTED_BEFORE_MUTATION"
	case "op-epoch":
		return state == "COMPACTED" || state == "ABORTED_BEFORE_MUTATION"
	}
	return false
}

const (
	pendingIntentSchema   = "bifrost.trunk-historical-link-reconciliation-intent.v2"
	pendingTerminalSchema = "bifrost.trunk-historical-link-reconciliation-receipt.v2"
	pendingClaimCeiling   = "Between two exact immutable retained generation receipts, the repository contains this exact linear commit " +
		"vector. The vector was not produced by a retained guarded landing. Current independent evidence is sufficient " +
		"to account for this one historical link without altering its history."
)

// Bind the selected generation prestate to both members of the independently
// pinned pair. This is a membership join only. The caller's historical-link
// verifier remains responsible for authorization, neighbors, repository
// history, tool identities and the contents of unrelated evidence fields.
func (e LegacyPendingEvidence) historicalMembership(root, repo string) error {
	intent := pendingDocument(bytes.TrimSuffix(e.Intent, []byte{'\n'}))
	terminal := pendingDocument(bytes.TrimSuffix(e.Terminal, []byte{'\n'}))
	if !pendingKeys(intent, "authorization claim_ceiling cold_anchor_inputs commit_vector created_at_utc endpoints evidence expected_terminal historical_repository_mutation_tried operation_evidence plan predecessor prestate range_evidence repository schema state successor transaction_id") ||
		!pendingKeys(terminal, "candidate_inputs_sha256 claim_ceiling created_at_utc creation_operation historical_repository_mutation_tried intent plan_sha256 schema state transaction_id validation") ||
		intent["schema"] != pendingIntentSchema || terminal["schema"] != pendingTerminalSchema ||
		intent["state"] != "QUALIFIED" || terminal["state"] != "HISTORICAL_RAW_ADVANCE_RECONCILED" ||
		intent["transaction_id"] != e.TransactionID || terminal["transaction_id"] != e.TransactionID ||
		intent["claim_ceiling"] != pendingClaimCeiling || terminal["claim_ceiling"] != pendingClaimCeiling ||
		intent["historical_repository_mutation_tried"] != false || terminal["historical_repository_mutation_tried"] != false ||
		!pendingHex(terminal["creation_operation"], 16, 256) {
		return errLegacyPending
	}
	expected, bound := pendingMap(intent["expected_terminal"]), pendingMap(terminal["intent"])
	if !pendingKeys(expected, "name schema") || expected["name"] != e.TransactionID+".terminal.json" || expected["schema"] != pendingTerminalSchema ||
		!pendingKeys(bound, "name sha256 state") || bound["name"] != e.TransactionID+".intent.json" || bound["sha256"] != e.IntentSHA256 || bound["state"] != "QUALIFIED" {
		return errLegacyPending
	}
	repository := pendingMap(intent["repository"])
	if !pendingKeys(repository, "checkpoint_tool_sha256 historical_link_root op_epoch_root receipt_root reconciliation_tool_sha256 repo_root") ||
		repository["repo_root"] != repo || repository["receipt_root"] != root ||
		repository["op_epoch_root"] != filepath.Join(filepath.Dir(root), "op-epochs") ||
		repository["historical_link_root"] != filepath.Join(filepath.Dir(root), "trunk-historical-link-reconciliations") ||
		!pendingHex(repository["checkpoint_tool_sha256"], 64, 64) || !pendingHex(repository["reconciliation_tool_sha256"], 64, 64) {
		return errLegacyPending
	}
	prestate, validation := pendingMap(intent["prestate"]), pendingMap(terminal["validation"])
	if !pendingKeys(prestate, "generation_receipt_census historical_link_census op_epoch_census refused_checkpoint_sha256") ||
		!pendingKeys(validation, "authorization_sha256 cold_anchor_inputs_sha256 commit_vector_sha256 generation_census_sha256 historical_link_pre_census_sha256 neighbor_receipts_sha256 op_epoch_census_sha256 operation_evidence range_evidence_sha256 refused_checkpoint_sha256") ||
		prestate["refused_checkpoint_sha256"] != e.CheckpointSHA256 || validation["refused_checkpoint_sha256"] != e.CheckpointSHA256 ||
		validation["operation_evidence"] != "MATCHED" {
		return errLegacyPending
	}
	census := pendingMap(prestate["generation_receipt_census"])
	rows, err := pendingRows(census["rows"])
	if err != nil || !pendingKeys(census, "entries rows sha256") || pendingCount(census["entries"]) != len(rows) {
		return errLegacyPending
	}
	sha := state.Digest(pendingCanonical(rows))
	if census["sha256"] != sha || validation["generation_census_sha256"] != sha ||
		pendingMap(intent["cold_anchor_inputs"])["store_sha256"] != sha {
		return errLegacyPending
	}
	found := 0
	empty := state.Digest(nil)
	for _, pair := range rows {
		if !strings.HasPrefix(pair[0], ".pending.") {
			continue
		}
		if found >= len(e.Pins.Entries) || pair[0] != e.Pins.Entries[found].Name || pair[1] != empty {
			return errLegacyPending
		}
		found++
	}
	if found != legacyPendingCount {
		return errLegacyPending
	}
	return nil
}

func (e LegacyPendingEvidence) membership(ctx context.Context, root string, p ValidationPolicy) ([]byte, error) {
	repo := p.RepositoryRoot
	if p.ReceiptRoot != root || !filepath.IsAbs(root) || filepath.Clean(root) != root || root == "/" ||
		!filepath.IsAbs(repo) || filepath.Clean(repo) != repo || repo == "/" || p.CanonicalRepository != "" && p.CanonicalRepository != repo ||
		len(e.Pins.Entries) != legacyPendingCount || !pendingTransaction(e.TransactionID, "trunk-historical-link-reconciliation-") ||
		len(e.Checkpoint) > busySnapshotLimit || len(e.Intent) > busyRecordLimit || len(e.Terminal) > busyRecordLimit {
		return nil, errLegacyPending
	}
	for _, part := range []struct {
		data []byte
		pin  string
	}{
		{e.Checkpoint, e.CheckpointSHA256}, {e.Intent, e.IntentSHA256}, {e.Terminal, e.TerminalSHA256},
	} {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if len(part.data) == 0 || part.data[len(part.data)-1] != '\n' || state.Digest(part.data) != part.pin {
			return nil, errLegacyPending
		}
	}
	extras, err := e.checkpointExtras(ctx, root, repo)
	if err != nil {
		return nil, err
	}
	if err := e.historicalMembership(root, repo); err != nil {
		return nil, err
	}
	return extras, ctx.Err()
}
