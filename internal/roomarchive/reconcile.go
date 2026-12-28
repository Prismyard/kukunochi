package roomarchive

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/jqjson"
	"github.com/prismyard/kukunochi/internal/state"
)

const (
	dirReadBatchSize   = 256
	maxRawDirEntries   = 1_000_000
	maxGraveDirEntries = 4096
	maxBuryingTracked  = 4096

	stageCards        = "cards"
	stageGraves       = "graves"
	stageBookmarks    = "bookmarks"
	stageRetiredCards = "retired_cards"
)

var liveCardSuffixes = []string{
	".json",
	".creation-op",
	".retiring",
	".hold",
	".releasing",
	".lease",
	".pooled",
	".free",
	".returning",
}

var alwaysLiveMarkerSuffixes = []string{
	".creation-op",
	".retiring",
	".hold",
	".releasing",
	".lease",
	".pooled",
	".free",
	".returning",
}

// MigrateConfig configures bounded, idempotent scanning, ingest, verification,
// and optional reader-aware pruning of historical room-lifecycle files.
//
// Live operational files (.json cards, .creation-op, .retiring, .hold,
// .releasing, .burying-*, pool .lease/.pooled/.free/.returning, unresolved
// graveyard INTENT-only dirs, and unpurged graveyard room/ dirs) are NEVER
// pruned or modified.
type MigrateConfig struct {
	CardsDir        string
	WorkspacesDir   string
	GravesDir       string
	BookmarksDir    string
	RetiredCardsDir string

	// RepositoryID optionally supplies a canonical repository identity digest
	// (or repository path to digest) used as a fallback when migrating pool
	// .returned-<12hex> return ledgers that carry neither repository_id nor
	// free.jj_repo_pointer_sha256.
	RepositoryID string

	// Prune enables reader-aware removal of historical files ONLY when:
	//   1. Store implements DurablePruneStore with Durable() == true;
	//   2. Fresh Store.Verify(ctx, ack) == nil succeeds for every record from the file;
	//   3. No live sibling/intent/hold/workspace fence blocks removal;
	//   4. PruneGrace has elapsed since the artifact's terminal timestamp;
	//   5. Exact no-follow custody and SHA-256 re-checks pass immediately before unlink.
	Prune bool

	// PruneGrace is the reader-aware delay before pruning verified historical files.
	// Zero defaults to DefaultPruneGraceSeconds (300s) unless AllowZeroPruneGrace is true.
	PruneGrace          time.Duration
	AllowZeroPruneGrace bool

	// LiveWorkspaceCheck optionally checks whether workspaceName is still registered
	// or live. Returning true or a non-nil error blocks pruning (fail closed).
	LiveWorkspaceCheck func(workspaceName string) (bool, error)

	// Bounded per-run scan, ingest, aggregate byte, and report-item budgets.
	// Zero values use safe bounded defaults (DefaultMaxScanEntries,
	// DefaultMaxIngestEntries, DefaultMaxBytesPerRun, DefaultMaxReportItems).
	// Negative values fail closed with ErrArchiveInvalid.
	MaxScanEntries   int
	MaxIngestEntries int
	MaxBytesPerRun   int64
	MaxReportItems   int

	// StartAfter optionally resumes a prior truncated Reconciler.Run from
	// MigrateReport.NextCursor to make fair bounded progress across all entries
	// without duplicates or omissions.
	StartAfter string

	// Now supplies the reference clock (defaults to time.Now when nil).
	Now func() time.Time
}

// MigrateError captures one non-fatal file/entry failure encountered during migration.
type MigrateError struct {
	Path string `json:"path"`
	Err  string `json:"error"`
}

// MigrateReport summarizes one bounded, idempotent Reconciler.Run pass.
type MigrateReport struct {
	Scanned             int64          `json:"scanned"`
	Ingested            int64          `json:"ingested"`
	AlreadyPresent      int64          `json:"already_present"`
	Verified            int64          `json:"verified"`
	Pruned              int64          `json:"pruned"`
	SkippedLive         int64          `json:"skipped_live"`
	DeferredGrace       int64          `json:"deferred_grace"`
	Conflicted          int64          `json:"conflicted"`
	BytesRead           int64          `json:"bytes_read,omitempty"`
	Truncated           bool           `json:"truncated,omitempty"`
	Cursor              string         `json:"cursor,omitempty"`
	NextCursor          string         `json:"next_cursor,omitempty"`
	PendingItemsOmitted int64          `json:"pending_items_omitted,omitempty"`
	ErrorsOmitted       int64          `json:"errors_omitted,omitempty"`
	PendingItems        []BacklogItem  `json:"pending_items,omitempty"`
	Errors              []MigrateError `json:"errors,omitempty"`
}

type runBudget struct {
	maxScanEntries   int
	maxIngestEntries int
	maxBytesPerRun   int64
	maxReportItems   int

	scannedEntries  int
	ingestedEntries int
	bytesRead       int64
	stopped         bool
}

func newRunBudget(cfg MigrateConfig) (runBudget, error) {
	if cfg.MaxScanEntries < 0 || cfg.MaxIngestEntries < 0 || cfg.MaxBytesPerRun < 0 || cfg.MaxReportItems < 0 {
		return runBudget{}, fmt.Errorf("%w: negative reconciler budget", ErrArchiveInvalid)
	}
	b := runBudget{
		maxScanEntries:   cfg.MaxScanEntries,
		maxIngestEntries: cfg.MaxIngestEntries,
		maxBytesPerRun:   cfg.MaxBytesPerRun,
		maxReportItems:   cfg.MaxReportItems,
	}
	if b.maxScanEntries == 0 {
		b.maxScanEntries = DefaultMaxScanEntries
	}
	if b.maxIngestEntries == 0 {
		b.maxIngestEntries = DefaultMaxIngestEntries
	}
	if b.maxBytesPerRun == 0 {
		b.maxBytesPerRun = DefaultMaxBytesPerRun
	}
	if b.maxReportItems == 0 {
		b.maxReportItems = DefaultMaxReportItems
	}
	return b, nil
}

func (b *runBudget) remainingScan() int {
	rem := b.maxScanEntries - b.scannedEntries
	if rem < 0 {
		return 0
	}
	return rem
}

func (b *runBudget) exhausted() bool {
	return b.scannedEntries >= b.maxScanEntries ||
		b.ingestedEntries >= b.maxIngestEntries ||
		b.bytesRead >= b.maxBytesPerRun
}

func (b *runBudget) addError(report *MigrateReport, path, msg string) {
	if len(report.Errors) < b.maxReportItems {
		report.Errors = append(report.Errors, MigrateError{Path: path, Err: msg})
		return
	}
	report.ErrorsOmitted++
	report.Truncated = true
}

func (b *runBudget) addPending(report *MigrateReport, item BacklogItem) {
	if len(report.PendingItems) < b.maxReportItems {
		report.PendingItems = append(report.PendingItems, item)
		return
	}
	report.PendingItemsOmitted++
	report.Truncated = true
}

func parseReconcileCursor(cursor string) (stageIdx int, entryAfter string, err error) {
	if cursor == "" {
		return 0, "", nil
	}
	if !safeString(cursor, 1, 512) {
		return 0, "", fmt.Errorf("%w: invalid start_after cursor", ErrArchiveInvalid)
	}
	stage, entry, ok := strings.Cut(cursor, "/")
	if !ok {
		return 0, "", fmt.Errorf("%w: malformed start_after cursor", ErrArchiveInvalid)
	}
	if entry != "" && (strings.ContainsAny(entry, "/\\\x00") || entry == "." || entry == "..") {
		return 0, "", fmt.Errorf("%w: invalid entry in start_after cursor", ErrArchiveInvalid)
	}
	switch stage {
	case stageCards:
		return 0, entry, nil
	case stageGraves:
		return 1, entry, nil
	case stageBookmarks:
		return 2, entry, nil
	case stageRetiredCards:
		return 3, entry, nil
	default:
		return 0, "", fmt.Errorf("%w: unknown stage %q in start_after cursor", ErrArchiveInvalid, stage)
	}
}

// Reconciler scans historical room-lifecycle directories in bounded batches,
// ingests exact bytes into a Store idempotently, verifies committed read-backs,
// and optionally performs reader-aware pruning when backed by a durable Store.
type Reconciler struct {
	store Store
	cfg   MigrateConfig
}

// NewReconciler creates a Reconciler for store and cfg.
func NewReconciler(store Store, cfg MigrateConfig) *Reconciler {
	return &Reconciler{store: store, cfg: cfg}
}

func (r *Reconciler) now() time.Time {
	if r.cfg.Now != nil {
		return r.cfg.Now().UTC()
	}
	return time.Now().UTC()
}

func (r *Reconciler) grace() time.Duration {
	if r.cfg.PruneGrace > 0 {
		return r.cfg.PruneGrace
	}
	if r.cfg.AllowZeroPruneGrace {
		return 0
	}
	return time.Duration(DefaultPruneGraceSeconds) * time.Second
}

func requireDurablePruneStore(store Store) error {
	if store == nil {
		return ErrArchiveUnavailable
	}
	durable, ok := store.(DurablePruneStore)
	if !ok || !durable.Durable() {
		return ErrNonDurableStore
	}
	return nil
}

// Run performs one bounded, idempotent scan -> parse -> Ingest -> Verify ->
// optional prune pass. If cfg.Prune is true and store is non-durable (e.g.
// MemoryStore or remote BackendLibSQL), Run fails closed immediately with
// ErrNonDurableStore without modifying any file on disk.
func (r *Reconciler) Run(ctx context.Context) (MigrateReport, error) {
	if err := ctx.Err(); err != nil {
		return MigrateReport{}, err
	}
	if r.store == nil {
		return MigrateReport{}, ErrArchiveUnavailable
	}
	if r.cfg.Prune {
		if err := requireDurablePruneStore(r.store); err != nil {
			return MigrateReport{}, err
		}
	}
	budget, err := newRunBudget(r.cfg)
	if err != nil {
		return MigrateReport{}, err
	}
	startStage, startEntry, err := parseReconcileCursor(r.cfg.StartAfter)
	if err != nil {
		return MigrateReport{}, err
	}

	stages := []struct {
		name string
		dir  string
		fn   func(ctx context.Context, startAfter string, b *runBudget, report *MigrateReport) error
	}{
		{stageCards, r.cfg.CardsDir, r.reconcileCardsDir},
		{stageGraves, r.cfg.GravesDir, r.reconcileGravesDir},
		{stageBookmarks, r.cfg.BookmarksDir, r.reconcileBookmarksDir},
		{stageRetiredCards, r.cfg.RetiredCardsDir, r.reconcileRetiredCardsDir},
	}

	var report MigrateReport
	for idx := startStage; idx < len(stages); idx++ {
		if err := ctx.Err(); err != nil {
			return report, err
		}
		st := stages[idx]
		if st.dir == "" {
			continue
		}
		entryAfter := ""
		if idx == startStage {
			entryAfter = startEntry
		}
		if budget.exhausted() {
			hasAny, err := dirHasEntriesAfter(st.dir, entryAfter)
			if err != nil {
				return report, err
			}
			if hasAny {
				report.Truncated = true
				report.NextCursor = st.name + "/" + entryAfter
				return report, nil
			}
			continue
		}
		if err := st.fn(ctx, entryAfter, &budget, &report); err != nil {
			return report, err
		}
		if budget.stopped {
			return report, nil
		}
	}
	return report, nil
}

// PruneVerifiedFile requires positive exact source-file closure before unlink:
//  1. store MUST implement DurablePruneStore with Durable() == true;
//  2. target name MUST NOT be a live marker or have live room siblings;
//  3. target file bytes are safely re-read via no-follow os.Root (regular 0444),
//     its SHA-256 MUST equal expectedFileSHA256, and classifying/canonicalizing
//     those exact bytes MUST derive an exact (Kind, CanonicalKey, ContentSHA256)
//     matching ack;
//  4. fresh Store.Verify(ctx, ack) AND Store.Lookup(ctx, ack.Key) MUST prove the
//     committed row matches ack.Sequence, expectedFileSHA256, exact file bytes,
//     and original filename/digest provenance;
//  5. TOCTOU-safe custody + SHA-256 re-check passes immediately before unlink,
//     parent directory fsync, and idempotent RecordPrune.
func PruneVerifiedFile(ctx context.Context, store Store, dir, name string, ack Ack, expectedFileSHA256 string, now time.Time) (PruneProof, error) {
	if err := ctx.Err(); err != nil {
		return PruneProof{}, err
	}
	if err := requireDurablePruneStore(store); err != nil {
		return PruneProof{}, err
	}
	if err := ValidateAck(ack); err != nil {
		return PruneProof{}, err
	}
	if !state.Hex(expectedFileSHA256, 64) || !safeString(name, 1, 256) || strings.ContainsAny(name, "/\\\x00") || name == "." || name == ".." || strings.HasPrefix(name, ".") {
		return PruneProof{}, fmt.Errorf("%w: invalid prune target", ErrArchiveInvalid)
	}
	if ack.ContentSHA256 != expectedFileSHA256 {
		return PruneProof{}, fmt.Errorf("%w: ack content_sha256 does not match expected file digest", ErrArchiveInvalid)
	}
	if isAlwaysLiveCardMarker(name) {
		return PruneProof{}, fmt.Errorf("%w: refusing to prune live marker %s", ErrArchiveInvalid, name)
	}

	if now.IsZero() {
		now = time.Now().UTC()
	}

	root, rootInfo, err := state.OpenReadRoot(dir)
	if err != nil {
		return PruneProof{}, err
	}
	defer root.Close()

	var expectedRec Record
	var raw []byte
	var fileSHA string

	if roomName, kindClass, ok := classifyRetiredCardFile(name); ok {
		hasSibling, err := hasLiveCardSiblingDirect(root, roomName)
		if err != nil {
			return PruneProof{}, err
		}
		if hasSibling {
			return PruneProof{}, fmt.Errorf("%w: refusing to prune %s while live sibling exists for %s", ErrArchiveInvalid, name, roomName)
		}
		raw, fileSHA, err = readVerifiedTargetFile(root, name, MaxPayloadBytes, true)
		if err != nil {
			return PruneProof{}, err
		}
		if fileSHA != expectedFileSHA256 {
			return PruneProof{}, fmt.Errorf("%w: source file digest %s differs from expected %s", ErrArchiveInvalid, fileSHA, expectedFileSHA256)
		}
		records, _, parseErr := parseCardArtifact(name, roomName, kindClass, raw, fileSHA, "")
		if parseErr != nil || len(records) == 0 {
			return PruneProof{}, fmt.Errorf("%w: source file %s failed archive classification: %v", ErrArchiveInvalid, name, parseErr)
		}
		expectedRec, err = Canonicalize(records[0], now)
		if err != nil {
			return PruneProof{}, err
		}
	} else if strings.HasSuffix(name, ".json") &&
		(ack.Key.Kind == KindLandedTrainBookmark || ack.Key.Kind == KindBuriedBookmark) &&
		filepath.Base(filepath.Clean(dir)) != ".cards" {
		stem := strings.TrimSuffix(name, ".json")
		if stem != "" {
			if hasSibling, err := hasAlwaysLiveMarkerSibling(root, stem); err != nil {
				return PruneProof{}, err
			} else if hasSibling {
				return PruneProof{}, fmt.Errorf("%w: refusing to prune %s with live sibling marker", ErrArchiveInvalid, name)
			}
		}
		raw, fileSHA, err = readVerifiedTargetFile(root, name, MaxPayloadBytes, true)
		if err != nil {
			return PruneProof{}, err
		}
		if fileSHA != expectedFileSHA256 {
			return PruneProof{}, fmt.Errorf("%w: source file digest %s differs from expected %s", ErrArchiveInvalid, fileSHA, expectedFileSHA256)
		}
		bmRec, _, parseErr := parseBookmarkRecord(name, raw, fileSHA)
		if parseErr != nil {
			return PruneProof{}, fmt.Errorf("%w: source file %s failed bookmark classification: %v", ErrArchiveInvalid, name, parseErr)
		}
		expectedRec, err = Canonicalize(bmRec, now)
		if err != nil {
			return PruneProof{}, err
		}
	} else {
		return PruneProof{}, fmt.Errorf("%w: refusing to prune live or unclassified file %s", ErrArchiveInvalid, name)
	}

	if expectedRec.Key != ack.Key {
		return PruneProof{}, fmt.Errorf("%w: source file key %s/%s does not match ack key %s/%s",
			ErrArchiveInvalid, expectedRec.Key.Kind, expectedRec.Key.CanonicalKey, ack.Key.Kind, ack.Key.CanonicalKey)
	}
	if expectedRec.ContentSHA256 != expectedFileSHA256 || !bytes.Equal(expectedRec.Payload, raw) {
		return PruneProof{}, fmt.Errorf("%w: canonicalized record payload does not match source file %s", ErrArchiveInvalid, name)
	}

	if err := store.Verify(ctx, ack); err != nil {
		return PruneProof{}, err
	}
	storedRec, storedAck, found, err := store.Lookup(ctx, ack.Key)
	if err != nil {
		return PruneProof{}, err
	}
	if !found {
		return PruneProof{}, ErrArchiveNotFound
	}
	if storedAck.Sequence != ack.Sequence ||
		storedRec.Key != expectedRec.Key ||
		storedRec.ContentSHA256 != expectedFileSHA256 ||
		storedAck.ContentSHA256 != expectedFileSHA256 ||
		state.Digest(storedRec.Payload) != expectedFileSHA256 ||
		!bytes.Equal(storedRec.Payload, raw) {
		return PruneProof{}, fmt.Errorf("%w: archived record does not match source file %s", ErrArchiveInvalid, name)
	}
	if storedRec.OriginalFileSHA256 != "" && storedRec.OriginalFileSHA256 != expectedFileSHA256 {
		return PruneProof{}, fmt.Errorf("%w: archived original_file_sha256 mismatch for %s", ErrArchiveInvalid, name)
	}
	if storedRec.OriginalFilename != "" && filepath.Base(storedRec.OriginalFilename) != name {
		return PruneProof{}, fmt.Errorf("%w: archived original_filename %q does not match %q", ErrArchiveInvalid, storedRec.OriginalFilename, name)
	}

	verifiedAt := now.UTC().Format(time.RFC3339Nano)
	if err := removeVerifiedRegularFile(root, dir, rootInfo, name, expectedFileSHA256, true); err != nil {
		return PruneProof{}, err
	}
	if err := syncRootDir(root); err != nil {
		return PruneProof{}, err
	}

	prunedAt := now.UTC().Format(time.RFC3339Nano)
	proof := PruneProof{
		Ack: Ack{
			Key:            ack.Key,
			ContentSHA256:  ack.ContentSHA256,
			Sequence:       ack.Sequence,
			CommittedAtUTC: ack.CommittedAtUTC,
			Backend:        ack.Backend,
			AlreadyPresent: ack.AlreadyPresent,
			Verified:       true,
		},
		PrunedPath:       filepath.Join(dir, name),
		PrunedFileSHA256: expectedFileSHA256,
		VerifiedAtUTC:    verifiedAt,
		PrunedAtUTC:      prunedAt,
	}
	if err := store.RecordPrune(ctx, proof); err != nil {
		return proof, err
	}
	return proof, nil
}

func (r *Reconciler) reconcileCardsDir(ctx context.Context, startAfter string, b *runBudget, report *MigrateReport) error {
	root, rootInfo, err := state.OpenReadRoot(r.cfg.CardsDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()

	buryingRooms := make(map[string]bool)
	buryingOverflow := false
	names, hasMoreInDir, err := listRootNamesPage(root, startAfter, b.remainingScan(), func(name string) {
		if idx := strings.Index(name, ".burying-"); idx > 0 {
			room := name[:idx]
			if !buryingRooms[room] {
				if len(buryingRooms) >= maxBuryingTracked {
					buryingOverflow = true
					return
				}
				buryingRooms[room] = true
			}
		}
	})
	if err != nil {
		return err
	}

	lastProcessed := startAfter
	for i, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		if isLiveCardFile(name) {
			b.scannedEntries++
			report.SkippedLive++
			lastProcessed = name
			report.Cursor = stageCards + "/" + name
			if b.exhausted() && (i+1 < len(names) || hasMoreInDir) {
				report.Truncated = true
				report.NextCursor = stageCards + "/" + lastProcessed
				b.stopped = true
				return nil
			}
			continue
		}
		roomName, kindClass, ok := classifyRetiredCardFile(name)
		if !ok {
			b.scannedEntries++
			lastProcessed = name
			report.Cursor = stageCards + "/" + name
			if b.exhausted() && (i+1 < len(names) || hasMoreInDir) {
				report.Truncated = true
				report.NextCursor = stageCards + "/" + lastProcessed
				b.stopped = true
				return nil
			}
			continue
		}

		if b.ingestedEntries >= b.maxIngestEntries {
			report.Truncated = true
			report.NextCursor = stageCards + "/" + lastProcessed
			b.stopped = true
			return nil
		}
		if info, statErr := root.Lstat(name); statErr == nil && info.Mode().IsRegular() {
			if b.bytesRead > 0 && b.bytesRead+info.Size() > b.maxBytesPerRun {
				report.Truncated = true
				report.NextCursor = stageCards + "/" + lastProcessed
				b.stopped = true
				return nil
			}
		}

		b.scannedEntries++
		report.Scanned++
		fullPath := filepath.Join(r.cfg.CardsDir, name)

		raw, fileSHA, err := readRegularFile(root, name, MaxPayloadBytes)
		if err != nil {
			b.addError(report, fullPath, err.Error())
			lastProcessed = name
			report.Cursor = stageCards + "/" + name
			if b.exhausted() && (i+1 < len(names) || hasMoreInDir) {
				report.Truncated = true
				report.NextCursor = stageCards + "/" + lastProcessed
				b.stopped = true
				return nil
			}
			continue
		}
		b.bytesRead += int64(len(raw))
		report.BytesRead += int64(len(raw))

		records, occurredAt, parseErr := parseCardArtifact(name, roomName, kindClass, raw, fileSHA, r.cfg.RepositoryID)
		if parseErr != nil {
			b.addError(report, fullPath, parseErr.Error())
			lastProcessed = name
			report.Cursor = stageCards + "/" + name
			if b.exhausted() && (i+1 < len(names) || hasMoreInDir) {
				report.Truncated = true
				report.NextCursor = stageCards + "/" + lastProcessed
				b.stopped = true
				return nil
			}
			continue
		}

		acks, allVerified := r.ingestAndVerifyRecords(ctx, records, fullPath, b, report)
		if allVerified && r.cfg.Prune {
			liveSibling, sibErr := hasLiveCardSiblingWithBurying(root, roomName, buryingRooms, buryingOverflow)
			switch {
			case sibErr != nil:
				b.addError(report, fullPath, sibErr.Error())
			case liveSibling || r.workspaceIsLive(roomName):
				report.SkippedLive++
			case !r.graceElapsed(occurredAt):
				report.DeferredGrace++
			default:
				if err := r.verifyAllAcks(ctx, acks); err != nil {
					b.addError(report, fullPath, err.Error())
				} else if err := removeVerifiedRegularFile(root, r.cfg.CardsDir, rootInfo, name, fileSHA, true); err != nil {
					b.addError(report, fullPath, err.Error())
				} else if err := syncRootDir(root); err != nil {
					b.addError(report, fullPath, err.Error())
				} else {
					nowStr := r.now().Format(time.RFC3339Nano)
					proof := PruneProof{
						Ack:              verifiedAckCopy(acks[0]),
						PrunedPath:       fullPath,
						PrunedFileSHA256: fileSHA,
						VerifiedAtUTC:    nowStr,
						PrunedAtUTC:      nowStr,
					}
					if err := r.store.RecordPrune(ctx, proof); err != nil {
						b.addError(report, fullPath, err.Error())
					}
					report.Pruned++
				}
			}
		}

		lastProcessed = name
		report.Cursor = stageCards + "/" + name
		if b.exhausted() && (i+1 < len(names) || hasMoreInDir) {
			report.Truncated = true
			report.NextCursor = stageCards + "/" + lastProcessed
			b.stopped = true
			return nil
		}
	}

	if hasMoreInDir {
		report.Truncated = true
		report.NextCursor = stageCards + "/" + lastProcessed
		b.stopped = true
	}
	return nil
}

func (r *Reconciler) reconcileGravesDir(ctx context.Context, startAfter string, b *runBudget, report *MigrateReport) error {
	root, rootInfo, err := state.OpenReadRoot(r.cfg.GravesDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()

	entries, hasMoreInDir, err := listRootNamesPage(root, startAfter, b.remainingScan(), nil)
	if err != nil {
		return err
	}

	lastProcessed := startAfter
	for i, entryID := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !state.Hex(entryID, 64) {
			b.scannedEntries++
			lastProcessed = entryID
			report.Cursor = stageGraves + "/" + entryID
			if b.exhausted() && (i+1 < len(entries) || hasMoreInDir) {
				report.Truncated = true
				report.NextCursor = stageGraves + "/" + lastProcessed
				b.stopped = true
				return nil
			}
			continue
		}
		info, err := root.Lstat(entryID)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			b.scannedEntries++
			lastProcessed = entryID
			report.Cursor = stageGraves + "/" + entryID
			if b.exhausted() && (i+1 < len(entries) || hasMoreInDir) {
				report.Truncated = true
				report.NextCursor = stageGraves + "/" + lastProcessed
				b.stopped = true
				return nil
			}
			continue
		}

		if b.ingestedEntries >= b.maxIngestEntries || b.bytesRead >= b.maxBytesPerRun {
			report.Truncated = true
			report.NextCursor = stageGraves + "/" + lastProcessed
			b.stopped = true
			return nil
		}

		b.scannedEntries++
		entryPath := filepath.Join(r.cfg.GravesDir, entryID)
		entryRoot, entryRootInfo, err := state.OpenReadRoot(entryPath)
		if err != nil {
			b.addError(report, entryPath, err.Error())
			lastProcessed = entryID
			report.Cursor = stageGraves + "/" + entryID
			if b.exhausted() && (i+1 < len(entries) || hasMoreInDir) {
				report.Truncated = true
				report.NextCursor = stageGraves + "/" + lastProcessed
				b.stopped = true
				return nil
			}
			continue
		}

		r.reconcileOneGrave(ctx, root, rootInfo, entryRoot, entryRootInfo, entryID, entryPath, b, report)
		_ = entryRoot.Close()

		lastProcessed = entryID
		report.Cursor = stageGraves + "/" + entryID
		if b.exhausted() && (i+1 < len(entries) || hasMoreInDir) {
			report.Truncated = true
			report.NextCursor = stageGraves + "/" + lastProcessed
			b.stopped = true
			return nil
		}
	}

	if hasMoreInDir {
		report.Truncated = true
		report.NextCursor = stageGraves + "/" + lastProcessed
		b.stopped = true
	}
	return nil
}

func (r *Reconciler) reconcileOneGrave(
	ctx context.Context,
	gravesRoot *os.Root,
	gravesInfo os.FileInfo,
	entryRoot *os.Root,
	entryInfo os.FileInfo,
	entryID, entryPath string,
	b *runBudget,
	report *MigrateReport,
) {
	children, truncated, err := listRootNamesBounded(entryRoot, maxGraveDirEntries)
	if err != nil {
		b.addError(report, entryPath, err.Error())
		return
	}
	childSet := make(map[string]struct{}, len(children))
	var purgeAttemptNames []string
	hasUnexpected := truncated
	for _, c := range children {
		childSet[c] = struct{}{}
		switch {
		case c == "INTENT" || c == "HEADSTONE" || c == "PURGED" || c == "room":
		case strings.HasPrefix(c, "PURGE-"):
			purgeAttemptNames = append(purgeAttemptNames, c)
		default:
			hasUnexpected = true
		}
	}
	sort.Strings(purgeAttemptNames)

	_, hasIntent := childSet["INTENT"]
	_, hasHeadstone := childSet["HEADSTONE"]
	_, hasPurged := childSet["PURGED"]
	_, hasRoom := childSet["room"]

	if !hasIntent || !hasHeadstone {

		report.SkippedLive++
		return
	}
	report.Scanned++

	intentRaw, intentSHA, err := readRegularFile(entryRoot, "INTENT", MaxPayloadBytes)
	if err != nil {
		b.addError(report, filepath.Join(entryPath, "INTENT"), err.Error())
		return
	}
	b.bytesRead += int64(len(intentRaw))
	report.BytesRead += int64(len(intentRaw))

	headstoneRaw, headstoneSHA, err := readRegularFile(entryRoot, "HEADSTONE", MaxPayloadBytes)
	if err != nil {
		b.addError(report, filepath.Join(entryPath, "HEADSTONE"), err.Error())
		return
	}
	b.bytesRead += int64(len(headstoneRaw))
	report.BytesRead += int64(len(headstoneRaw))

	buriedRec, err := buildGraveBuriedRecord(entryID, intentRaw, intentSHA, headstoneRaw, headstoneSHA)
	if err != nil {
		b.addError(report, entryPath, err.Error())
		return
	}
	buriedAcks, buriedOK := r.ingestAndVerifyRecords(ctx, []Record{buriedRec}, entryPath, b, report)
	if !buriedOK || len(buriedAcks) == 0 {
		return
	}
	buriedAck := buriedAcks[0]

	if hasRoom || !hasPurged {

		report.SkippedLive++
		return
	}

	purgedRaw, purgedSHA, err := readRegularFile(entryRoot, "PURGED", MaxPayloadBytes)
	if err != nil {
		b.addError(report, filepath.Join(entryPath, "PURGED"), err.Error())
		return
	}
	b.bytesRead += int64(len(purgedRaw))
	report.BytesRead += int64(len(purgedRaw))

	type purgeAttempt struct {
		Filename string          `json:"filename"`
		SHA256   string          `json:"sha256"`
		RawBytes string          `json:"raw_bytes"`
		Record   json.RawMessage `json:"record"`
	}
	attempts := make([]purgeAttempt, 0, len(purgeAttemptNames))
	attemptSHAs := make(map[string]string, len(purgeAttemptNames))
	for _, attemptName := range purgeAttemptNames {
		raw, sha, readErr := readRegularFile(entryRoot, attemptName, MaxPayloadBytes)
		if readErr != nil {
			b.addError(report, filepath.Join(entryPath, attemptName), readErr.Error())
			return
		}
		b.bytesRead += int64(len(raw))
		report.BytesRead += int64(len(raw))
		if err := validateJSONObjectBytes(raw); err != nil {
			b.addError(report, filepath.Join(entryPath, attemptName), err.Error())
			return
		}
		attempts = append(attempts, purgeAttempt{
			Filename: attemptName,
			SHA256:   sha,
			RawBytes: string(raw),
			Record:   json.RawMessage(bytes.TrimSpace(raw)),
		})
		attemptSHAs[attemptName] = sha
	}

	purgedRec, purgedAt, err := buildGravePurgedRecord(entryID, buriedRec.WorkspaceName, purgedRaw, purgedSHA, attempts)
	if err != nil {
		b.addError(report, entryPath, err.Error())
		return
	}
	purgedAcks, purgedOK := r.ingestAndVerifyRecords(ctx, []Record{purgedRec}, entryPath, b, report)
	if !purgedOK || len(purgedAcks) == 0 || !r.cfg.Prune {
		return
	}
	purgedAck := purgedAcks[0]

	if hasUnexpected {
		report.SkippedLive++
		return
	}
	if !r.graceElapsed(purgedAt) {
		report.DeferredGrace++
		return
	}

	if err := r.store.Verify(ctx, buriedAck); err != nil {
		b.addError(report, entryPath, err.Error())
		return
	}
	if err := r.store.Verify(ctx, purgedAck); err != nil {
		b.addError(report, entryPath, err.Error())
		return
	}

	freshChildren, freshTrunc, err := listRootNamesBounded(entryRoot, maxGraveDirEntries)
	if err != nil {
		b.addError(report, entryPath, err.Error())
		return
	}
	expectedFiles := map[string]string{
		"INTENT":    intentSHA,
		"HEADSTONE": headstoneSHA,
		"PURGED":    purgedSHA,
	}
	for k, v := range attemptSHAs {
		expectedFiles[k] = v
	}
	if freshTrunc || len(freshChildren) != len(expectedFiles) {
		report.SkippedLive++
		return
	}
	for _, c := range freshChildren {
		if _, ok := expectedFiles[c]; !ok {
			report.SkippedLive++
			return
		}
	}

	for _, c := range freshChildren {
		if err := removeVerifiedRegularFile(entryRoot, entryPath, entryInfo, c, expectedFiles[c], true); err != nil {
			b.addError(report, filepath.Join(entryPath, c), err.Error())
			return
		}
	}
	if err := syncRootDir(entryRoot); err != nil {
		b.addError(report, entryPath, err.Error())
		return
	}

	curInfo, err := gravesRoot.Lstat(entryID)
	if err != nil || !os.SameFile(entryInfo, curInfo) {
		b.addError(report, entryPath, "grave directory identity changed before removal")
		return
	}
	recheckRoot, recheckInfo, err := state.OpenReadRoot(r.cfg.GravesDir)
	if err != nil {
		b.addError(report, entryPath, err.Error())
		return
	}
	_ = recheckRoot.Close()
	if !os.SameFile(gravesInfo, recheckInfo) {
		b.addError(report, entryPath, "graves root identity changed before removal")
		return
	}
	if err := gravesRoot.Remove(entryID); err != nil {
		b.addError(report, entryPath, err.Error())
		return
	}
	if err := syncRootDir(gravesRoot); err != nil {
		b.addError(report, entryPath, err.Error())
		return
	}

	nowStr := r.now().Format(time.RFC3339Nano)
	for _, item := range []struct {
		ack Ack
		sha string
	}{
		{buriedAck, headstoneSHA},
		{purgedAck, purgedSHA},
	} {
		proof := PruneProof{
			Ack:              verifiedAckCopy(item.ack),
			PrunedPath:       entryPath,
			PrunedFileSHA256: item.sha,
			VerifiedAtUTC:    nowStr,
			PrunedAtUTC:      nowStr,
		}
		if err := r.store.RecordPrune(ctx, proof); err != nil {
			b.addError(report, entryPath, err.Error())
		}
	}
	report.Pruned++
}

func (r *Reconciler) reconcileBookmarksDir(ctx context.Context, startAfter string, b *runBudget, report *MigrateReport) error {
	root, rootInfo, err := state.OpenReadRoot(r.cfg.BookmarksDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()

	names, hasMoreInDir, err := listRootNamesPage(root, startAfter, b.remainingScan(), nil)
	if err != nil {
		return err
	}

	lastProcessed := startAfter
	for i, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !strings.HasSuffix(name, ".json") {
			b.scannedEntries++
			lastProcessed = name
			report.Cursor = stageBookmarks + "/" + name
			if b.exhausted() && (i+1 < len(names) || hasMoreInDir) {
				report.Truncated = true
				report.NextCursor = stageBookmarks + "/" + lastProcessed
				b.stopped = true
				return nil
			}
			continue
		}

		if b.ingestedEntries >= b.maxIngestEntries {
			report.Truncated = true
			report.NextCursor = stageBookmarks + "/" + lastProcessed
			b.stopped = true
			return nil
		}
		if info, statErr := root.Lstat(name); statErr == nil && info.Mode().IsRegular() {
			if b.bytesRead > 0 && b.bytesRead+info.Size() > b.maxBytesPerRun {
				report.Truncated = true
				report.NextCursor = stageBookmarks + "/" + lastProcessed
				b.stopped = true
				return nil
			}
		}

		b.scannedEntries++
		report.Scanned++
		fullPath := filepath.Join(r.cfg.BookmarksDir, name)
		raw, fileSHA, err := readRegularFile(root, name, MaxPayloadBytes)
		if err != nil {
			b.addError(report, fullPath, err.Error())
			lastProcessed = name
			report.Cursor = stageBookmarks + "/" + name
			if b.exhausted() && (i+1 < len(names) || hasMoreInDir) {
				report.Truncated = true
				report.NextCursor = stageBookmarks + "/" + lastProcessed
				b.stopped = true
				return nil
			}
			continue
		}
		b.bytesRead += int64(len(raw))
		report.BytesRead += int64(len(raw))

		rec, occurredAt, err := parseBookmarkRecord(name, raw, fileSHA)
		if err != nil {
			b.addError(report, fullPath, err.Error())
			lastProcessed = name
			report.Cursor = stageBookmarks + "/" + name
			if b.exhausted() && (i+1 < len(names) || hasMoreInDir) {
				report.Truncated = true
				report.NextCursor = stageBookmarks + "/" + lastProcessed
				b.stopped = true
				return nil
			}
			continue
		}
		acks, ok := r.ingestAndVerifyRecords(ctx, []Record{rec}, fullPath, b, report)
		if ok && len(acks) > 0 && r.cfg.Prune {
			if !r.graceElapsed(occurredAt) {
				report.DeferredGrace++
			} else if err := r.store.Verify(ctx, acks[0]); err != nil {
				b.addError(report, fullPath, err.Error())
			} else if err := removeVerifiedRegularFile(root, r.cfg.BookmarksDir, rootInfo, name, fileSHA, true); err != nil {
				b.addError(report, fullPath, err.Error())
			} else if err := syncRootDir(root); err != nil {
				b.addError(report, fullPath, err.Error())
			} else {
				nowStr := r.now().Format(time.RFC3339Nano)
				proof := PruneProof{
					Ack:              verifiedAckCopy(acks[0]),
					PrunedPath:       fullPath,
					PrunedFileSHA256: fileSHA,
					VerifiedAtUTC:    nowStr,
					PrunedAtUTC:      nowStr,
				}
				if err := r.store.RecordPrune(ctx, proof); err != nil {
					b.addError(report, fullPath, err.Error())
				}
				report.Pruned++
			}
		}

		lastProcessed = name
		report.Cursor = stageBookmarks + "/" + name
		if b.exhausted() && (i+1 < len(names) || hasMoreInDir) {
			report.Truncated = true
			report.NextCursor = stageBookmarks + "/" + lastProcessed
			b.stopped = true
			return nil
		}
	}

	if hasMoreInDir {
		report.Truncated = true
		report.NextCursor = stageBookmarks + "/" + lastProcessed
		b.stopped = true
	}
	return nil
}

func (r *Reconciler) reconcileRetiredCardsDir(ctx context.Context, startAfter string, b *runBudget, report *MigrateReport) error {
	root, rootInfo, err := state.OpenReadRoot(r.cfg.RetiredCardsDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()

	names, hasMoreInDir, err := listRootNamesPage(root, startAfter, b.remainingScan(), nil)
	if err != nil {
		return err
	}

	lastProcessed := startAfter
	for i, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !strings.HasSuffix(name, ".json") {
			b.scannedEntries++
			lastProcessed = name
			report.Cursor = stageRetiredCards + "/" + name
			if b.exhausted() && (i+1 < len(names) || hasMoreInDir) {
				report.Truncated = true
				report.NextCursor = stageRetiredCards + "/" + lastProcessed
				b.stopped = true
				return nil
			}
			continue
		}

		if b.ingestedEntries >= b.maxIngestEntries {
			report.Truncated = true
			report.NextCursor = stageRetiredCards + "/" + lastProcessed
			b.stopped = true
			return nil
		}
		if info, statErr := root.Lstat(name); statErr == nil && info.Mode().IsRegular() {
			if b.bytesRead > 0 && b.bytesRead+info.Size() > b.maxBytesPerRun {
				report.Truncated = true
				report.NextCursor = stageRetiredCards + "/" + lastProcessed
				b.stopped = true
				return nil
			}
		}

		b.scannedEntries++
		report.Scanned++
		fullPath := filepath.Join(r.cfg.RetiredCardsDir, name)
		raw, fileSHA, err := readRegularFile(root, name, MaxPayloadBytes)
		if err != nil {
			b.addError(report, fullPath, err.Error())
			lastProcessed = name
			report.Cursor = stageRetiredCards + "/" + name
			if b.exhausted() && (i+1 < len(names) || hasMoreInDir) {
				report.Truncated = true
				report.NextCursor = stageRetiredCards + "/" + lastProcessed
				b.stopped = true
				return nil
			}
			continue
		}
		b.bytesRead += int64(len(raw))
		report.BytesRead += int64(len(raw))

		rec, occurredAt, err := parseStandaloneRetiredCard(name, raw, fileSHA)
		if err != nil {
			b.addError(report, fullPath, err.Error())
			lastProcessed = name
			report.Cursor = stageRetiredCards + "/" + name
			if b.exhausted() && (i+1 < len(names) || hasMoreInDir) {
				report.Truncated = true
				report.NextCursor = stageRetiredCards + "/" + lastProcessed
				b.stopped = true
				return nil
			}
			continue
		}
		acks, ok := r.ingestAndVerifyRecords(ctx, []Record{rec}, fullPath, b, report)
		if ok && len(acks) > 0 && r.cfg.Prune {
			if r.workspaceIsLive(rec.WorkspaceName) {
				report.SkippedLive++
			} else if !r.graceElapsed(occurredAt) {
				report.DeferredGrace++
			} else if err := r.store.Verify(ctx, acks[0]); err != nil {
				b.addError(report, fullPath, err.Error())
			} else if err := removeVerifiedRegularFile(root, r.cfg.RetiredCardsDir, rootInfo, name, fileSHA, true); err != nil {
				b.addError(report, fullPath, err.Error())
			} else if err := syncRootDir(root); err != nil {
				b.addError(report, fullPath, err.Error())
			} else {
				nowStr := r.now().Format(time.RFC3339Nano)
				proof := PruneProof{
					Ack:              verifiedAckCopy(acks[0]),
					PrunedPath:       fullPath,
					PrunedFileSHA256: fileSHA,
					VerifiedAtUTC:    nowStr,
					PrunedAtUTC:      nowStr,
				}
				if err := r.store.RecordPrune(ctx, proof); err != nil {
					b.addError(report, fullPath, err.Error())
				}
				report.Pruned++
			}
		}

		lastProcessed = name
		report.Cursor = stageRetiredCards + "/" + name
		if b.exhausted() && (i+1 < len(names) || hasMoreInDir) {
			report.Truncated = true
			report.NextCursor = stageRetiredCards + "/" + lastProcessed
			b.stopped = true
			return nil
		}
	}

	if hasMoreInDir {
		report.Truncated = true
		report.NextCursor = stageRetiredCards + "/" + lastProcessed
		b.stopped = true
	}
	return nil
}

func (r *Reconciler) ingestAndVerifyRecords(ctx context.Context, records []Record, sourcePath string, b *runBudget, report *MigrateReport) ([]Ack, bool) {
	if len(records) == 0 {
		return nil, false
	}
	acks := make([]Ack, 0, len(records))
	allOK := true
	for _, rec := range records {
		b.ingestedEntries++
		ack, err := r.store.Ingest(ctx, rec)
		if err != nil {
			allOK = false
			var conflict *ConflictError
			if errors.As(err, &conflict) {
				report.Conflicted++
			} else {
				b.addPending(report, BacklogItem{
					Key:              rec.Key,
					State:            BacklogPending,
					OriginalFilename: rec.OriginalFilename,
					ContentSHA256:    rec.ContentSHA256,
					ObservedAtUTC:    rec.OccurredAtUTC,
				})
			}
			b.addError(report, sourcePath, err.Error())
			continue
		}
		if ack.AlreadyPresent {
			report.AlreadyPresent++
		} else {
			report.Ingested++
		}
		if err := r.store.Verify(ctx, ack); err != nil {
			allOK = false
			b.addPending(report, BacklogItem{
				Key:              rec.Key,
				State:            BacklogPending,
				OriginalFilename: rec.OriginalFilename,
				ContentSHA256:    rec.ContentSHA256,
				ObservedAtUTC:    rec.OccurredAtUTC,
			})
			b.addError(report, sourcePath, err.Error())
			continue
		}
		report.Verified++
		acks = append(acks, ack)
	}
	return acks, allOK
}

func (r *Reconciler) verifyAllAcks(ctx context.Context, acks []Ack) error {
	if len(acks) == 0 {
		return ErrArchiveNotFound
	}
	for _, ack := range acks {
		if err := r.store.Verify(ctx, ack); err != nil {
			return err
		}
	}
	return nil
}

func (r *Reconciler) workspaceIsLive(workspace string) bool {
	if workspace == "" {
		return false
	}
	if r.cfg.LiveWorkspaceCheck != nil {
		live, err := r.cfg.LiveWorkspaceCheck(workspace)
		if err != nil || live {
			return true
		}
	}
	if r.cfg.WorkspacesDir != "" {
		if _, err := os.Lstat(filepath.Join(r.cfg.WorkspacesDir, workspace)); err == nil || !errors.Is(err, os.ErrNotExist) {
			return true
		}
	}
	return false
}

func (r *Reconciler) graceElapsed(occurredAt string) bool {
	grace := r.grace()
	if grace <= 0 {
		return true
	}
	ts, err := time.Parse(time.RFC3339Nano, occurredAt)
	if err != nil {
		return false
	}
	return !r.now().Before(ts.UTC().Add(grace))
}

func verifiedAckCopy(ack Ack) Ack {
	cp := ack
	cp.Verified = true
	return cp
}

func isLiveCardFile(name string) bool {
	for _, suffix := range liveCardSuffixes {
		if strings.HasSuffix(name, suffix) {
			return true
		}
	}
	if strings.Contains(name, ".burying-") {
		return true
	}
	return false
}

func isAlwaysLiveCardMarker(name string) bool {
	for _, suffix := range alwaysLiveMarkerSuffixes {
		if strings.HasSuffix(name, suffix) {
			return true
		}
	}
	if strings.Contains(name, ".burying-") {
		return true
	}
	return false
}

func hasAlwaysLiveMarkerSibling(root *os.Root, roomName string) (bool, error) {
	for _, suffix := range alwaysLiveMarkerSuffixes {
		_, err := root.Lstat(roomName + suffix)
		if err == nil {
			return true, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return true, err
		}
	}
	return dirHasPrefixMatch(root, roomName+".burying-")
}

func hasLiveCardSiblingWithBurying(root *os.Root, roomName string, buryingRooms map[string]bool, buryingOverflow bool) (bool, error) {
	if buryingOverflow || buryingRooms[roomName] {
		return true, nil
	}
	for _, suffix := range liveCardSuffixes {
		_, err := root.Lstat(roomName + suffix)
		if err == nil {
			return true, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return true, err
		}
	}
	return false, nil
}

func hasLiveCardSiblingDirect(root *os.Root, roomName string) (bool, error) {
	for _, suffix := range liveCardSuffixes {
		_, err := root.Lstat(roomName + suffix)
		if err == nil {
			return true, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return true, err
		}
	}
	return dirHasPrefixMatch(root, roomName+".burying-")
}

func classifyRetiredCardFile(name string) (roomName, kindClass string, ok bool) {
	if strings.HasPrefix(name, ".") || strings.ContainsAny(name, "/\\\x00") {
		return "", "", false
	}
	if strings.HasSuffix(name, ".retired") {
		room := strings.TrimSuffix(name, ".retired")
		if room != "" && !strings.Contains(room, ".") {
			return room, "retired", true
		}
	}
	if idx := strings.Index(name, ".returned-"); idx > 0 {
		room := name[:idx]
		leasePrefix := name[idx+len(".returned-"):]
		if !strings.Contains(room, ".") && state.Hex(leasePrefix, 12) {
			return room, "returned_ledger", true
		}
	}
	if idx := strings.Index(name, ".released-"); idx > 0 {
		room := name[:idx]
		suffix := name[idx+len(".released-"):]
		if suffix != "" && !strings.Contains(room, ".") {
			return room, "released", true
		}
	}
	if idx := strings.Index(name, ".buried-"); idx > 0 {
		room := name[:idx]
		suffix := name[idx+len(".buried-"):]
		if suffix != "" && !strings.Contains(room, ".") {
			return room, "buried_receipt", true
		}
	}
	return "", "", false
}

func parseCardArtifact(filename, fallbackRoom, kindClass string, raw []byte, fileSHA, fallbackRepoID string) ([]Record, string, error) {
	obj, err := decodeStrictObject(raw)
	if err != nil {
		return nil, "", err
	}
	schema := stringField(obj, "schema")
	if schema == "" {
		return nil, "", fmt.Errorf("%w: missing schema in %s", ErrArchiveInvalid, filename)
	}

	if kindClass == "returned_ledger" {
		rec, occurred, err := parseReturnLedgerArtifact(filename, fallbackRoom, schema, obj, raw, fileSHA, fallbackRepoID)
		if err != nil {
			return nil, "", err
		}
		return []Record{rec}, occurred, nil
	}

	if kindClass == "released" || kindClass == "buried_receipt" {
		ws := stringField(obj, "workspace_name")
		if ws == "" {
			if reqObj, ok := obj["request"].(map[string]any); ok {
				ws = stringField(reqObj, "name")
			}
		}
		if ws != "" && fallbackRoom != "" && ws != fallbackRoom {
			return nil, "", fmt.Errorf("%w: workspace_name %q does not match filename room %q", ErrArchiveInvalid, ws, fallbackRoom)
		}
		if ws == "" {
			ws = fallbackRoom
		}
		occurred := firstNonEmpty(
			stringField(obj, "released_at_utc"),
			stringField(obj, "buried_at_utc"),
			stringField(obj, "retired_at_utc"),
			nestedStringField(obj, "physical_burial", "buried_at_utc"),
		)
		key, err := AllocatorCardKey(ws, fileSHA)
		if err != nil {
			return nil, "", err
		}
		rec := Record{
			Key:                key,
			ContentSHA256:      fileSHA,
			SourceSchema:       schema,
			WorkspaceName:      ws,
			NodeName:           stringField(obj, "node"),
			CandidateCommit:    firstNonEmpty(stringField(obj, "allocator_commit"), nestedStringField(obj, "request", "commit")),
			CardSHA256:         firstNonEmpty(stringField(obj, "card_sha256"), nestedStringField(obj, "request", "card_sha256")),
			GraveEntryID:       nestedStringField(obj, "physical_burial", "entry_id"),
			OriginalFilename:   filename,
			OriginalFileSHA256: fileSHA,
			OccurredAtUTC:      occurred,
			Payload:            raw,
		}
		return []Record{rec}, occurred, nil
	}

	if retObj, ok := obj["retirement"].(map[string]any); ok {
		retName := stringField(retObj, "name")
		if retName != "" && fallbackRoom != "" && retName != fallbackRoom {
			return nil, "", fmt.Errorf("%w: leaf retirement name %q does not match filename room %q", ErrArchiveInvalid, retName, fallbackRoom)
		}
		ws := firstNonEmpty(retName, fallbackRoom)
		op := stringField(obj, "operation")
		occurred := firstNonEmpty(stringField(obj, "retired_at"), stringField(obj, "retired_at_utc"))
		key, err := LeafHeadstoneKey(ws, op)
		if err != nil {
			return nil, "", err
		}
		rec := Record{
			Key:                key,
			ContentSHA256:      fileSHA,
			SourceSchema:       schema,
			WorkspaceName:      ws,
			RepositoryID:       stringField(retObj, "repository"),
			OriginalFilename:   filename,
			OriginalFileSHA256: fileSHA,
			OccurredAtUTC:      occurred,
			Payload:            raw,
		}
		out := []Record{rec}
		if beforeObj, ok := retObj["before"].(map[string]any); ok {
			if cardBytes := stringField(beforeObj, "card_bytes"); cardBytes != "" {
				cardRaw := []byte(cardBytes)
				cardSHA := state.Digest(cardRaw)
				if wantCardSHA := nestedStringField(beforeObj, "card", "sha256"); wantCardSHA == "" || wantCardSHA == cardSHA {
					if cardObj, err := decodeStrictObject(cardRaw); err == nil {
						if cardKey, err := RetiredCardKey(ws, cardSHA); err == nil {
							out = append(out, Record{
								Key:                cardKey,
								ContentSHA256:      cardSHA,
								SourceSchema:       firstNonEmpty(stringField(cardObj, "schema"), schema),
								WorkspaceName:      ws,
								CardSHA256:         cardSHA,
								OriginalFilename:   filename,
								OriginalFileSHA256: cardSHA,
								OccurredAtUTC:      firstNonEmpty(stringField(cardObj, "created_at_utc"), occurred),
								Payload:            cardRaw,
							})
						}
					}
				}
			}
		}
		return out, occurred, nil
	}

	wsField := stringField(obj, "workspace_name")
	if wsField != "" && fallbackRoom != "" && wsField != fallbackRoom {
		return nil, "", fmt.Errorf("%w: workspace_name %q does not match filename room %q", ErrArchiveInvalid, wsField, fallbackRoom)
	}
	ws := firstNonEmpty(wsField, fallbackRoom)
	finalOp := firstNonEmpty(stringField(obj, "final_operation"), stringField(obj, "forget_operation"))
	cardSHA := stringField(obj, "card_sha256")
	occurred := firstNonEmpty(stringField(obj, "retired_at_utc"), stringField(obj, "retired_at"))
	key, err := CardHeadstoneKey(ws, finalOp, cardSHA)
	if err != nil {
		return nil, "", err
	}
	primary := Record{
		Key:                key,
		ContentSHA256:      fileSHA,
		SourceSchema:       schema,
		WorkspaceName:      ws,
		NodeName:           stringField(obj, "node"),
		EventID:            stringField(obj, "event"),
		LandingTxID:        stringField(obj, "landing"),
		CandidateCommit:    stringField(obj, "candidate"),
		WorkingCopyCommit:  stringField(obj, "working_copy_commit"),
		CardSHA256:         cardSHA,
		GraveEntryID:       stringField(obj, "grave_entry_id"),
		OriginalFilename:   filename,
		OriginalFileSHA256: fileSHA,
		OccurredAtUTC:      occurred,
		Payload:            raw,
	}
	out := []Record{primary}

	if cardBytes := stringField(obj, "card_bytes"); cardBytes != "" {
		cardRaw := []byte(cardBytes)
		computed := state.Digest(cardRaw)
		if cardSHA != "" && cardSHA != computed {
			return nil, "", fmt.Errorf("%w: embedded card_bytes digest mismatch in %s", ErrArchiveInvalid, filename)
		}
		cardObj, err := decodeStrictObject(cardRaw)
		if err != nil {
			return nil, "", fmt.Errorf("%w: invalid embedded card_bytes in %s: %v", ErrArchiveInvalid, filename, err)
		}
		cardKey, err := RetiredCardKey(ws, computed)
		if err != nil {
			return nil, "", err
		}
		out = append(out, Record{
			Key:                cardKey,
			ContentSHA256:      computed,
			SourceSchema:       firstNonEmpty(stringField(cardObj, "schema"), schema),
			WorkspaceName:      ws,
			NodeName:           firstNonEmpty(stringField(cardObj, "node"), primary.NodeName),
			CandidateCommit:    stringField(cardObj, "source_commit"),
			CardSHA256:         computed,
			OriginalFilename:   filename,
			OriginalFileSHA256: computed,
			OccurredAtUTC:      firstNonEmpty(stringField(cardObj, "created_at_utc"), occurred),
			Payload:            cardRaw,
		})
	}

	if rawList, ok := obj["deleted_bookmarks"].([]any); ok {
		landingTx := firstNonEmpty(primary.LandingTxID, finalOp)
		for _, item := range rawList {
			bmObj, ok := item.(map[string]any)
			if !ok {
				continue
			}
			bmName := stringField(bmObj, "name")
			bmTarget := stringField(bmObj, "target")
			if bmName == "" || bmTarget == "" {
				continue
			}
			bmKey, err := LandedTrainBookmarkKey(bmName, bmTarget, landingTx)
			if err != nil {
				return nil, "", err
			}
			bmPayload, err := state.Encode(struct {
				Schema               string `json:"schema"`
				BookmarkName         string `json:"bookmark_name"`
				TargetCommit         string `json:"target_commit"`
				WorkspaceName        string `json:"workspace_name"`
				LandingTransactionID string `json:"landing_transaction_id"`
				DeletedOperation     string `json:"deleted_operation"`
				DeletedAtUTC         string `json:"deleted_at_utc"`
				Node                 string `json:"node,omitempty"`
				SourceHeadstoneSHA   string `json:"source_headstone_sha256"`
			}{
				Schema:               Schema,
				BookmarkName:         bmName,
				TargetCommit:         bmTarget,
				WorkspaceName:        ws,
				LandingTransactionID: landingTx,
				DeletedOperation:     finalOp,
				DeletedAtUTC:         occurred,
				Node:                 primary.NodeName,
				SourceHeadstoneSHA:   fileSHA,
			})
			if err != nil {
				return nil, "", err
			}
			out = append(out, Record{
				Key:                bmKey,
				ContentSHA256:      state.Digest(bmPayload),
				SourceSchema:       Schema,
				WorkspaceName:      ws,
				NodeName:           primary.NodeName,
				LandingTxID:        landingTx,
				CandidateCommit:    bmTarget,
				BookmarkName:       bmName,
				CardSHA256:         cardSHA,
				OriginalFilename:   filename,
				OriginalFileSHA256: fileSHA,
				OccurredAtUTC:      occurred,
				Payload:            bmPayload,
			})
		}
	}

	return out, occurred, nil
}

func parseReturnLedgerArtifact(filename, roomName, schema string, obj map[string]any, raw []byte, fileSHA, fallbackRepoID string) (Record, string, error) {
	idx := strings.Index(filename, ".returned-")
	if idx <= 0 {
		return Record{}, "", fmt.Errorf("%w: invalid return ledger filename %s", ErrArchiveInvalid, filename)
	}
	leasePrefix := filename[idx+len(".returned-"):]
	if !state.Hex(leasePrefix, 12) {
		return Record{}, "", fmt.Errorf("%w: invalid return ledger lease prefix in %s", ErrArchiveInvalid, filename)
	}
	if authVal, hasAuth := obj["authority"]; hasAuth {
		if b, ok := authVal.(bool); !ok || b {
			return Record{}, "", fmt.Errorf("%w: return ledger %s must be inert (authority=false)", ErrArchiveInvalid, filename)
		}
	}

	topPool := stringField(obj, "pool_id")
	freePool := nestedStringField(obj, "free", "pool_id")
	if topPool != "" && freePool != "" && topPool != freePool {
		return Record{}, "", fmt.Errorf("%w: return ledger %s pool_id mismatch (%q vs %q)", ErrArchiveInvalid, filename, topPool, freePool)
	}
	poolID := firstNonEmpty(topPool, freePool)
	if poolID == "" || poolID != roomName {
		return Record{}, "", fmt.Errorf("%w: return ledger %s pool_id %q does not match filename room %q", ErrArchiveInvalid, filename, poolID, roomName)
	}

	topLease := stringField(obj, "lease_id")
	freeLastLease := nestedStringField(obj, "free", "last_lease_id")
	topLastLease := stringField(obj, "last_lease_id")
	if topLease != "" && freeLastLease != "" && topLease != freeLastLease {
		return Record{}, "", fmt.Errorf("%w: return ledger %s lease_id differs from free.last_lease_id", ErrArchiveInvalid, filename)
	}
	leaseID := firstNonEmpty(topLease, freeLastLease, topLastLease)
	if !state.Hex(leaseID, 32) {
		return Record{}, "", fmt.Errorf("%w: return ledger %s requires full 32-char lowercase hex lease_id", ErrArchiveInvalid, filename)
	}
	if !strings.HasPrefix(leaseID, leasePrefix) {
		return Record{}, "", fmt.Errorf("%w: return ledger %s lease_id does not match filename prefix %s", ErrArchiveInvalid, filename, leasePrefix)
	}

	repoIdentity := deriveReturnLedgerRepoIdentity(obj, fallbackRepoID)
	if repoIdentity == "" {
		return Record{}, "", fmt.Errorf("%w: return ledger %s missing repository identity", ErrArchiveInvalid, filename)
	}

	key, err := ReturnLedgerEventKey(repoIdentity, poolID, leaseID, fileSHA)
	if err != nil {
		return Record{}, "", err
	}
	occurred := firstNonEmpty(stringField(obj, "returned_at_utc"), nestedStringField(obj, "free", "returned_at_utc"))
	return Record{
		Key:                key,
		ContentSHA256:      fileSHA,
		SourceSchema:       schema,
		WorkspaceName:      poolID,
		RepositoryID:       repoIdentity,
		EventID:            leaseID,
		CandidateCommit:    firstNonEmpty(nestedStringField(obj, "free", "base_commit"), stringField(obj, "base_commit")),
		WorkingCopyCommit:  firstNonEmpty(nestedStringField(obj, "free", "working_copy_commit"), stringField(obj, "working_copy_commit")),
		TreeID:             firstNonEmpty(nestedStringField(obj, "free", "recorded_tree"), stringField(obj, "recorded_tree")),
		CardSHA256:         firstNonEmpty(stringField(obj, "card_sha256"), nestedStringField(obj, "free", "card_sha256")),
		OriginalFilename:   filename,
		OriginalFileSHA256: fileSHA,
		OccurredAtUTC:      occurred,
		Payload:            raw,
	}, occurred, nil
}

func deriveReturnLedgerRepoIdentity(obj map[string]any, fallbackRepoID string) string {
	if repoID := stringField(obj, "repository_id"); safeSegment(repoID) {
		return repoID
	}
	if ptr := nestedStringField(obj, "free", "jj_repo_pointer_sha256"); state.Hex(ptr, 64) {
		return ptr
	}
	if ptr := stringField(obj, "jj_repo_pointer_sha256"); state.Hex(ptr, 64) {
		return ptr
	}
	if repoPath := stringField(obj, "repository"); repoPath != "" {
		return RepositoryIdentityDigest(repoPath)
	}
	if fallbackRepoID != "" {
		if safeSegment(fallbackRepoID) {
			return fallbackRepoID
		}
		return RepositoryIdentityDigest(fallbackRepoID)
	}
	if root := firstNonEmpty(stringField(obj, "root"), nestedStringField(obj, "free", "root")); root != "" && filepath.IsAbs(root) && filepath.Clean(root) == root {
		return RepositoryIdentityDigest(filepath.Dir(root))
	}
	return ""
}

func buildGraveBuriedRecord(entryID string, intentRaw []byte, intentSHA string, headstoneRaw []byte, headstoneSHA string) (Record, error) {
	intentObj, err := decodeStrictObject(intentRaw)
	if err != nil {
		return Record{}, err
	}
	headstoneObj, err := decodeStrictObject(headstoneRaw)
	if err != nil {
		return Record{}, err
	}
	if stringField(intentObj, "entry_id") != entryID || stringField(headstoneObj, "entry_id") != entryID {
		return Record{}, fmt.Errorf("%w: grave entry_id mismatch for %s", ErrArchiveInvalid, entryID)
	}
	key, err := GraveBuriedKey(entryID)
	if err != nil {
		return Record{}, err
	}
	bindingObj, _ := intentObj["binding"].(map[string]any)
	ws := stringField(bindingObj, "name")
	commit := stringField(bindingObj, "commit")
	cardSHA := stringField(bindingObj, "card_sha256")
	occurred := stringField(headstoneObj, "buried_at_utc")
	sourceSchema := firstNonEmpty(stringField(headstoneObj, "schema"), stringField(intentObj, "schema"), Schema)

	payload, err := state.Encode(struct {
		Schema          string          `json:"schema"`
		Phase           string          `json:"phase"`
		EntryID         string          `json:"entry_id"`
		IntentSHA256    string          `json:"intent_sha256"`
		IntentBytes     string          `json:"intent_bytes"`
		HeadstoneSHA256 string          `json:"headstone_sha256"`
		HeadstoneBytes  string          `json:"headstone_bytes"`
		Intent          json.RawMessage `json:"intent"`
		Headstone       json.RawMessage `json:"headstone"`
	}{
		Schema:          Schema,
		Phase:           "buried",
		EntryID:         entryID,
		IntentSHA256:    intentSHA,
		IntentBytes:     string(intentRaw),
		HeadstoneSHA256: headstoneSHA,
		HeadstoneBytes:  string(headstoneRaw),
		Intent:          json.RawMessage(bytes.TrimSpace(intentRaw)),
		Headstone:       json.RawMessage(bytes.TrimSpace(headstoneRaw)),
	})
	if err != nil {
		return Record{}, err
	}
	return Record{
		Key:                key,
		ContentSHA256:      state.Digest(payload),
		SourceSchema:       sourceSchema,
		WorkspaceName:      ws,
		CandidateCommit:    commit,
		CardSHA256:         cardSHA,
		GraveEntryID:       entryID,
		OriginalFilename:   entryID + "/HEADSTONE",
		OriginalFileSHA256: headstoneSHA,
		OccurredAtUTC:      occurred,
		Payload:            payload,
	}, nil
}

func buildGravePurgedRecord(entryID, workspaceName string, purgedRaw []byte, purgedSHA string, attempts any) (Record, string, error) {
	purgedObj, err := decodeStrictObject(purgedRaw)
	if err != nil {
		return Record{}, "", err
	}
	if stringField(purgedObj, "entry_id") != entryID {
		return Record{}, "", fmt.Errorf("%w: grave PURGED entry_id mismatch for %s", ErrArchiveInvalid, entryID)
	}
	key, err := GravePurgedKey(entryID)
	if err != nil {
		return Record{}, "", err
	}
	occurred := stringField(purgedObj, "at_utc")
	sourceSchema := firstNonEmpty(stringField(purgedObj, "schema"), Schema)

	payload, err := state.Encode(struct {
		Schema        string          `json:"schema"`
		Phase         string          `json:"phase"`
		EntryID       string          `json:"entry_id"`
		PurgedSHA256  string          `json:"purged_sha256"`
		PurgedBytes   string          `json:"purged_bytes"`
		Purged        json.RawMessage `json:"purged"`
		PurgeAttempts any             `json:"purge_attempts"`
	}{
		Schema:        Schema,
		Phase:         "purged",
		EntryID:       entryID,
		PurgedSHA256:  purgedSHA,
		PurgedBytes:   string(purgedRaw),
		Purged:        json.RawMessage(bytes.TrimSpace(purgedRaw)),
		PurgeAttempts: attempts,
	})
	if err != nil {
		return Record{}, "", err
	}
	return Record{
		Key:                key,
		ContentSHA256:      state.Digest(payload),
		SourceSchema:       sourceSchema,
		WorkspaceName:      workspaceName,
		GraveEntryID:       entryID,
		OriginalFilename:   entryID + "/PURGED",
		OriginalFileSHA256: purgedSHA,
		OccurredAtUTC:      occurred,
		Payload:            payload,
	}, occurred, nil
}

func parseBookmarkRecord(filename string, raw []byte, fileSHA string) (Record, string, error) {
	obj, err := decodeStrictObject(raw)
	if err != nil {
		return Record{}, "", err
	}
	schema := firstNonEmpty(stringField(obj, "schema"), Schema)
	bmName := stringField(obj, "bookmark_name")
	target := stringField(obj, "target_commit")
	kindHint := stringField(obj, "kind")
	landingTx := firstNonEmpty(stringField(obj, "landing_transaction_id"), stringField(obj, "landing_tx_id"))

	var key Key
	var occurred string
	if kindHint == string(KindBuriedBookmark) || strings.HasPrefix(bmName, "buried/") || (landingTx == "" && stringField(obj, "buried_at_utc") != "") {
		key, err = BuriedBookmarkKey(bmName, target)
		if err != nil {
			return Record{}, "", err
		}
		occurred = firstNonEmpty(stringField(obj, "buried_at_utc"), stringField(obj, "occurred_at_utc"))
	} else {
		key, err = LandedTrainBookmarkKey(bmName, target, landingTx)
		if err != nil {
			return Record{}, "", err
		}
		occurred = firstNonEmpty(stringField(obj, "deleted_at_utc"), stringField(obj, "occurred_at_utc"))
	}

	return Record{
		Key:                key,
		ContentSHA256:      fileSHA,
		SourceSchema:       schema,
		WorkspaceName:      stringField(obj, "workspace_name"),
		NodeName:           stringField(obj, "node"),
		LandingTxID:        landingTx,
		CandidateCommit:    target,
		TreeID:             stringField(obj, "tree_id"),
		BookmarkName:       bmName,
		CardSHA256:         stringField(obj, "card_sha256"),
		OriginalFilename:   filename,
		OriginalFileSHA256: fileSHA,
		OccurredAtUTC:      occurred,
		Payload:            raw,
	}, occurred, nil
}

func parseStandaloneRetiredCard(filename string, raw []byte, fileSHA string) (Record, string, error) {
	obj, err := decodeStrictObject(raw)
	if err != nil {
		return Record{}, "", err
	}
	schema := stringField(obj, "schema")
	if schema == "" {
		return Record{}, "", fmt.Errorf("%w: missing schema in %s", ErrArchiveInvalid, filename)
	}
	ws := stringField(obj, "workspace_name")
	key, err := RetiredCardKey(ws, fileSHA)
	if err != nil {
		return Record{}, "", err
	}
	occurred := firstNonEmpty(stringField(obj, "retired_at_utc"), stringField(obj, "created_at_utc"))
	return Record{
		Key:                key,
		ContentSHA256:      fileSHA,
		SourceSchema:       schema,
		WorkspaceName:      ws,
		NodeName:           stringField(obj, "node"),
		CandidateCommit:    stringField(obj, "source_commit"),
		CardSHA256:         fileSHA,
		OriginalFilename:   filename,
		OriginalFileSHA256: fileSHA,
		OccurredAtUTC:      occurred,
		Payload:            raw,
	}, occurred, nil
}

func decodeStrictObject(raw []byte) (map[string]any, error) {
	if err := validateJSONObjectBytes(raw); err != nil {
		return nil, err
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrArchiveInvalid, err)
	}
	return obj, nil
}

func validateJSONObjectBytes(raw []byte) error {
	if len(raw) == 0 || len(raw) > MaxPayloadBytes || !utf8.Valid(raw) || bytes.IndexByte(raw, 0) >= 0 || !json.Valid(raw) {
		return fmt.Errorf("%w: invalid UTF-8 JSON bytes", ErrArchiveInvalid)
	}
	if _, err := jqjson.DecodeDuplicateFreeObject(raw); err != nil {
		return fmt.Errorf("%w: %v", ErrArchiveInvalid, err)
	}
	return nil
}

func stringField(obj map[string]any, key string) string {
	if obj == nil {
		return ""
	}
	if v, ok := obj[key].(string); ok {
		return v
	}
	return ""
}

func nestedStringField(obj map[string]any, parent, child string) string {
	if obj == nil {
		return ""
	}
	sub, ok := obj[parent].(map[string]any)
	if !ok {
		return ""
	}
	return stringField(sub, child)
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// listRootNamesPage reads directory entries in bounded Readdirnames batches
// (never Readdirnames(-1)) and keeps only a bounded O(limit) max-heap of the
// lexicographically smallest entry names strictly greater than startAfter.
// The optional observe callback sees each directory entry name during streaming.
func listRootNamesPage(root *os.Root, startAfter string, limit int, observe func(string)) ([]string, bool, error) {
	if limit <= 0 {
		return nil, false, nil
	}
	dir, err := root.Open(".")
	if err != nil {
		return nil, false, err
	}

	heapBuf := make([]string, 0, min(limit, dirReadBatchSize))
	hasMore := false
	rawSeen := 0
	var readErr error

	for {
		batch, err := dir.Readdirnames(dirReadBatchSize)
		for _, name := range batch {
			rawSeen++
			if rawSeen > maxRawDirEntries {
				readErr = fmt.Errorf("%w: directory entry count exceeded safety bound %d", ErrArchiveInvalid, maxRawDirEntries)
				break
			}
			if observe != nil {
				observe(name)
			}
			if startAfter != "" && name <= startAfter {
				continue
			}
			if len(heapBuf) < limit {
				heapBuf = heapPushString(heapBuf, name)
			} else {
				hasMore = true
				if name < heapBuf[0] {
					heapBuf[0] = name
					heapSiftDownString(heapBuf, 0)
				}
			}
		}
		if readErr != nil {
			break
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			readErr = err
			break
		}
	}
	closeErr := dir.Close()
	if readErr != nil || closeErr != nil {
		return nil, false, errors.Join(readErr, closeErr)
	}
	sort.Strings(heapBuf)
	return heapBuf, hasMore, nil
}

func listRootNamesBounded(root *os.Root, limit int) ([]string, bool, error) {
	return listRootNamesPage(root, "", limit, nil)
}

func dirHasEntriesAfter(dirPath, startAfter string) (bool, error) {
	root, _, err := state.OpenReadRoot(dirPath)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer root.Close()

	dir, err := root.Open(".")
	if err != nil {
		return false, err
	}
	found := false
	rawSeen := 0
	var readErr error
	for {
		batch, err := dir.Readdirnames(dirReadBatchSize)
		for _, name := range batch {
			rawSeen++
			if rawSeen > maxRawDirEntries {
				readErr = fmt.Errorf("%w: directory entry count exceeded safety bound %d", ErrArchiveInvalid, maxRawDirEntries)
				break
			}
			if startAfter == "" || name > startAfter {
				found = true
				break
			}
		}
		if found || readErr != nil || errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			readErr = err
			break
		}
	}
	closeErr := dir.Close()
	if readErr != nil || closeErr != nil {
		return false, errors.Join(readErr, closeErr)
	}
	return found, nil
}

func dirHasPrefixMatch(root *os.Root, prefix string) (bool, error) {
	dir, err := root.Open(".")
	if err != nil {
		return true, err
	}
	matched := false
	rawSeen := 0
	var readErr error
	for {
		batch, err := dir.Readdirnames(dirReadBatchSize)
		for _, name := range batch {
			rawSeen++
			if rawSeen > maxRawDirEntries {
				readErr = fmt.Errorf("%w: directory entry count exceeded safety bound %d", ErrArchiveInvalid, maxRawDirEntries)
				break
			}
			if strings.HasPrefix(name, prefix) {
				matched = true
				break
			}
		}
		if matched || readErr != nil || errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			readErr = err
			break
		}
	}
	closeErr := dir.Close()
	if readErr != nil || closeErr != nil {
		return true, errors.Join(readErr, closeErr)
	}
	return matched, nil
}

func heapPushString(h []string, v string) []string {
	h = append(h, v)
	i := len(h) - 1
	for i > 0 {
		parent := (i - 1) / 2
		if h[parent] >= h[i] {
			break
		}
		h[parent], h[i] = h[i], h[parent]
		i = parent
	}
	return h
}

func heapSiftDownString(h []string, i int) {
	n := len(h)
	for {
		left := 2*i + 1
		if left >= n {
			return
		}
		largest := left
		if right := left + 1; right < n && h[right] > h[left] {
			largest = right
		}
		if h[i] >= h[largest] {
			return
		}
		h[i], h[largest] = h[largest], h[i]
		i = largest
	}
}

func readRegularFile(root *os.Root, name string, max int64) ([]byte, string, error) {
	return readVerifiedTargetFile(root, name, max, false)
}

func readVerifiedTargetFile(root *os.Root, name string, max int64, requireReadOnly bool) ([]byte, string, error) {
	before, err := root.Lstat(name)
	if err != nil {
		return nil, "", err
	}
	if !before.Mode().IsRegular() || before.Mode()&os.ModeSymlink != 0 || before.Size() > max {
		return nil, "", fmt.Errorf("%w: unsafe or oversized file %s", ErrArchiveInvalid, name)
	}
	if requireReadOnly && before.Mode().Perm() != 0o444 {
		return nil, "", fmt.Errorf("%w: target %s mode %04o != 0444", ErrArchiveInvalid, name, before.Mode().Perm())
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, "", err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(before, opened) || !opened.Mode().IsRegular() || opened.Mode() != before.Mode() || opened.Size() != before.Size() {
		return nil, "", fmt.Errorf("%w: file identity changed on open: %s", ErrArchiveInvalid, name)
	}
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, "", err
	}
	if int64(len(raw)) > max || int64(len(raw)) != opened.Size() {
		return nil, "", fmt.Errorf("%w: file size changed during read: %s", ErrArchiveInvalid, name)
	}
	after, err := root.Lstat(name)
	if err != nil || !os.SameFile(opened, after) || after.Mode() != opened.Mode() || after.Size() != opened.Size() || after.ModTime() != opened.ModTime() {
		return nil, "", fmt.Errorf("%w: file changed after read: %s", ErrArchiveInvalid, name)
	}
	return raw, state.Digest(raw), nil
}

func removeVerifiedRegularFile(root *os.Root, dirPath string, rootInfo os.FileInfo, name, expectedSHA256 string, requireReadOnly bool) error {
	before, err := root.Lstat(name)
	if err != nil {
		return err
	}
	if !before.Mode().IsRegular() || before.Mode()&os.ModeSymlink != 0 {
		return errors.New("roomarchive: prune target is not a regular file")
	}
	if requireReadOnly && before.Mode().Perm() != 0o444 {
		return fmt.Errorf("roomarchive: prune target %s mode %04o != 0444", name, before.Mode().Perm())
	}
	f, err := root.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(before, opened) || opened.Mode() != before.Mode() || opened.Size() != before.Size() {
		return errors.New("roomarchive: prune target identity changed on open")
	}
	actual, err := io.ReadAll(io.LimitReader(f, MaxPayloadBytes+1))
	if err != nil {
		return err
	}
	if int64(len(actual)) != opened.Size() || state.Digest(actual) != expectedSHA256 {
		return errors.New("roomarchive: prune target bytes changed before unlink")
	}
	after, err := root.Lstat(name)
	if err != nil || !os.SameFile(opened, after) || after.Mode() != opened.Mode() || after.Size() != opened.Size() {
		return errors.New("roomarchive: prune target pathname changed before unlink")
	}
	physicalRoot, currentRootInfo, err := state.OpenReadRoot(dirPath)
	if err != nil {
		return err
	}
	_ = physicalRoot.Close()
	if !os.SameFile(rootInfo, currentRootInfo) {
		return errors.New("roomarchive: prune parent directory identity changed")
	}
	return root.Remove(name)
}

func syncRootDir(root *os.Root) error {
	f, err := root.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}
