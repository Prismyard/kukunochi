package roomarchive

import (
	"bytes"
	"context"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/prismyard/kukunochi/internal/state"
)

type memoryRecord struct {
	seq        int64
	ingestedAt string
	rec        Record
}

type memoryConflict struct {
	id               int64
	key              Key
	existingSHA256   string
	incomingSHA256   string
	incomingFilename string
	detectedAt       string
	resolved         bool
}

type memoryPruneKey struct {
	kind             Kind
	canonicalKey     string
	prunedPath       string
	prunedFileSHA256 string
}

// MemoryStore is an in-memory reference implementation of Store, EpochStore, and
// RemoteEpochVerifier for unit and integration tests.
//
// Durable always returns false so an in-memory Ack can NEVER license pruning a
// real filesystem artifact.
type MemoryStore struct {
	mu             sync.RWMutex
	closed         bool
	now            func() time.Time
	remoteEndpoint string
	nextSeq        int64
	nextConflictID int64
	records        map[Key]*memoryRecord
	conflicts      []*memoryConflict
	conflictIndex  map[string]struct{}
	prunes         map[memoryPruneKey]PruneProof
	prunedKeys     map[Key]int64
	epochs         map[string]Epoch
	epochOrder     []string
	receipts       map[string]RemoteReceipt
}

// Compile-time interface assertions.
var (
	_ Store               = (*MemoryStore)(nil)
	_ DurablePruneStore   = (*MemoryStore)(nil)
	_ EpochStore          = (*MemoryStore)(nil)
	_ RemoteEpochVerifier = (*MemoryStore)(nil)
)

// NewMemoryStore constructs an empty in-memory Store using wall-clock UTC time.
func NewMemoryStore() *MemoryStore {
	return NewMemoryStoreWithClock(nil)
}

// NewMemoryStoreWithClock constructs an empty in-memory Store with an optional
// deterministic clock (defaults to time.Now when nil).
func NewMemoryStoreWithClock(now func() time.Time) *MemoryStore {
	if now == nil {
		now = time.Now
	}
	return &MemoryStore{
		now:           now,
		records:       make(map[Key]*memoryRecord),
		conflictIndex: make(map[string]struct{}),
		prunes:        make(map[memoryPruneKey]PruneProof),
		prunedKeys:    make(map[Key]int64),
		epochs:        make(map[string]Epoch),
		receipts:      make(map[string]RemoteReceipt),
	}
}

// Durable always returns false on MemoryStore so in-memory receipts can never
// authorize real filesystem pruning or remote custody epoch compaction.
func (m *MemoryStore) Durable() bool { return false }

// Backend returns BackendMemory.
func (m *MemoryStore) Backend() string { return BackendMemory }

// SetRemoteEndpoint configures an optional expected sanitized remote endpoint
// label asserted during VerifyEpochRemote (or clears it when endpoint is empty).
func (m *MemoryStore) SetRemoteEndpoint(endpoint string) error {
	var clean string
	if endpoint != "" {
		var err error
		clean, err = SanitizeEndpoint(endpoint)
		if err != nil {
			return err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.remoteEndpoint = clean
	return nil
}

// RemoteEndpoint returns the optional configured expected remote endpoint label
// (empty when unset; never substitutes for a sink's own RemoteCustodyEndpoint).
func (m *MemoryStore) RemoteEndpoint() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.remoteEndpoint
}

// NowUTC returns the current UTC timestamp from the store's clock.
func (m *MemoryStore) NowUTC() time.Time {
	return m.now().UTC()
}

func (m *MemoryStore) utcNow() string {
	return m.now().UTC().Format(time.RFC3339Nano)
}

func cloneRecord(rec Record) Record {
	cp := rec
	cp.Payload = bytes.Clone(rec.Payload)
	return cp
}

// Ingest writes rec idempotently keyed by rec.Key. Conflicting payloads fail
// closed with *ConflictError without overwriting the committed record.
func (m *MemoryStore) Ingest(ctx context.Context, rec Record) (Ack, error) {
	if err := ctx.Err(); err != nil {
		return Ack{}, err
	}
	canon, err := Canonicalize(rec, m.now())
	if err != nil {
		return Ack{}, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return Ack{}, ErrArchiveUnavailable
	}
	if existing, ok := m.records[canon.Key]; ok {
		if existing.rec.ContentSHA256 == canon.ContentSHA256 && bytes.Equal(existing.rec.Payload, canon.Payload) {
			return Ack{
				Key:            canon.Key,
				ContentSHA256:  existing.rec.ContentSHA256,
				Sequence:       existing.seq,
				CommittedAtUTC: existing.ingestedAt,
				Backend:        BackendMemory,
				AlreadyPresent: true,
				Verified:       false,
			}, nil
		}
		dedup := string(canon.Key.Kind) + "|" + canon.Key.CanonicalKey + "|" + existing.rec.ContentSHA256 + "|" + canon.ContentSHA256
		if _, seen := m.conflictIndex[dedup]; !seen {
			m.conflictIndex[dedup] = struct{}{}
			m.nextConflictID++
			m.conflicts = append(m.conflicts, &memoryConflict{
				id:               m.nextConflictID,
				key:              canon.Key,
				existingSHA256:   existing.rec.ContentSHA256,
				incomingSHA256:   canon.ContentSHA256,
				incomingFilename: canon.OriginalFilename,
				detectedAt:       m.utcNow(),
			})
		}
		return Ack{}, &ConflictError{
			Key:            canon.Key,
			ExistingSHA256: existing.rec.ContentSHA256,
			IncomingSHA256: canon.ContentSHA256,
		}
	}

	m.nextSeq++
	ingestedAt := m.utcNow()
	stored := &memoryRecord{
		seq:        m.nextSeq,
		ingestedAt: ingestedAt,
		rec:        cloneRecord(canon),
	}
	m.records[canon.Key] = stored
	return Ack{
		Key:            canon.Key,
		ContentSHA256:  canon.ContentSHA256,
		Sequence:       stored.seq,
		CommittedAtUTC: ingestedAt,
		Backend:        BackendMemory,
		AlreadyPresent: false,
		Verified:       false,
	}, nil
}

// Lookup reads one record by exact Key and recomputes state.Digest(Payload).
func (m *MemoryStore) Lookup(ctx context.Context, key Key) (Record, Ack, bool, error) {
	if err := ctx.Err(); err != nil {
		return Record{}, Ack{}, false, err
	}
	if err := ValidateKey(key); err != nil {
		return Record{}, Ack{}, false, err
	}

	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.closed {
		return Record{}, Ack{}, false, ErrArchiveUnavailable
	}
	stored, ok := m.records[key]
	if !ok {
		return Record{}, Ack{}, false, nil
	}
	if stored.rec.Key != key || state.Digest(stored.rec.Payload) != stored.rec.ContentSHA256 {
		return Record{}, Ack{}, true, ErrArchiveCorrupt
	}
	ack := Ack{
		Key:            stored.rec.Key,
		ContentSHA256:  stored.rec.ContentSHA256,
		Sequence:       stored.seq,
		CommittedAtUTC: stored.ingestedAt,
		Backend:        BackendMemory,
		AlreadyPresent: true,
		Verified:       true,
	}
	return cloneRecord(stored.rec), ack, true, nil
}

// Verify re-reads the committed entry for ack.Key and proves exact sequence,
// key, content digest, and recomputed payload byte digest equality.
func (m *MemoryStore) Verify(ctx context.Context, ack Ack) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ValidateAck(ack); err != nil {
		return err
	}

	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.closed {
		return ErrArchiveUnavailable
	}
	stored, ok := m.records[ack.Key]
	if !ok {
		return ErrArchiveNotFound
	}
	if stored.seq != ack.Sequence ||
		stored.rec.Key != ack.Key ||
		stored.rec.ContentSHA256 != ack.ContentSHA256 ||
		state.Digest(stored.rec.Payload) != ack.ContentSHA256 {
		return ErrArchiveCorrupt
	}
	return nil
}

// Backlog returns bounded accounting of unresolved conflicts, acknowledged-unpruned
// records, pruned audit entries, total archived rows, and sealed unreceipted epochs.
func (m *MemoryStore) Backlog(ctx context.Context, limit int) (BacklogStatus, error) {
	if err := ctx.Err(); err != nil {
		return BacklogStatus{}, err
	}
	limit = ClampBacklogLimit(limit)

	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.closed {
		return BacklogStatus{}, ErrArchiveUnavailable
	}

	status := BacklogStatus{
		PrunedCount:   int64(len(m.prunes)),
		TotalArchived: int64(len(m.records)),
		Items:         []BacklogItem{},
	}

	for _, id := range m.epochOrder {
		ep := m.epochs[id]
		if ep.State == EpochStateSealed {
			if _, ok := m.receipts[ep.EpochID]; !ok {
				status.SealedUnreceiptedEpochs++
			}
		}
	}

	var openConflicts []*memoryConflict
	for _, c := range m.conflicts {
		if !c.resolved {
			openConflicts = append(openConflicts, c)
		}
	}
	status.ConflictedCount = int64(len(openConflicts))

	var unpruned []*memoryRecord
	for _, stored := range m.records {
		if m.prunedKeys[stored.rec.Key] == 0 {
			unpruned = append(unpruned, stored)
		}
	}
	sort.Slice(unpruned, func(i, j int) bool {
		return unpruned[i].seq < unpruned[j].seq
	})
	status.AcknowledgedCount = int64(len(unpruned))

	for _, c := range openConflicts {
		if len(status.Items) >= limit {
			status.Truncated = true
			break
		}
		status.Items = append(status.Items, BacklogItem{
			Key:               c.key,
			State:             BacklogConflicted,
			OriginalFilename:  c.incomingFilename,
			ContentSHA256:     c.existingSHA256,
			ConflictingSHA256: c.incomingSHA256,
			ObservedAtUTC:     c.detectedAt,
		})
	}
	for _, r := range unpruned {
		if len(status.Items) >= limit {
			status.Truncated = true
			break
		}
		status.Items = append(status.Items, BacklogItem{
			Key:              r.rec.Key,
			State:            BacklogAcknowledged,
			OriginalFilename: r.rec.OriginalFilename,
			ContentSHA256:    r.rec.ContentSHA256,
			ObservedAtUTC:    r.ingestedAt,
			Sequence:         r.seq,
		})
	}
	if int64(len(status.Items)) < status.ConflictedCount+status.AcknowledgedCount {
		status.Truncated = true
	}
	return status, nil
}

// RecordPrune idempotently logs a verified prune proof.
func (m *MemoryStore) RecordPrune(ctx context.Context, proof PruneProof) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ValidatePruneProof(proof); err != nil {
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return ErrArchiveUnavailable
	}
	pk := memoryPruneKey{
		kind:             proof.Ack.Key.Kind,
		canonicalKey:     proof.Ack.Key.CanonicalKey,
		prunedPath:       proof.PrunedPath,
		prunedFileSHA256: proof.PrunedFileSHA256,
	}
	if _, exists := m.prunes[pk]; !exists {
		m.prunes[pk] = proof
		m.prunedKeys[proof.Ack.Key]++
	}
	return nil
}

// SealEpoch deterministically seals committed rows in (lastSealedSeq, upToSeq].
func (m *MemoryStore) SealEpoch(ctx context.Context, upToSeq int64) (Epoch, error) {
	if err := ctx.Err(); err != nil {
		return Epoch{}, err
	}
	if upToSeq < 1 {
		return Epoch{}, fmt.Errorf("%w: upToSeq must be >= 1", ErrEpochInvalid)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return Epoch{}, ErrArchiveUnavailable
	}
	var lastSealed int64
	for _, id := range m.epochOrder {
		if ep := m.epochs[id]; ep.SeqTo > lastSealed {
			lastSealed = ep.SeqTo
		}
	}
	if upToSeq <= lastSealed {
		return Epoch{}, fmt.Errorf("%w: upToSeq %d <= last sealed seq %d", ErrEpochInvalid, upToSeq, lastSealed)
	}

	var rows []EpochRow
	for _, stored := range m.records {
		if stored.seq > lastSealed && stored.seq <= upToSeq {
			rows = append(rows, EpochRow{
				Seq:           stored.seq,
				Kind:          stored.rec.Key.Kind,
				CanonicalKey:  stored.rec.Key.CanonicalKey,
				ContentSHA256: stored.rec.ContentSHA256,
			})
		}
	}
	if len(rows) == 0 {
		return Epoch{}, fmt.Errorf("%w: no records in (%d, %d]", ErrEpochInvalid, lastSealed, upToSeq)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Seq < rows[j].Seq })

	rootSHA, err := ComputeEpochRoot(rows)
	if err != nil {
		return Epoch{}, err
	}
	seqFrom := rows[0].Seq
	seqTo := rows[len(rows)-1].Seq
	epoch := Epoch{
		EpochID:     FormatEpochID(seqFrom, seqTo, rootSHA),
		SeqFrom:     seqFrom,
		SeqTo:       seqTo,
		RecordCount: int64(len(rows)),
		RootSHA256:  rootSHA,
		SealedAtUTC: m.utcNow(),
		State:       EpochStateSealed,
	}
	m.epochs[epoch.EpochID] = epoch
	m.epochOrder = append(m.epochOrder, epoch.EpochID)
	return epoch, nil
}

// ReadSealedEpoch returns the sealed Epoch metadata and every committed local
// row in [epoch.SeqFrom, epoch.SeqTo] after verifying local payload digests and
// the sealed epoch root digest.
func (m *MemoryStore) ReadSealedEpoch(ctx context.Context, epochID string) (Epoch, []EpochRow, error) {
	if err := ctx.Err(); err != nil {
		return Epoch{}, nil, err
	}
	if !safeString(epochID, 1, 128) {
		return Epoch{}, nil, fmt.Errorf("%w: invalid epoch_id", ErrEpochInvalid)
	}

	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.closed {
		return Epoch{}, nil, ErrArchiveUnavailable
	}
	epoch, ok := m.epochs[epochID]
	if !ok {
		return Epoch{}, nil, fmt.Errorf("%w: unknown epoch %s", ErrEpochInvalid, epochID)
	}
	if err := validateEpochMetadata(epoch); err != nil {
		return Epoch{}, nil, err
	}
	if epoch.State != EpochStateSealed {
		return Epoch{}, nil, fmt.Errorf("%w: epoch %s is %s, not sealed", ErrEpochInvalid, epochID, epoch.State)
	}

	var rows []EpochRow
	for _, stored := range m.records {
		if stored.seq >= epoch.SeqFrom && stored.seq <= epoch.SeqTo {
			if state.Digest(stored.rec.Payload) != stored.rec.ContentSHA256 {
				return Epoch{}, nil, ErrArchiveCorrupt
			}
			rows = append(rows, EpochRow{
				Seq:           stored.seq,
				Kind:          stored.rec.Key.Kind,
				CanonicalKey:  stored.rec.Key.CanonicalKey,
				ContentSHA256: stored.rec.ContentSHA256,
			})
		}
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Seq < rows[j].Seq })
	if int64(len(rows)) != epoch.RecordCount {
		return Epoch{}, nil, fmt.Errorf("%w: local row count %d differs from epoch record_count %d", ErrArchiveCorrupt, len(rows), epoch.RecordCount)
	}
	rootSHA, err := ComputeEpochRoot(rows)
	if err != nil {
		return Epoch{}, nil, err
	}
	if rootSHA != epoch.RootSHA256 || rows[0].Seq != epoch.SeqFrom || rows[len(rows)-1].Seq != epoch.SeqTo {
		return Epoch{}, nil, fmt.Errorf("%w: local epoch rows do not match sealed commitment", ErrArchiveCorrupt)
	}
	return epoch, rows, nil
}

// RecordRemoteReceipt idempotently stores the RemoteReceipt carried by a live
// source-minted VerifiedRemoteProof bound to a sealed Epoch. Zero/forged proofs
// fail closed with ErrRemoteReceiptRequired.
func (m *MemoryStore) RecordRemoteReceipt(ctx context.Context, proof VerifiedRemoteProof) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !proof.Valid() {
		return fmt.Errorf("%w: valid source-minted VerifiedRemoteProof required", ErrRemoteReceiptRequired)
	}
	receipt := proof.Receipt()

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return ErrArchiveUnavailable
	}
	epoch, ok := m.epochs[receipt.EpochID]
	if !ok {
		return fmt.Errorf("%w: unknown epoch %s", ErrEpochInvalid, receipt.EpochID)
	}
	if err := proof.ValidateForEpoch(epoch); err != nil {
		return err
	}
	if existing, exists := m.receipts[receipt.EpochID]; exists {
		if existing == receipt {
			return nil
		}
		return &ConflictError{
			Key:            Key{Kind: KindRoomEvent, CanonicalKey: "remote_receipt:" + receipt.EpochID},
			ExistingSHA256: existing.ReceiptSHA256,
			IncomingSHA256: receipt.ReceiptSHA256,
		}
	}
	m.receipts[receipt.EpochID] = receipt
	return nil
}

// VerifyRemoteReceipt re-reads the epoch and its persisted RemoteReceipt and
// proves exact agreement on bounds, root digest, and receipt self-digest.
// Persisted metadata alone never authorizes compaction; CompactSealedEpoch also
// requires a live VerifiedRemoteProof.
func (m *MemoryStore) VerifyRemoteReceipt(ctx context.Context, epochID string) (Epoch, RemoteReceipt, error) {
	if err := ctx.Err(); err != nil {
		return Epoch{}, RemoteReceipt{}, err
	}
	if !safeString(epochID, 1, 128) {
		return Epoch{}, RemoteReceipt{}, fmt.Errorf("%w: invalid epoch_id", ErrRemoteReceiptRequired)
	}

	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.closed {
		return Epoch{}, RemoteReceipt{}, ErrArchiveUnavailable
	}
	epoch, ok := m.epochs[epochID]
	if !ok {
		return Epoch{}, RemoteReceipt{}, fmt.Errorf("%w: unknown epoch %s", ErrRemoteReceiptRequired, epochID)
	}
	receipt, ok := m.receipts[epochID]
	if !ok {
		return Epoch{}, RemoteReceipt{}, fmt.Errorf("%w: missing remote receipt for %s", ErrRemoteReceiptRequired, epochID)
	}
	if err := ValidateRemoteReceipt(receipt); err != nil {
		return Epoch{}, RemoteReceipt{}, fmt.Errorf("%w: %v", ErrRemoteReceiptRequired, err)
	}
	if epoch.EpochID != receipt.EpochID ||
		epoch.SeqFrom != receipt.SeqFrom ||
		epoch.SeqTo != receipt.SeqTo ||
		epoch.RecordCount != receipt.RecordCount ||
		epoch.RootSHA256 != receipt.RootSHA256 {
		return Epoch{}, RemoteReceipt{}, fmt.Errorf("%w: epoch/receipt commitment mismatch", ErrRemoteReceiptRequired)
	}
	return epoch, receipt, nil
}

// CompactSealedEpoch deletes local rows in [epoch.SeqFrom, epoch.SeqTo] ONLY
// when strictLocalCap is true, proof is a live source-minted VerifiedRemoteProof
// bound to epochID, AND a persisted RemoteReceipt matches both the epoch and
// proof. Otherwise it fails closed with ErrRemoteReceiptRequired and deletes ZERO rows.
func (m *MemoryStore) CompactSealedEpoch(ctx context.Context, epochID string, proof VerifiedRemoteProof, strictLocalCap bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !strictLocalCap {
		return fmt.Errorf("%w: strictLocalCap is false", ErrRemoteReceiptRequired)
	}
	if !proof.Valid() {
		return fmt.Errorf("%w: valid source-minted VerifiedRemoteProof required", ErrRemoteReceiptRequired)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return ErrArchiveUnavailable
	}
	epoch, ok := m.epochs[epochID]
	if !ok {
		return fmt.Errorf("%w: unknown epoch %s", ErrRemoteReceiptRequired, epochID)
	}
	if err := proof.ValidateForEpoch(epoch); err != nil {
		return err
	}
	receipt, ok := m.receipts[epochID]
	if !ok {
		return fmt.Errorf("%w: missing persisted remote receipt for %s", ErrRemoteReceiptRequired, epochID)
	}
	if err := proof.MatchesPersistedReceipt(receipt); err != nil {
		return err
	}
	if epoch.State == EpochStateCompacted {
		return nil
	}
	for k, stored := range m.records {
		if stored.seq >= epoch.SeqFrom && stored.seq <= epoch.SeqTo {
			delete(m.records, k)
		}
	}
	epoch.State = EpochStateCompacted
	epoch.CompactedAtUTC = m.utcNow()
	m.epochs[epochID] = epoch
	return nil
}

// VerifyEpochRemote confirms durable remote custody for epoch against a
// distinct DurableRemoteCustodySink and mints a package-sealed
// VerifiedRemoteProof on success.
func (m *MemoryStore) VerifyEpochRemote(ctx context.Context, epoch Epoch, remote Store) (VerifiedRemoteProof, error) {
	proof, err := VerifyEpochRemote(ctx, m, remote, epoch.EpochID)
	if err != nil {
		return VerifiedRemoteProof{}, err
	}
	if err := proof.ValidateForEpoch(epoch); err != nil {
		return VerifiedRemoteProof{}, err
	}
	return proof, nil
}

// Close marks the in-memory store unavailable for subsequent operations.
func (m *MemoryStore) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	return nil
}
