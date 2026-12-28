package roomarchive

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/prismyard/kukunochi/internal/state"
)

// Store is the minimal durable archive boundary imported by room lifecycle callers.
// Every implementation MUST be safe for concurrent use.
type Store interface {
	// Ingest writes rec durably and idempotently keyed by (rec.Key.Kind, rec.Key.CanonicalKey).
	//   - New key: commits row, persists durably, returns Ack (AlreadyPresent=false).
	//   - Existing key with identical ContentSHA256 and exact Payload bytes:
	//     returns the existing durable Ack (AlreadyPresent=true, err=nil).
	//   - Existing key with different ContentSHA256 or different Payload bytes:
	//     FAILS CLOSED with *ConflictError (wrapping ErrArchiveConflict), records the conflict,
	//     and NEVER overwrites the existing committed record.
	Ingest(ctx context.Context, rec Record) (Ack, error)

	// Lookup reads one record by exact Key. Implementations MUST recompute
	// state.Digest(rec.Payload) and return ErrArchiveCorrupt if it differs from stored ContentSHA256.
	Lookup(ctx context.Context, key Key) (Record, Ack, bool, error)

	// Backlog returns bounded accounting of acknowledged-unpruned and conflicted records
	// (clamped to 1..10000; limit <= 0 uses DefaultBacklogLimit = 256).
	Backlog(ctx context.Context, limit int) (BacklogStatus, error)

	// Verify re-reads the committed row for ack.Key in a fresh read and proves:
	//   1. Row exists with seq == ack.Sequence;
	//   2. Stored content_sha256 == ack.ContentSHA256;
	//   3. state.Digest(stored.Payload) == ack.ContentSHA256 (exact byte round-trip);
	//   4. Indexed key columns agree with ack.Key.
	// Callers MUST obtain Verify(ctx, ack) == nil BEFORE unlinking any on-disk file.
	Verify(ctx context.Context, ack Ack) error

	// RecordPrune appends an idempotent audit row after a verified file is unlinked.
	// Failure to log a prune never invalidates the archived record.
	RecordPrune(ctx context.Context, proof PruneProof) error

	Close() error
}

// DurablePruneStore distinguishes real durable storage backends from in-memory
// test doubles. Reconcilers MUST refuse to prune any on-disk historical file
// unless the Store implements DurablePruneStore and Durable() returns true.
type DurablePruneStore interface {
	Store
	Durable() bool
}

// DurableRemoteCustodySink is a Store backed by a genuinely durable remote
// custody sink capable of binding its own canonical remote endpoint and
// returning an independent post-crash durability acceptance for a sealed Epoch.
//
// In-memory doubles (MemoryStore) and plain sqlstore.Store instances (including
// BackendLibSQL mirrors and local BackendSQLite stores) MUST NOT implement
// DurableRemoteCustodySink; strict local epoch compaction fails closed unless a
// real verified remote custody provider satisfies this interface.
type DurableRemoteCustodySink interface {
	Store
	Durable() bool
	RemoteCustodyEndpoint() string
	ConfirmDurableEpochCustody(ctx context.Context, epochID string, epochDigest string, recordCount int64) (RemoteCustodyAcceptance, error)
}

// EpochSource reads a sealed Epoch and its exact committed local rows (with
// recomputed local payload digests) so VerifyEpochRemote can verify both
// independent remote durability acceptance and every individual row against a
// distinct DurableRemoteCustodySink.
type EpochSource interface {
	ReadSealedEpoch(ctx context.Context, epochID string) (Epoch, []EpochRow, error)
}

// RemoteEpochVerifier optionally confirms an epoch's durable remote custody
// against a distinct DurableRemoteCustodySink (proving independent remote
// durability acceptance plus defense-in-depth per-record read-back), returning
// a package-sealed VerifiedRemoteProof on success.
type RemoteEpochVerifier interface {
	VerifyEpochRemote(ctx context.Context, epoch Epoch, remote Store) (VerifiedRemoteProof, error)
}

// EpochStore is the fail-closed epoch sealing and remote-receipt verification hook.
// When strict total local cap is enabled, local epoch compaction MUST fail closed
// with ErrRemoteReceiptRequired unless a live source-minted VerifiedRemoteProof
// (from VerifyEpochRemote) AND matching persisted RemoteReceipt prove exact
// remote custody of the sealed Epoch.
type EpochStore interface {
	EpochSource

	// SealEpoch deterministically seals committed rows in (lastSealedSeq, upToSeq] as an immutable Epoch.
	SealEpoch(ctx context.Context, upToSeq int64) (Epoch, error)

	// RecordRemoteReceipt durably and idempotently persists the RemoteReceipt carried by
	// a live source-minted VerifiedRemoteProof for a sealed Epoch.
	// Refuses zero/forged/unverified proofs (ErrRemoteReceiptRequired), mismatched Epoch
	// bounds/RootSHA256 (ErrEpochInvalid), and conflicting receipts (*ConflictError).
	RecordRemoteReceipt(ctx context.Context, proof VerifiedRemoteProof) error

	// VerifyRemoteReceipt re-reads both the epoch and persisted remote receipt in a fresh read
	// and proves exact equality on (EpochID, SeqFrom, SeqTo, RecordCount, RootSHA256) and ReceiptSHA256.
	// Persisted receipt inspection is for audit/provenance only and NEVER by itself licenses
	// local epoch compaction; CompactSealedEpoch requires a live VerifiedRemoteProof.
	VerifyRemoteReceipt(ctx context.Context, epochID string) (Epoch, RemoteReceipt, error)

	// CompactSealedEpoch removes old immutable local payload rows for a sealed epoch ONLY when:
	//   1. strictLocalCap == true;
	//   2. proof is a live source-minted VerifiedRemoteProof bound to epochID and matching the
	//      sealed Epoch's exact (EpochID, SeqFrom, SeqTo, RecordCount, RootSHA256); AND
	//   3. A persisted RemoteReceipt matching both the sealed Epoch and proof exists.
	// Otherwise it FAILS CLOSED with ErrRemoteReceiptRequired and deletes ZERO rows.
	// archive_epochs (marked state='compacted') and archive_remote_receipts are retained permanently
	// so provenance remains auditable.
	CompactSealedEpoch(ctx context.Context, epochID string, proof VerifiedRemoteProof, strictLocalCap bool) error
}

// PlanBacklog combines store-level backlog accounting with on-disk pending items
// into one bounded BacklogStatus without mutating any live files.
func PlanBacklog(storeStatus BacklogStatus, pending []BacklogItem, limit int) BacklogStatus {
	limit = ClampBacklogLimit(limit)
	out := BacklogStatus{
		PendingCount:            int64(len(pending)),
		AcknowledgedCount:       storeStatus.AcknowledgedCount,
		ConflictedCount:         storeStatus.ConflictedCount,
		PrunedCount:             storeStatus.PrunedCount,
		TotalArchived:           storeStatus.TotalArchived,
		SealedUnreceiptedEpochs: storeStatus.SealedUnreceiptedEpochs,
	}

	sortedPending := make([]BacklogItem, len(pending))
	copy(sortedPending, pending)
	sort.Slice(sortedPending, func(i, j int) bool {
		if sortedPending[i].ObservedAtUTC != sortedPending[j].ObservedAtUTC {
			return sortedPending[i].ObservedAtUTC < sortedPending[j].ObservedAtUTC
		}
		if sortedPending[i].Key.Kind != sortedPending[j].Key.Kind {
			return sortedPending[i].Key.Kind < sortedPending[j].Key.Kind
		}
		return sortedPending[i].Key.CanonicalKey < sortedPending[j].Key.CanonicalKey
	})

	var oldest time.Time
	for _, item := range sortedPending {
		if item.ObservedAtUTC == "" {
			continue
		}
		parsed, err := time.Parse(time.RFC3339Nano, item.ObservedAtUTC)
		if err != nil {
			continue
		}
		if oldest.IsZero() || parsed.Before(oldest) {
			oldest = parsed
			out.OldestPendingUTC = parsed.UTC().Format(time.RFC3339Nano)
		}
	}

	items := make([]BacklogItem, 0, min(limit, len(storeStatus.Items)+len(sortedPending)))
	appendBounded := func(item BacklogItem) {
		if len(items) < limit {
			items = append(items, item)
		} else {
			out.Truncated = true
		}
	}

	for _, item := range storeStatus.Items {
		if item.State == BacklogConflicted {
			appendBounded(item)
		}
	}
	for _, item := range sortedPending {
		item.State = BacklogPending
		appendBounded(item)
	}
	for _, item := range storeStatus.Items {
		if item.State != BacklogConflicted {
			appendBounded(item)
		}
	}
	if storeStatus.Truncated || int64(len(items)) < out.PendingCount+out.ConflictedCount+out.AcknowledgedCount {
		out.Truncated = true
	}
	out.Items = items
	return out
}

var (
	proofSecretOnce sync.Once
	proofSecret     [32]byte
	proofSecretErr  error
)

func getProofSecret() ([32]byte, error) {
	proofSecretOnce.Do(func() {
		_, proofSecretErr = rand.Read(proofSecret[:])
	})
	return proofSecret, proofSecretErr
}

func writeLenField(buf *bytes.Buffer, s string) {
	buf.WriteString(strconv.Itoa(len(s)))
	buf.WriteByte(':')
	buf.WriteString(s)
	buf.WriteByte('|')
}

func computeProofSeal(epoch Epoch, receipt RemoteReceipt, acceptance RemoteCustodyAcceptance) ([32]byte, error) {
	secret, err := getProofSecret()
	if err != nil {
		return [32]byte{}, fmt.Errorf("%w: proof witness entropy unavailable: %v", ErrRemoteReceiptRequired, err)
	}
	var buf bytes.Buffer
	buf.Write(secret[:])
	buf.WriteString("kuku.room-archive.verified-remote-proof.v2\x00")
	writeLenField(&buf, epoch.EpochID)
	writeLenField(&buf, strconv.FormatInt(epoch.SeqFrom, 10))
	writeLenField(&buf, strconv.FormatInt(epoch.SeqTo, 10))
	writeLenField(&buf, strconv.FormatInt(epoch.RecordCount, 10))
	writeLenField(&buf, epoch.RootSHA256)
	writeLenField(&buf, receipt.EpochID)
	writeLenField(&buf, strconv.FormatInt(receipt.SeqFrom, 10))
	writeLenField(&buf, strconv.FormatInt(receipt.SeqTo, 10))
	writeLenField(&buf, strconv.FormatInt(receipt.RecordCount, 10))
	writeLenField(&buf, receipt.RootSHA256)
	writeLenField(&buf, receipt.RemoteEndpoint)
	writeLenField(&buf, receipt.RemoteCommitRef)
	writeLenField(&buf, receipt.ReceiptSHA256)
	writeLenField(&buf, receipt.VerifiedAtUTC)
	writeLenField(&buf, acceptance.Endpoint)
	writeLenField(&buf, acceptance.EpochID)
	writeLenField(&buf, acceptance.EpochDigest)
	writeLenField(&buf, strconv.FormatInt(acceptance.RecordCount, 10))
	writeLenField(&buf, acceptance.DurableCommitRef)
	writeLenField(&buf, acceptance.ConfirmedAtUTC)
	return sha256.Sum256(buf.Bytes()), nil
}

func equalSeal(a, b [32]byte) bool {
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

// Valid reports whether p is a genuine, source-minted VerifiedRemoteProof whose
// internal witness seal and embedded commitment metadata verify cleanly.
func (p VerifiedRemoteProof) Valid() bool {
	return p.ValidateForEpoch(p.epoch) == nil
}

// Receipt returns a copy of the verified RemoteReceipt carried by p, or the zero
// value if p is unminted or invalid.
func (p VerifiedRemoteProof) Receipt() RemoteReceipt {
	if !p.Valid() {
		return RemoteReceipt{}
	}
	return p.receipt
}

// Epoch returns a copy of the sealed Epoch bound to p, or the zero value if p
// is unminted or invalid.
func (p VerifiedRemoteProof) Epoch() Epoch {
	if !p.Valid() {
		return Epoch{}
	}
	return p.epoch
}

// RemoteEndpoint returns the canonical remote custody endpoint owned by the
// verified DurableRemoteCustodySink, or empty string if p is unminted or invalid.
func (p VerifiedRemoteProof) RemoteEndpoint() string {
	if !p.Valid() {
		return ""
	}
	return p.receipt.RemoteEndpoint
}

// DurableCommitRef returns the provider durability token returned by
// ConfirmDurableEpochCustody, or empty string if p is unminted or invalid.
func (p VerifiedRemoteProof) DurableCommitRef() string {
	if !p.Valid() {
		return ""
	}
	return p.acceptance.DurableCommitRef
}

// CustodyAcceptance returns a copy of the provider RemoteCustodyAcceptance
// bound to p, or the zero value if p is unminted or invalid.
func (p VerifiedRemoteProof) CustodyAcceptance() RemoteCustodyAcceptance {
	if !p.Valid() {
		return RemoteCustodyAcceptance{}
	}
	return p.acceptance
}

// ValidateForEpoch proves that p was minted by VerifyEpochRemote in this process
// and binds the exact (EpochID, SeqFrom, SeqTo, RecordCount, RootSHA256) of epoch
// together with a valid provider RemoteCustodyAcceptance and canonical sink endpoint.
func (p VerifiedRemoteProof) ValidateForEpoch(epoch Epoch) error {
	if !p.minted {
		return fmt.Errorf("%w: unverified or forged remote proof handle", ErrRemoteReceiptRequired)
	}
	if err := validateEpochMetadata(p.epoch); err != nil {
		return fmt.Errorf("%w: invalid proof epoch metadata: %v", ErrRemoteReceiptRequired, err)
	}
	if err := validateEpochMetadata(epoch); err != nil {
		return fmt.Errorf("%w: invalid target epoch metadata: %v", ErrRemoteReceiptRequired, err)
	}
	if err := ValidateRemoteReceipt(p.receipt); err != nil {
		return fmt.Errorf("%w: invalid proof receipt: %v", ErrRemoteReceiptRequired, err)
	}
	if err := ValidateRemoteCustodyAcceptance(p.acceptance); err != nil {
		return fmt.Errorf("%w: invalid proof custody acceptance: %v", ErrRemoteReceiptRequired, err)
	}
	if p.epoch.EpochID != epoch.EpochID ||
		p.epoch.SeqFrom != epoch.SeqFrom ||
		p.epoch.SeqTo != epoch.SeqTo ||
		p.epoch.RecordCount != epoch.RecordCount ||
		p.epoch.RootSHA256 != epoch.RootSHA256 {
		return fmt.Errorf("%w: proof epoch commitment differs from target epoch %s", ErrRemoteReceiptRequired, epoch.EpochID)
	}
	if p.receipt.EpochID != epoch.EpochID ||
		p.receipt.SeqFrom != epoch.SeqFrom ||
		p.receipt.SeqTo != epoch.SeqTo ||
		p.receipt.RecordCount != epoch.RecordCount ||
		p.receipt.RootSHA256 != epoch.RootSHA256 {
		return fmt.Errorf("%w: proof receipt commitment differs from target epoch %s", ErrRemoteReceiptRequired, epoch.EpochID)
	}
	if p.acceptance.Endpoint != p.receipt.RemoteEndpoint ||
		p.acceptance.EpochID != epoch.EpochID ||
		p.acceptance.EpochDigest != epoch.RootSHA256 ||
		p.acceptance.RecordCount != epoch.RecordCount ||
		p.acceptance.DurableCommitRef != p.receipt.RemoteCommitRef {
		return fmt.Errorf("%w: proof custody acceptance differs from target epoch %s", ErrRemoteReceiptRequired, epoch.EpochID)
	}
	wantSeal, err := computeProofSeal(p.epoch, p.receipt, p.acceptance)
	if err != nil {
		return err
	}
	if !equalSeal(p.seal, wantSeal) {
		return fmt.Errorf("%w: remote proof witness seal mismatch", ErrRemoteReceiptRequired)
	}
	return nil
}

// MatchesPersistedReceipt verifies that p is a valid live proof and agrees with
// a persisted RemoteReceipt on exact epoch commitment, remote endpoint, and
// provider durable commit reference.
func (p VerifiedRemoteProof) MatchesPersistedReceipt(persisted RemoteReceipt) error {
	if err := p.ValidateForEpoch(p.epoch); err != nil {
		return err
	}
	if err := ValidateRemoteReceipt(persisted); err != nil {
		return fmt.Errorf("%w: persisted receipt invalid: %v", ErrRemoteReceiptRequired, err)
	}
	if persisted.EpochID != p.receipt.EpochID ||
		persisted.SeqFrom != p.receipt.SeqFrom ||
		persisted.SeqTo != p.receipt.SeqTo ||
		persisted.RecordCount != p.receipt.RecordCount ||
		persisted.RootSHA256 != p.receipt.RootSHA256 ||
		persisted.RemoteEndpoint != p.receipt.RemoteEndpoint ||
		persisted.RemoteCommitRef != p.receipt.RemoteCommitRef {
		return fmt.Errorf("%w: persisted receipt does not match live remote proof", ErrRemoteReceiptRequired)
	}
	return nil
}

func isNilInterface(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan:
		return rv.IsNil()
	default:
		return false
	}
}

func isSameStoreInstance(local EpochSource, remote Store) bool {
	lv := reflect.ValueOf(local)
	rv := reflect.ValueOf(remote)
	if !lv.IsValid() || !rv.IsValid() {
		return false
	}
	if lv.Type() != rv.Type() {
		return false
	}
	switch lv.Kind() {
	case reflect.Pointer, reflect.Map:
		return lv.Pointer() == rv.Pointer()
	default:
		return false
	}
}

// VerifyEpochRemote establishes positive durable remote custody for a sealed
// local Epoch before minting a package-sealed VerifiedRemoteProof:
//
//  1. remoteStore MUST be distinct from localStore, implement
//     DurableRemoteCustodySink, report Durable()==true, NEVER use
//     BackendMemory, and return a non-empty canonical sanitized endpoint from
//     RemoteCustodyEndpoint() (if localStore configures a non-empty expected
//     RemoteEndpoint, exact equality is enforced).
//  2. remoteSink.ConfirmDurableEpochCustody must return an independent
//     RemoteCustodyAcceptance whose Endpoint, EpochID, EpochDigest,
//     RecordCount, DurableCommitRef, and ConfirmedAtUTC all verify and match.
//  3. As defense-in-depth on top of ConfirmDurableEpochCustody, every sealed
//     local Epoch record is read back via remoteSink.Lookup + state.Digest +
//     remoteSink.Verify (rejecting BackendMemory records and any missing or
//     mismatched payload).
//
// Any non-durable, memory-backed, unconfigured, missing, partial, corrupted,
// unconfirmed, or self-referential remote fails closed and never mints a
// VerifiedRemoteProof.
func VerifyEpochRemote(ctx context.Context, localStore EpochSource, remoteStore Store, epochID string) (VerifiedRemoteProof, error) {
	if err := ctx.Err(); err != nil {
		return VerifiedRemoteProof{}, err
	}
	if isNilInterface(localStore) || isNilInterface(remoteStore) {
		return VerifiedRemoteProof{}, fmt.Errorf("%w: local and remote stores are required", ErrRemoteReceiptRequired)
	}
	if isSameStoreInstance(localStore, remoteStore) {
		return VerifiedRemoteProof{}, fmt.Errorf("%w: remote store must be distinct from local store", ErrRemoteReceiptRequired)
	}
	if !safeString(epochID, 1, 128) {
		return VerifiedRemoteProof{}, fmt.Errorf("%w: invalid epoch_id", ErrEpochInvalid)
	}

	remoteSink, ok := remoteStore.(DurableRemoteCustodySink)
	if !ok {
		return VerifiedRemoteProof{}, fmt.Errorf("%w: %w: remote store does not implement DurableRemoteCustodySink", ErrRemoteReceiptRequired, ErrNonDurableStore)
	}
	if !remoteSink.Durable() {
		return VerifiedRemoteProof{}, fmt.Errorf("%w: %w: remote custody sink is not durable", ErrRemoteReceiptRequired, ErrNonDurableStore)
	}
	if bs, ok := remoteStore.(interface{ Backend() string }); ok && bs.Backend() == BackendMemory {
		return VerifiedRemoteProof{}, fmt.Errorf("%w: %w: memory backend cannot establish durable remote custody", ErrRemoteReceiptRequired, ErrNonDurableStore)
	}

	rawEndpoint := remoteSink.RemoteCustodyEndpoint()
	sanitizedEndpoint, err := SanitizeEndpoint(rawEndpoint)
	if err != nil || sanitizedEndpoint != rawEndpoint {
		return VerifiedRemoteProof{}, fmt.Errorf("%w: invalid or non-canonical remote custody endpoint", ErrRemoteReceiptRequired)
	}
	if ep, ok := localStore.(interface{ RemoteEndpoint() string }); ok {
		if configured := ep.RemoteEndpoint(); configured != "" {
			sanitizedLocal, err := SanitizeEndpoint(configured)
			if err != nil || sanitizedLocal != sanitizedEndpoint {
				return VerifiedRemoteProof{}, fmt.Errorf("%w: remote custody endpoint %q does not match configured local endpoint %q", ErrRemoteReceiptRequired, sanitizedEndpoint, configured)
			}
		}
	}

	epoch, rows, err := localStore.ReadSealedEpoch(ctx, epochID)
	if err != nil {
		return VerifiedRemoteProof{}, err
	}
	if epoch.EpochID != epochID {
		return VerifiedRemoteProof{}, fmt.Errorf("%w: epoch_id mismatch", ErrEpochInvalid)
	}
	if epoch.State != EpochStateSealed {
		return VerifiedRemoteProof{}, fmt.Errorf("%w: epoch %s is %s, not sealed", ErrEpochInvalid, epochID, epoch.State)
	}

	now := time.Now().UTC()
	if cp, ok := localStore.(interface{ NowUTC() time.Time }); ok {
		if t := cp.NowUTC(); !t.IsZero() {
			now = t.UTC()
		}
	}
	return verifyEpochAgainstRemote(ctx, epoch, rows, remoteSink, sanitizedEndpoint, now)
}

func verifyEpochAgainstRemote(ctx context.Context, epoch Epoch, rows []EpochRow, remoteSink DurableRemoteCustodySink, remoteEndpoint string, now time.Time) (VerifiedRemoteProof, error) {
	if isNilInterface(remoteSink) {
		return VerifiedRemoteProof{}, fmt.Errorf("%w: remote custody sink is nil", ErrRemoteReceiptRequired)
	}
	if err := validateEpochMetadata(epoch); err != nil {
		return VerifiedRemoteProof{}, err
	}
	if int64(len(rows)) != epoch.RecordCount {
		return VerifiedRemoteProof{}, fmt.Errorf("%w: row count %d differs from epoch record_count %d", ErrEpochInvalid, len(rows), epoch.RecordCount)
	}
	rootSHA, err := ComputeEpochRoot(rows)
	if err != nil {
		return VerifiedRemoteProof{}, err
	}
	if rootSHA != epoch.RootSHA256 || rows[0].Seq != epoch.SeqFrom || rows[len(rows)-1].Seq != epoch.SeqTo {
		return VerifiedRemoteProof{}, fmt.Errorf("%w: epoch rows do not match sealed commitment", ErrArchiveCorrupt)
	}
	sanitizedEndpoint, err := SanitizeEndpoint(remoteEndpoint)
	if err != nil || sanitizedEndpoint != remoteEndpoint {
		return VerifiedRemoteProof{}, fmt.Errorf("%w: invalid remote custody endpoint", ErrRemoteReceiptRequired)
	}

	acceptance, err := remoteSink.ConfirmDurableEpochCustody(ctx, epoch.EpochID, epoch.RootSHA256, epoch.RecordCount)
	if err != nil {
		return VerifiedRemoteProof{}, fmt.Errorf("%w: remote durable epoch custody confirmation failed: %v", ErrRemoteReceiptRequired, err)
	}
	if err := ValidateRemoteCustodyAcceptance(acceptance); err != nil {
		return VerifiedRemoteProof{}, err
	}
	if acceptance.Endpoint != sanitizedEndpoint {
		return VerifiedRemoteProof{}, fmt.Errorf("%w: remote custody acceptance endpoint %q does not match sink endpoint %q", ErrRemoteReceiptRequired, acceptance.Endpoint, sanitizedEndpoint)
	}
	if acceptance.EpochID != epoch.EpochID ||
		acceptance.EpochDigest != epoch.RootSHA256 ||
		acceptance.RecordCount != epoch.RecordCount {
		return VerifiedRemoteProof{}, fmt.Errorf("%w: remote custody acceptance commitment does not match sealed epoch %s", ErrRemoteReceiptRequired, epoch.EpochID)
	}
	confirmedAt, err := NormalizeUTC(acceptance.ConfirmedAtUTC, time.Time{})
	if err != nil {
		return VerifiedRemoteProof{}, fmt.Errorf("%w: invalid remote custody acceptance confirmed_at_utc: %v", ErrRemoteReceiptRequired, err)
	}
	acceptance.ConfirmedAtUTC = confirmedAt

	seenKeys := make(map[Key]struct{}, len(rows))
	var verifiedCount int64
	for _, row := range rows {
		if err := ctx.Err(); err != nil {
			return VerifiedRemoteProof{}, err
		}
		key := Key{Kind: row.Kind, CanonicalKey: row.CanonicalKey}
		if _, dup := seenKeys[key]; dup {
			return VerifiedRemoteProof{}, fmt.Errorf("%w: duplicate key %s/%s in epoch rows", ErrArchiveCorrupt, key.Kind, key.CanonicalKey)
		}
		seenKeys[key] = struct{}{}

		rec, ack, found, err := remoteSink.Lookup(ctx, key)
		if err != nil {
			if errors.Is(err, ErrArchiveCorrupt) {
				return VerifiedRemoteProof{}, fmt.Errorf("%w: remote lookup corrupt for %s/%s: %v", ErrArchiveCorrupt, key.Kind, key.CanonicalKey, err)
			}
			return VerifiedRemoteProof{}, fmt.Errorf("%w: remote lookup failed for %s/%s: %v", ErrRemoteReceiptRequired, key.Kind, key.CanonicalKey, err)
		}
		if !found {
			return VerifiedRemoteProof{}, fmt.Errorf("%w: remote missing %s/%s", ErrRemoteReceiptRequired, key.Kind, key.CanonicalKey)
		}
		if ack.Backend == BackendMemory {
			return VerifiedRemoteProof{}, fmt.Errorf("%w: %w: memory backend record cannot establish durable remote custody", ErrRemoteReceiptRequired, ErrNonDurableStore)
		}
		if rec.Key != key || ack.Key != key || rec.ContentSHA256 != row.ContentSHA256 || ack.ContentSHA256 != row.ContentSHA256 || state.Digest(rec.Payload) != row.ContentSHA256 {
			return VerifiedRemoteProof{}, fmt.Errorf("%w: remote content digest mismatch for %s/%s", ErrArchiveCorrupt, key.Kind, key.CanonicalKey)
		}
		if err := remoteSink.Verify(ctx, ack); err != nil {
			if errors.Is(err, ErrArchiveCorrupt) {
				return VerifiedRemoteProof{}, fmt.Errorf("%w: remote verify corrupt for %s/%s: %v", ErrArchiveCorrupt, key.Kind, key.CanonicalKey, err)
			}
			return VerifiedRemoteProof{}, fmt.Errorf("%w: remote verify failed for %s/%s: %v", ErrRemoteReceiptRequired, key.Kind, key.CanonicalKey, err)
		}
		verifiedCount++
	}
	if verifiedCount != epoch.RecordCount {
		return VerifiedRemoteProof{}, fmt.Errorf("%w: verified count %d differs from epoch record_count %d", ErrRemoteReceiptRequired, verifiedCount, epoch.RecordCount)
	}

	if now.IsZero() {
		now = time.Now().UTC()
	}
	receipt := RemoteReceipt{
		EpochID:         epoch.EpochID,
		SeqFrom:         epoch.SeqFrom,
		SeqTo:           epoch.SeqTo,
		RecordCount:     epoch.RecordCount,
		RootSHA256:      epoch.RootSHA256,
		RemoteEndpoint:  sanitizedEndpoint,
		RemoteCommitRef: acceptance.DurableCommitRef,
		VerifiedAtUTC:   now.UTC().Format(time.RFC3339Nano),
	}
	digest, err := ComputeRemoteReceiptDigest(receipt)
	if err != nil {
		return VerifiedRemoteProof{}, err
	}
	receipt.ReceiptSHA256 = digest
	seal, err := computeProofSeal(epoch, receipt, acceptance)
	if err != nil {
		return VerifiedRemoteProof{}, err
	}
	return VerifiedRemoteProof{
		minted:     true,
		seal:       seal,
		epoch:      epoch,
		receipt:    receipt,
		acceptance: acceptance,
	}, nil
}
