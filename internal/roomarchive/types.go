// Package roomarchive defines the typed, stdlib-only archive contract for
// immutable room-lifecycle records, bounded backlog accounting, epoch sealing,
// remote-receipt verification, and reader-aware filesystem reconciliation.
package roomarchive

import "errors"

// Schema is the public, product-neutral envelope schema for room archive payloads.
const Schema = "kuku.room-archive.v1"

// MaxPayloadBytes bounds any single archived JSON payload (4 MiB).
const MaxPayloadBytes = 4 << 20

const (
	// DefaultBacklogLimit is used when Backlog receives limit <= 0.
	DefaultBacklogLimit = 256
	// MaxBacklogLimit is the upper bound for Backlog item lists.
	MaxBacklogLimit = 10000
	// DefaultPruneGraceSeconds is the default reader-aware delay before pruning
	// verified historical artifacts on disk.
	DefaultPruneGraceSeconds = 300
	// MaxCanonicalKeyLen bounds Key.CanonicalKey in bytes.
	MaxCanonicalKeyLen = 256
	// MaxSourceSchemaLen bounds Record.SourceSchema in bytes.
	MaxSourceSchemaLen = 128

	// DefaultMaxScanEntries bounds directory entries examined per Reconciler.Run.
	DefaultMaxScanEntries = 4096
	// DefaultMaxIngestEntries bounds archive records ingested per Reconciler.Run.
	DefaultMaxIngestEntries = 1024
	// DefaultMaxBytesPerRun bounds aggregate artifact bytes read per Reconciler.Run (64 MiB).
	DefaultMaxBytesPerRun int64 = 64 << 20
	// DefaultMaxReportItems bounds PendingItems and Errors retained in MigrateReport.
	DefaultMaxReportItems = 256
)

// Backend identifiers recorded on Ack receipts.
const (
	BackendSQLite = "sqlite"
	BackendLibSQL = "libsql"
	BackendMemory = "memory"
)

// Epoch lifecycle states.
const (
	EpochStateSealed    = "sealed"
	EpochStateCompacted = "compacted"
)

// Kind enumerates every immutable room-lifecycle artifact retained in the archive.
type Kind string

const (
	KindRetiredCard         Kind = "retired_card"
	KindGraveyardHeadstone  Kind = "graveyard_headstone"
	KindLandedTrainBookmark Kind = "landed_train_bookmark"
	KindBuriedBookmark      Kind = "buried_bookmark"
	KindRoomEvent           Kind = "room_event"
)

// Sentinel errors. Callers MUST fail closed on ErrArchiveConflict,
// ErrArchiveCorrupt, ErrRemoteReceiptRequired, and ErrNonDurableStore, and
// NEVER delete or prune live, headstone, or epoch evidence on error.
var (
	ErrArchiveInvalid        = errors.New("roomarchive: invalid record or key")
	ErrArchiveConflict       = errors.New("roomarchive: conflicting content for existing canonical key")
	ErrArchiveCorrupt        = errors.New("roomarchive: stored payload digest mismatch")
	ErrArchiveUnavailable    = errors.New("roomarchive: backend unavailable")
	ErrArchiveNotFound       = errors.New("roomarchive: acknowledged record not found")
	ErrEpochInvalid          = errors.New("roomarchive: invalid epoch bounds or digest")
	ErrRemoteReceiptRequired = errors.New("roomarchive: verified remote receipt required before removing sealed immutable epoch")
	ErrNonDurableStore       = errors.New("roomarchive: non-durable store cannot license filesystem pruning or epoch compaction")
)

// ConflictError carries exact forensic digests when Ingest refuses an overwrite.
type ConflictError struct {
	Key            Key
	ExistingSHA256 string
	IncomingSHA256 string
}

func (e *ConflictError) Error() string {
	return "roomarchive: conflict for " + string(e.Key.Kind) + "/" + e.Key.CanonicalKey +
		" (existing=" + e.ExistingSHA256 + ", incoming=" + e.IncomingSHA256 + ")"
}

func (e *ConflictError) Unwrap() error { return ErrArchiveConflict }

// Key uniquely and permanently names one immutable archived artifact.
type Key struct {
	Kind         Kind   `json:"kind"`
	CanonicalKey string `json:"canonical_key"`
}

// Record is the self-contained, content-addressed unit ingested into the archive.
// Indexed fields support fast SQL queries while Payload holds exact, immutable,
// duplicate-free UTF-8 JSON bytes (including original whitespace and trailing LF).
type Record struct {
	Key Key `json:"key"`

	// ContentSHA256 MUST equal state.Digest(Payload) (64 lowercase hex).
	// If empty at call time, Canonicalize computes it over exact raw Payload bytes;
	// if set, Canonicalize verifies an exact match without re-encoding Payload.
	ContentSHA256 string `json:"content_sha256"`

	// SourceSchema records the opaque validated schema name of the original artifact.
	SourceSchema string `json:"source_schema"`

	// Indexed provenance columns (empty string when not applicable to a Kind).
	WorkspaceName      string `json:"workspace_name,omitempty"`
	RepositoryID       string `json:"repository_id,omitempty"`
	NodeName           string `json:"node_name,omitempty"`
	EventID            string `json:"event_id,omitempty"`
	LandingTxID        string `json:"landing_tx_id,omitempty"`
	CandidateCommit    string `json:"candidate_commit,omitempty"`
	WorkingCopyCommit  string `json:"working_copy_commit,omitempty"`
	TreeID             string `json:"tree_id,omitempty"`
	BookmarkName       string `json:"bookmark_name,omitempty"`
	CardSHA256         string `json:"card_sha256,omitempty"`
	GraveEntryID       string `json:"grave_entry_id,omitempty"`
	OriginalFilename   string `json:"original_filename,omitempty"`
	OriginalFileSHA256 string `json:"original_file_sha256,omitempty"`

	// OccurredAtUTC is the canonical RFC3339/RFC3339Nano UTC timestamp of the archived event.
	OccurredAtUTC string `json:"occurred_at_utc"`

	// Payload holds the exact immutable duplicate-free UTF-8 JSON bytes as observed
	// on disk or constructed by the caller. It is never re-encoded before digesting.
	Payload []byte `json:"payload"`
}

// Ack is the durable storage receipt returned by Ingest and verified by Verify
// before any caller may prune an on-disk file. Ack.Verified alone never licenses
// pruning; callers MUST execute a fresh Store.Verify(ctx, ack) read-back.
type Ack struct {
	Key            Key    `json:"key"`
	ContentSHA256  string `json:"content_sha256"`
	Sequence       int64  `json:"sequence"`
	CommittedAtUTC string `json:"committed_at_utc"`
	Backend        string `json:"backend"`
	AlreadyPresent bool   `json:"already_present"`
	Verified       bool   `json:"verified"`
}

// BacklogState classifies an artifact in bounded backlog accounting.
type BacklogState string

const (
	BacklogPending      BacklogState = "pending"
	BacklogAcknowledged BacklogState = "acknowledged"
	BacklogConflicted   BacklogState = "conflicted"
)

// BacklogItem identifies one bounded backlog entry without touching live files.
type BacklogItem struct {
	Key               Key          `json:"key"`
	State             BacklogState `json:"state"`
	OriginalFilename  string       `json:"original_filename,omitempty"`
	ContentSHA256     string       `json:"content_sha256,omitempty"`
	ConflictingSHA256 string       `json:"conflicting_sha256,omitempty"`
	ObservedAtUTC     string       `json:"observed_at_utc,omitempty"`
	Sequence          int64        `json:"sequence,omitempty"`
}

// BacklogStatus gives bounded backlog accounting for census, diagnostics, and reconciliation.
type BacklogStatus struct {
	PendingCount            int64         `json:"pending_count"`
	AcknowledgedCount       int64         `json:"acknowledged_count"`
	ConflictedCount         int64         `json:"conflicted_count"`
	PrunedCount             int64         `json:"pruned_count"`
	TotalArchived           int64         `json:"total_archived"`
	SealedUnreceiptedEpochs int64         `json:"sealed_unreceipted_epochs"`
	OldestPendingUTC        string        `json:"oldest_pending_utc,omitempty"`
	Truncated               bool          `json:"truncated"`
	Items                   []BacklogItem `json:"items"`
}

// EpochRow binds one committed archive record to its sequence number for epoch
// root calculation and remote verification.
type EpochRow struct {
	Seq           int64  `json:"seq"`
	Kind          Kind   `json:"kind"`
	CanonicalKey  string `json:"canonical_key"`
	ContentSHA256 string `json:"content_sha256"`
}

// Epoch names one contiguous, immutable range [SeqFrom, SeqTo] of committed archive_records.
// RootSHA256 = sha256 over ordered rows "<seq>|<kind>|<canonical_key>|<content_sha256>\n"
// for every row in [SeqFrom, SeqTo], binding exact sequence, key, and payload digest.
type Epoch struct {
	EpochID        string `json:"epoch_id"`
	SeqFrom        int64  `json:"seq_from"`
	SeqTo          int64  `json:"seq_to"`
	RecordCount    int64  `json:"record_count"`
	RootSHA256     string `json:"root_sha256"`
	SealedAtUTC    string `json:"sealed_at_utc"`
	State          string `json:"state" enum:"sealed|compacted"`
	CompactedAtUTC string `json:"compacted_at_utc,omitempty"`
}

// RemoteReceipt is the persisted audit record capturing that every immutable
// record in Epoch was durably accepted by a DurableRemoteCustodySink (via
// ConfirmDurableEpochCustody) and round-trip verified on that sink's own
// canonical remote endpoint.
//
// RemoteCommitRef records the sink's provider durability token
// (RemoteCustodyAcceptance.DurableCommitRef). A bare caller-constructed
// RemoteReceipt or persisted table row alone NEVER authorizes local epoch
// compaction. Callers MUST obtain a live package-sealed VerifiedRemoteProof
// from VerifyEpochRemote before calling RecordRemoteReceipt or
// CompactSealedEpoch.
type RemoteReceipt struct {
	EpochID         string `json:"epoch_id"`
	SeqFrom         int64  `json:"seq_from"`
	SeqTo           int64  `json:"seq_to"`
	RecordCount     int64  `json:"record_count"`
	RootSHA256      string `json:"root_sha256"`
	RemoteEndpoint  string `json:"remote_endpoint"`
	RemoteCommitRef string `json:"remote_commit_ref"`
	ReceiptSHA256   string `json:"receipt_sha256"`
	VerifiedAtUTC   string `json:"verified_at_utc"`
}

// RemoteCustodyAcceptance is an independent, provider-attested durability
// commitment returned by DurableRemoteCustodySink.ConfirmDurableEpochCustody
// asserting post-crash remote persistence for a sealed Epoch (beyond ordinary
// transient live read-back).
type RemoteCustodyAcceptance struct {
	Endpoint         string `json:"endpoint"`
	EpochID          string `json:"epoch_id"`
	EpochDigest      string `json:"epoch_digest"`
	RecordCount      int64  `json:"record_count"`
	DurableCommitRef string `json:"durable_commit_ref"`
	ConfirmedAtUTC   string `json:"confirmed_at_utc"`
}

// VerifiedRemoteProof is an opaque, package-sealed witness proving that a
// distinct DurableRemoteCustodySink (Durable()==true, non-memory backend,
// canonical sink-owned endpoint) both returned a matching independent
// RemoteCustodyAcceptance via ConfirmDurableEpochCustody AND passed full
// defense-in-depth per-record read-back and Verify against the sealed local
// Epoch commitment.
//
// All fields are unexported and bound with a process-local cryptographic seal
// that can ONLY be minted inside package roomarchive by VerifyEpochRemote.
// Zero values, non-durable stores, and caller-forged RemoteReceipt literals are
// rejected closed with ErrRemoteReceiptRequired.
type VerifiedRemoteProof struct {
	minted     bool
	seal       [32]byte
	epoch      Epoch
	receipt    RemoteReceipt
	acceptance RemoteCustodyAcceptance
}

// PruneProof records an authorized, reader-aware file removal after Verify succeeds.
type PruneProof struct {
	Ack              Ack    `json:"ack"`
	PrunedPath       string `json:"pruned_path"`
	PrunedFileSHA256 string `json:"pruned_file_sha256"`
	VerifiedAtUTC    string `json:"verified_at_utc"`
	PrunedAtUTC      string `json:"pruned_at_utc"`
}
