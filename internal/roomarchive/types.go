package roomarchive

import "errors"

const Schema = "kuku.room-archive.v1"

const MaxPayloadBytes = 4 << 20

const (
	DefaultBacklogLimit = 256

	MaxBacklogLimit = 10000

	DefaultPruneGraceSeconds = 300

	MaxCanonicalKeyLen = 256

	MaxSourceSchemaLen = 128

	DefaultMaxScanEntries = 4096

	DefaultMaxIngestEntries = 1024

	DefaultMaxBytesPerRun int64 = 64 << 20

	DefaultMaxReportItems = 256
)

const (
	BackendSQLite = "sqlite"
	BackendLibSQL = "libsql"
	BackendMemory = "memory"
)

const (
	EpochStateSealed    = "sealed"
	EpochStateCompacted = "compacted"
)

type Kind string

const (
	KindRetiredCard         Kind = "retired_card"
	KindGraveyardHeadstone  Kind = "graveyard_headstone"
	KindLandedTrainBookmark Kind = "landed_train_bookmark"
	KindBuriedBookmark      Kind = "buried_bookmark"
	KindRoomEvent           Kind = "room_event"
)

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

type Key struct {
	Kind         Kind   `json:"kind"`
	CanonicalKey string `json:"canonical_key"`
}

type Record struct {
	Key Key `json:"key"`

	ContentSHA256 string `json:"content_sha256"`

	SourceSchema string `json:"source_schema"`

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

	OccurredAtUTC string `json:"occurred_at_utc"`

	Payload []byte `json:"payload"`
}

type Ack struct {
	Key            Key    `json:"key"`
	ContentSHA256  string `json:"content_sha256"`
	Sequence       int64  `json:"sequence"`
	CommittedAtUTC string `json:"committed_at_utc"`
	Backend        string `json:"backend"`
	AlreadyPresent bool   `json:"already_present"`
	Verified       bool   `json:"verified"`
}

type BacklogState string

const (
	BacklogPending      BacklogState = "pending"
	BacklogAcknowledged BacklogState = "acknowledged"
	BacklogConflicted   BacklogState = "conflicted"
)

type BacklogItem struct {
	Key               Key          `json:"key"`
	State             BacklogState `json:"state"`
	OriginalFilename  string       `json:"original_filename,omitempty"`
	ContentSHA256     string       `json:"content_sha256,omitempty"`
	ConflictingSHA256 string       `json:"conflicting_sha256,omitempty"`
	ObservedAtUTC     string       `json:"observed_at_utc,omitempty"`
	Sequence          int64        `json:"sequence,omitempty"`
}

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

type EpochRow struct {
	Seq           int64  `json:"seq"`
	Kind          Kind   `json:"kind"`
	CanonicalKey  string `json:"canonical_key"`
	ContentSHA256 string `json:"content_sha256"`
}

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

type RemoteCustodyAcceptance struct {
	Endpoint         string `json:"endpoint"`
	EpochID          string `json:"epoch_id"`
	EpochDigest      string `json:"epoch_digest"`
	RecordCount      int64  `json:"record_count"`
	DurableCommitRef string `json:"durable_commit_ref"`
	ConfirmedAtUTC   string `json:"confirmed_at_utc"`
}

type VerifiedRemoteProof struct {
	minted     bool
	seal       [32]byte
	epoch      Epoch
	receipt    RemoteReceipt
	acceptance RemoteCustodyAcceptance
}

type PruneProof struct {
	Ack              Ack    `json:"ack"`
	PrunedPath       string `json:"pruned_path"`
	PrunedFileSHA256 string `json:"pruned_file_sha256"`
	VerifiedAtUTC    string `json:"verified_at_utc"`
	PrunedAtUTC      string `json:"pruned_at_utc"`
}

