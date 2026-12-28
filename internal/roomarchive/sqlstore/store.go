package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/prismyard/kukunochi/internal/roomarchive"
	"github.com/prismyard/kukunochi/internal/state"
)

// Option configures a sqlstore.Store opened via Open.
type Option func(*storeConfig)

type storeConfig struct {
	now            func() time.Time
	remoteEndpoint string
	ownedDB        bool
}

// WithClock sets a deterministic clock for timestamps (defaults to time.Now).
func WithClock(now func() time.Time) Option {
	return func(c *storeConfig) {
		if now != nil {
			c.now = now
		}
	}
}

// WithRemoteEndpoint sets an optional expected sanitized remote endpoint label
// asserted against remoteSink.RemoteCustodyEndpoint() during VerifyEpochRemote.
// It never invents or defaults a remote custody endpoint on behalf of a sink.
func WithRemoteEndpoint(endpoint string) Option {
	return func(c *storeConfig) {
		c.remoteEndpoint = endpoint
	}
}

// WithOwnedDB controls whether Store.Close closes the underlying *sql.DB
// (defaults to true).
func WithOwnedDB(owned bool) Option {
	return func(c *storeConfig) {
		c.ownedDB = owned
	}
}

// Store implements roomarchive.Store, roomarchive.DurablePruneStore,
// roomarchive.EpochStore, and roomarchive.RemoteEpochVerifier over *sql.DB.
type Store struct {
	mu             sync.RWMutex
	closed         bool
	db             *sql.DB
	backend        string
	ownedDB        bool
	now            func() time.Time
	remoteEndpoint string
}

// Compile-time interface assertions.
var (
	_ roomarchive.Store               = (*Store)(nil)
	_ roomarchive.DurablePruneStore   = (*Store)(nil)
	_ roomarchive.EpochStore          = (*Store)(nil)
	_ roomarchive.RemoteEpochVerifier = (*Store)(nil)
)

// Open runs idempotent schema migrations on db and returns a ready Store.
// backend MUST be one of BackendSQLite, BackendLibSQL, or BackendMemory.
func Open(ctx context.Context, db *sql.DB, backend string, opts ...Option) (*Store, error) {
	if db == nil {
		return nil, fmt.Errorf("%w: nil sql.DB", roomarchive.ErrArchiveUnavailable)
	}
	switch backend {
	case roomarchive.BackendSQLite, roomarchive.BackendLibSQL, roomarchive.BackendMemory:
	default:
		return nil, fmt.Errorf("%w: unsupported backend %q", roomarchive.ErrArchiveInvalid, backend)
	}
	cfg := storeConfig{
		now:     time.Now,
		ownedDB: true,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	var sanitizedEndpoint string
	if cfg.remoteEndpoint != "" {
		var err error
		sanitizedEndpoint, err = roomarchive.SanitizeEndpoint(cfg.remoteEndpoint)
		if err != nil {
			return nil, err
		}
	}
	if err := Migrate(ctx, db, cfg.now); err != nil {
		return nil, err
	}
	return &Store{
		db:             db,
		backend:        backend,
		ownedDB:        cfg.ownedDB,
		now:            cfg.now,
		remoteEndpoint: sanitizedEndpoint,
	}, nil
}

// Durable reports whether this Store is authoritative local durable storage
// eligible to license historical filesystem pruning after Store.Verify.
//
// Only local BackendSQLite is durable local authority. Remote BackendLibSQL is
// strictly an after-commit mirror/outbox and BackendMemory is a test double.
func (s *Store) Durable() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return !s.closed && s.backend == roomarchive.BackendSQLite
}

// Backend returns the configured backend identifier.
func (s *Store) Backend() string { return s.backend }

// RemoteEndpoint returns the optional configured expected remote endpoint label
// (empty when unset; never substitutes for a sink's own RemoteCustodyEndpoint).
func (s *Store) RemoteEndpoint() string { return s.remoteEndpoint }

// NowUTC returns the current UTC timestamp from the store's clock.
func (s *Store) NowUTC() time.Time { return s.now().UTC() }

func (s *Store) checkOpen() error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return roomarchive.ErrArchiveUnavailable
	}
	return nil
}

func (s *Store) utcNow() string {
	return s.now().UTC().Format(time.RFC3339Nano)
}

// Ingest atomically and idempotently commits rec into archive_records.
// Conflicting content for an existing (kind, canonical_key) rolls back without
// modifying archive_records, records the conflict in archive_conflicts, and
// returns *roomarchive.ConflictError.
func (s *Store) Ingest(ctx context.Context, rec roomarchive.Record) (roomarchive.Ack, error) {
	if err := s.checkOpen(); err != nil {
		return roomarchive.Ack{}, err
	}
	canon, err := roomarchive.Canonicalize(rec, s.now())
	if err != nil {
		return roomarchive.Ack{}, err
	}

	ingestedAt := s.utcNow()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return roomarchive.Ack{}, fmt.Errorf("%w: begin ingest tx: %v", roomarchive.ErrArchiveUnavailable, err)
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO archive_records (
		kind, canonical_key, content_sha256, source_schema,
		workspace_name, repository_id, node_name, event_id,
		landing_tx_id, candidate_commit, working_copy_commit, tree_id,
		bookmark_name, card_sha256, grave_entry_id, original_filename,
		original_file_sha256, occurred_at_utc, ingested_at_utc, payload_json
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		string(canon.Key.Kind), canon.Key.CanonicalKey, canon.ContentSHA256, canon.SourceSchema,
		canon.WorkspaceName, canon.RepositoryID, canon.NodeName, canon.EventID,
		canon.LandingTxID, canon.CandidateCommit, canon.WorkingCopyCommit, canon.TreeID,
		canon.BookmarkName, canon.CardSHA256, canon.GraveEntryID, canon.OriginalFilename,
		canon.OriginalFileSHA256, canon.OccurredAtUTC, ingestedAt, string(canon.Payload),
	)
	if err != nil {
		return roomarchive.Ack{}, fmt.Errorf("%w: insert archive_records: %v", roomarchive.ErrArchiveUnavailable, err)
	}
	rowsAffected, err := res.RowsAffected()
	if err != nil {
		return roomarchive.Ack{}, fmt.Errorf("%w: rows affected: %v", roomarchive.ErrArchiveUnavailable, err)
	}

	var seq int64
	var storedSHA, storedIngestedAt, storedPayload string
	err = tx.QueryRowContext(ctx,
		`SELECT seq, content_sha256, ingested_at_utc, payload_json FROM archive_records WHERE kind = ? AND canonical_key = ?`,
		string(canon.Key.Kind), canon.Key.CanonicalKey,
	).Scan(&seq, &storedSHA, &storedIngestedAt, &storedPayload)
	if err != nil {
		return roomarchive.Ack{}, fmt.Errorf("%w: read back inserted row: %v", roomarchive.ErrArchiveUnavailable, err)
	}

	if storedSHA != canon.ContentSHA256 || storedPayload != string(canon.Payload) {
		_ = tx.Rollback()
		s.recordConflictBestEffort(ctx, canon.Key, storedSHA, canon.ContentSHA256, canon.OriginalFilename)
		return roomarchive.Ack{}, &roomarchive.ConflictError{
			Key:            canon.Key,
			ExistingSHA256: storedSHA,
			IncomingSHA256: canon.ContentSHA256,
		}
	}

	if err := tx.Commit(); err != nil {
		return roomarchive.Ack{}, fmt.Errorf("%w: commit ingest tx: %v", roomarchive.ErrArchiveUnavailable, err)
	}
	return roomarchive.Ack{
		Key:            canon.Key,
		ContentSHA256:  storedSHA,
		Sequence:       seq,
		CommittedAtUTC: storedIngestedAt,
		Backend:        s.backend,
		AlreadyPresent: rowsAffected == 0,
		Verified:       false,
	}, nil
}

func (s *Store) recordConflictBestEffort(ctx context.Context, key roomarchive.Key, existingSHA, incomingSHA, incomingFilename string) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return
	}
	defer func() { _ = tx.Rollback() }()
	_, err = tx.ExecContext(ctx,
		`INSERT OR IGNORE INTO archive_conflicts (kind, canonical_key, existing_sha256, incoming_sha256, incoming_filename, detected_at_utc, resolved) VALUES (?, ?, ?, ?, ?, ?, 0)`,
		string(key.Kind), key.CanonicalKey, existingSHA, incomingSHA, incomingFilename, s.utcNow(),
	)
	if err != nil {
		return
	}
	_ = tx.Commit()
}

// Lookup reads one committed record by exact Key and recomputes
// state.Digest(Payload), failing closed with ErrArchiveCorrupt on mismatch.
func (s *Store) Lookup(ctx context.Context, key roomarchive.Key) (roomarchive.Record, roomarchive.Ack, bool, error) {
	if err := s.checkOpen(); err != nil {
		return roomarchive.Record{}, roomarchive.Ack{}, false, err
	}
	if err := roomarchive.ValidateKey(key); err != nil {
		return roomarchive.Record{}, roomarchive.Ack{}, false, err
	}

	var seq int64
	var rowKind, rowKey, contentSHA, sourceSchema string
	var ws, repoID, node, eventID, landingTx, candCommit, wcCommit, treeID string
	var bmName, cardSHA, graveID, origFile, origFileSHA, occurredAt, ingestedAt, payloadJSON string

	err := s.db.QueryRowContext(ctx, `SELECT
		seq, kind, canonical_key, content_sha256, source_schema,
		workspace_name, repository_id, node_name, event_id,
		landing_tx_id, candidate_commit, working_copy_commit, tree_id,
		bookmark_name, card_sha256, grave_entry_id, original_filename,
		original_file_sha256, occurred_at_utc, ingested_at_utc, payload_json
	FROM archive_records WHERE kind = ? AND canonical_key = ?`,
		string(key.Kind), key.CanonicalKey,
	).Scan(
		&seq, &rowKind, &rowKey, &contentSHA, &sourceSchema,
		&ws, &repoID, &node, &eventID,
		&landingTx, &candCommit, &wcCommit, &treeID,
		&bmName, &cardSHA, &graveID, &origFile,
		&origFileSHA, &occurredAt, &ingestedAt, &payloadJSON,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return roomarchive.Record{}, roomarchive.Ack{}, false, nil
	}
	if err != nil {
		return roomarchive.Record{}, roomarchive.Ack{}, false, fmt.Errorf("%w: lookup record: %v", roomarchive.ErrArchiveUnavailable, err)
	}

	payload := []byte(payloadJSON)
	if rowKind != string(key.Kind) || rowKey != key.CanonicalKey || state.Digest(payload) != contentSHA {
		return roomarchive.Record{}, roomarchive.Ack{}, true, roomarchive.ErrArchiveCorrupt
	}

	rec := roomarchive.Record{
		Key:                roomarchive.Key{Kind: roomarchive.Kind(rowKind), CanonicalKey: rowKey},
		ContentSHA256:      contentSHA,
		SourceSchema:       sourceSchema,
		WorkspaceName:      ws,
		RepositoryID:       repoID,
		NodeName:           node,
		EventID:            eventID,
		LandingTxID:        landingTx,
		CandidateCommit:    candCommit,
		WorkingCopyCommit:  wcCommit,
		TreeID:             treeID,
		BookmarkName:       bmName,
		CardSHA256:         cardSHA,
		GraveEntryID:       graveID,
		OriginalFilename:   origFile,
		OriginalFileSHA256: origFileSHA,
		OccurredAtUTC:      occurredAt,
		Payload:            payload,
	}
	ack := roomarchive.Ack{
		Key:            rec.Key,
		ContentSHA256:  contentSHA,
		Sequence:       seq,
		CommittedAtUTC: ingestedAt,
		Backend:        s.backend,
		AlreadyPresent: true,
		Verified:       true,
	}
	return rec, ack, true, nil
}

// Verify executes a fresh read against archive_records for ack.Key and proves
// exact sequence, key, stored content_sha256, and recomputed payload byte digest.
func (s *Store) Verify(ctx context.Context, ack roomarchive.Ack) error {
	if err := s.checkOpen(); err != nil {
		return err
	}
	if err := roomarchive.ValidateAck(ack); err != nil {
		return err
	}

	var seq int64
	var rowKind, rowKey, contentSHA, sourceSchema, payloadJSON string
	err := s.db.QueryRowContext(ctx,
		`SELECT seq, kind, canonical_key, content_sha256, source_schema, payload_json FROM archive_records WHERE kind = ? AND canonical_key = ?`,
		string(ack.Key.Kind), ack.Key.CanonicalKey,
	).Scan(&seq, &rowKind, &rowKey, &contentSHA, &sourceSchema, &payloadJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return roomarchive.ErrArchiveNotFound
	}
	if err != nil {
		return fmt.Errorf("%w: verify query: %v", roomarchive.ErrArchiveUnavailable, err)
	}
	if seq != ack.Sequence ||
		rowKind != string(ack.Key.Kind) ||
		rowKey != ack.Key.CanonicalKey ||
		contentSHA != ack.ContentSHA256 ||
		sourceSchema == "" ||
		state.Digest([]byte(payloadJSON)) != ack.ContentSHA256 {
		return roomarchive.ErrArchiveCorrupt
	}
	return nil
}

// Backlog returns bounded accounting of conflicts, acknowledged-unpruned rows,
// pruned audit rows, total archived rows, and sealed unreceipted epochs.
func (s *Store) Backlog(ctx context.Context, limit int) (roomarchive.BacklogStatus, error) {
	if err := s.checkOpen(); err != nil {
		return roomarchive.BacklogStatus{}, err
	}
	limit = roomarchive.ClampBacklogLimit(limit)

	status := roomarchive.BacklogStatus{
		Items: []roomarchive.BacklogItem{},
	}

	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM archive_records`).Scan(&status.TotalArchived); err != nil {
		return roomarchive.BacklogStatus{}, fmt.Errorf("%w: count archive_records: %v", roomarchive.ErrArchiveUnavailable, err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM archive_prune_log`).Scan(&status.PrunedCount); err != nil {
		return roomarchive.BacklogStatus{}, fmt.Errorf("%w: count archive_prune_log: %v", roomarchive.ErrArchiveUnavailable, err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM archive_conflicts WHERE resolved = 0`).Scan(&status.ConflictedCount); err != nil {
		return roomarchive.BacklogStatus{}, fmt.Errorf("%w: count archive_conflicts: %v", roomarchive.ErrArchiveUnavailable, err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM archive_records r WHERE NOT EXISTS (SELECT 1 FROM archive_prune_log p WHERE p.kind = r.kind AND p.canonical_key = r.canonical_key)`).Scan(&status.AcknowledgedCount); err != nil {
		return roomarchive.BacklogStatus{}, fmt.Errorf("%w: count unpruned archive_records: %v", roomarchive.ErrArchiveUnavailable, err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM archive_epochs e WHERE e.state = 'sealed' AND NOT EXISTS (SELECT 1 FROM archive_remote_receipts rr WHERE rr.epoch_id = e.epoch_id)`).Scan(&status.SealedUnreceiptedEpochs); err != nil {
		return roomarchive.BacklogStatus{}, fmt.Errorf("%w: count unreceipted epochs: %v", roomarchive.ErrArchiveUnavailable, err)
	}

	remaining := limit
	if remaining > 0 {
		cRows, err := s.db.QueryContext(ctx, `SELECT kind, canonical_key, existing_sha256, incoming_sha256, incoming_filename, detected_at_utc FROM archive_conflicts WHERE resolved = 0 ORDER BY conflict_id ASC LIMIT ?`, remaining)
		if err != nil {
			return roomarchive.BacklogStatus{}, fmt.Errorf("%w: query open conflicts: %v", roomarchive.ErrArchiveUnavailable, err)
		}
		for cRows.Next() {
			var kind, ck, existSHA, incSHA, incFile, detectedAt string
			if err := cRows.Scan(&kind, &ck, &existSHA, &incSHA, &incFile, &detectedAt); err != nil {
				_ = cRows.Close()
				return roomarchive.BacklogStatus{}, fmt.Errorf("%w: scan conflict: %v", roomarchive.ErrArchiveUnavailable, err)
			}
			status.Items = append(status.Items, roomarchive.BacklogItem{
				Key:               roomarchive.Key{Kind: roomarchive.Kind(kind), CanonicalKey: ck},
				State:             roomarchive.BacklogConflicted,
				OriginalFilename:  incFile,
				ContentSHA256:     existSHA,
				ConflictingSHA256: incSHA,
				ObservedAtUTC:     detectedAt,
			})
		}
		if err := cRows.Err(); err != nil {
			_ = cRows.Close()
			return roomarchive.BacklogStatus{}, fmt.Errorf("%w: iterate conflicts: %v", roomarchive.ErrArchiveUnavailable, err)
		}
		_ = cRows.Close()
	}

	remaining = limit - len(status.Items)
	if remaining > 0 {
		aRows, err := s.db.QueryContext(ctx, `SELECT seq, kind, canonical_key, content_sha256, original_filename, ingested_at_utc FROM archive_records r WHERE NOT EXISTS (SELECT 1 FROM archive_prune_log p WHERE p.kind = r.kind AND p.canonical_key = r.canonical_key) ORDER BY seq ASC LIMIT ?`, remaining)
		if err != nil {
			return roomarchive.BacklogStatus{}, fmt.Errorf("%w: query acknowledged records: %v", roomarchive.ErrArchiveUnavailable, err)
		}
		for aRows.Next() {
			var seq int64
			var kind, ck, contentSHA, origFile, ingestedAt string
			if err := aRows.Scan(&seq, &kind, &ck, &contentSHA, &origFile, &ingestedAt); err != nil {
				_ = aRows.Close()
				return roomarchive.BacklogStatus{}, fmt.Errorf("%w: scan acknowledged record: %v", roomarchive.ErrArchiveUnavailable, err)
			}
			status.Items = append(status.Items, roomarchive.BacklogItem{
				Key:              roomarchive.Key{Kind: roomarchive.Kind(kind), CanonicalKey: ck},
				State:            roomarchive.BacklogAcknowledged,
				OriginalFilename: origFile,
				ContentSHA256:    contentSHA,
				ObservedAtUTC:    ingestedAt,
				Sequence:         seq,
			})
		}
		if err := aRows.Err(); err != nil {
			_ = aRows.Close()
			return roomarchive.BacklogStatus{}, fmt.Errorf("%w: iterate acknowledged records: %v", roomarchive.ErrArchiveUnavailable, err)
		}
		_ = aRows.Close()
	}

	if int64(len(status.Items)) < status.ConflictedCount+status.AcknowledgedCount {
		status.Truncated = true
	}
	return status, nil
}

// RecordPrune idempotently appends a prune audit row into archive_prune_log.
func (s *Store) RecordPrune(ctx context.Context, proof roomarchive.PruneProof) error {
	if err := s.checkOpen(); err != nil {
		return err
	}
	if err := roomarchive.ValidatePruneProof(proof); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT OR IGNORE INTO archive_prune_log (record_seq, kind, canonical_key, content_sha256, pruned_path, pruned_file_sha256, verified_at_utc, pruned_at_utc) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		proof.Ack.Sequence, string(proof.Ack.Key.Kind), proof.Ack.Key.CanonicalKey, proof.Ack.ContentSHA256,
		proof.PrunedPath, proof.PrunedFileSHA256, proof.VerifiedAtUTC, proof.PrunedAtUTC,
	)
	if err != nil {
		return fmt.Errorf("%w: insert archive_prune_log: %v", roomarchive.ErrArchiveUnavailable, err)
	}
	return nil
}

// SealEpoch deterministically seals committed rows in (lastSealedSeq, upToSeq].
func (s *Store) SealEpoch(ctx context.Context, upToSeq int64) (roomarchive.Epoch, error) {
	if err := s.checkOpen(); err != nil {
		return roomarchive.Epoch{}, err
	}
	if upToSeq < 1 {
		return roomarchive.Epoch{}, fmt.Errorf("%w: upToSeq must be >= 1", roomarchive.ErrEpochInvalid)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return roomarchive.Epoch{}, fmt.Errorf("%w: begin seal epoch: %v", roomarchive.ErrArchiveUnavailable, err)
	}
	defer func() { _ = tx.Rollback() }()

	var lastSealed int64
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq_to), 0) FROM archive_epochs`).Scan(&lastSealed); err != nil {
		return roomarchive.Epoch{}, fmt.Errorf("%w: read last sealed epoch: %v", roomarchive.ErrArchiveUnavailable, err)
	}
	if upToSeq <= lastSealed {
		return roomarchive.Epoch{}, fmt.Errorf("%w: upToSeq %d <= last sealed seq %d", roomarchive.ErrEpochInvalid, upToSeq, lastSealed)
	}

	rows, err := tx.QueryContext(ctx, `SELECT seq, kind, canonical_key, content_sha256 FROM archive_records WHERE seq > ? AND seq <= ? ORDER BY seq ASC`, lastSealed, upToSeq)
	if err != nil {
		return roomarchive.Epoch{}, fmt.Errorf("%w: query epoch rows: %v", roomarchive.ErrArchiveUnavailable, err)
	}
	var epochRows []roomarchive.EpochRow
	for rows.Next() {
		var seq int64
		var kind, ck, sha string
		if err := rows.Scan(&seq, &kind, &ck, &sha); err != nil {
			_ = rows.Close()
			return roomarchive.Epoch{}, fmt.Errorf("%w: scan epoch row: %v", roomarchive.ErrArchiveUnavailable, err)
		}
		epochRows = append(epochRows, roomarchive.EpochRow{
			Seq:           seq,
			Kind:          roomarchive.Kind(kind),
			CanonicalKey:  ck,
			ContentSHA256: sha,
		})
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return roomarchive.Epoch{}, fmt.Errorf("%w: iterate epoch rows: %v", roomarchive.ErrArchiveUnavailable, err)
	}
	_ = rows.Close()

	if len(epochRows) == 0 {
		return roomarchive.Epoch{}, fmt.Errorf("%w: no records in (%d, %d]", roomarchive.ErrEpochInvalid, lastSealed, upToSeq)
	}
	rootSHA, err := roomarchive.ComputeEpochRoot(epochRows)
	if err != nil {
		return roomarchive.Epoch{}, err
	}
	seqFrom := epochRows[0].Seq
	seqTo := epochRows[len(epochRows)-1].Seq
	epoch := roomarchive.Epoch{
		EpochID:     roomarchive.FormatEpochID(seqFrom, seqTo, rootSHA),
		SeqFrom:     seqFrom,
		SeqTo:       seqTo,
		RecordCount: int64(len(epochRows)),
		RootSHA256:  rootSHA,
		SealedAtUTC: s.utcNow(),
		State:       roomarchive.EpochStateSealed,
	}

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO archive_epochs (epoch_id, seq_from, seq_to, record_count, root_sha256, sealed_at_utc, state, compacted_at_utc) VALUES (?, ?, ?, ?, ?, ?, ?, '')`,
		epoch.EpochID, epoch.SeqFrom, epoch.SeqTo, epoch.RecordCount, epoch.RootSHA256, epoch.SealedAtUTC, epoch.State,
	); err != nil {
		return roomarchive.Epoch{}, fmt.Errorf("%w: insert archive_epochs: %v", roomarchive.ErrArchiveUnavailable, err)
	}
	if err := tx.Commit(); err != nil {
		return roomarchive.Epoch{}, fmt.Errorf("%w: commit seal epoch: %v", roomarchive.ErrArchiveUnavailable, err)
	}
	return epoch, nil
}

// ReadSealedEpoch returns the sealed Epoch metadata and every committed local
// row in [epoch.SeqFrom, epoch.SeqTo] after recomputing local payload digests
// and proving exact RootSHA256 commitment equality.
func (s *Store) ReadSealedEpoch(ctx context.Context, epochID string) (roomarchive.Epoch, []roomarchive.EpochRow, error) {
	if err := s.checkOpen(); err != nil {
		return roomarchive.Epoch{}, nil, err
	}
	if epochID == "" {
		return roomarchive.Epoch{}, nil, fmt.Errorf("%w: empty epoch_id", roomarchive.ErrEpochInvalid)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return roomarchive.Epoch{}, nil, fmt.Errorf("%w: begin read sealed epoch: %v", roomarchive.ErrArchiveUnavailable, err)
	}
	defer func() { _ = tx.Rollback() }()

	epoch, err := readEpochTx(ctx, tx, epochID)
	if errors.Is(err, sql.ErrNoRows) {
		return roomarchive.Epoch{}, nil, fmt.Errorf("%w: unknown epoch %s", roomarchive.ErrEpochInvalid, epochID)
	}
	if err != nil {
		return roomarchive.Epoch{}, nil, fmt.Errorf("%w: query archive_epochs: %v", roomarchive.ErrArchiveUnavailable, err)
	}
	if epoch.State != roomarchive.EpochStateSealed {
		return roomarchive.Epoch{}, nil, fmt.Errorf("%w: epoch %s is %s, not sealed", roomarchive.ErrEpochInvalid, epochID, epoch.State)
	}

	rows, err := tx.QueryContext(ctx, `SELECT seq, kind, canonical_key, content_sha256, payload_json FROM archive_records WHERE seq >= ? AND seq <= ? ORDER BY seq ASC`, epoch.SeqFrom, epoch.SeqTo)
	if err != nil {
		return roomarchive.Epoch{}, nil, fmt.Errorf("%w: query local epoch rows: %v", roomarchive.ErrArchiveUnavailable, err)
	}
	var epochRows []roomarchive.EpochRow
	for rows.Next() {
		var seq int64
		var kind, ck, sha, payloadJSON string
		if err := rows.Scan(&seq, &kind, &ck, &sha, &payloadJSON); err != nil {
			_ = rows.Close()
			return roomarchive.Epoch{}, nil, fmt.Errorf("%w: scan local epoch row: %v", roomarchive.ErrArchiveUnavailable, err)
		}
		if state.Digest([]byte(payloadJSON)) != sha {
			_ = rows.Close()
			return roomarchive.Epoch{}, nil, roomarchive.ErrArchiveCorrupt
		}
		epochRows = append(epochRows, roomarchive.EpochRow{
			Seq:           seq,
			Kind:          roomarchive.Kind(kind),
			CanonicalKey:  ck,
			ContentSHA256: sha,
		})
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return roomarchive.Epoch{}, nil, fmt.Errorf("%w: iterate local epoch rows: %v", roomarchive.ErrArchiveUnavailable, err)
	}
	_ = rows.Close()

	if int64(len(epochRows)) != epoch.RecordCount {
		return roomarchive.Epoch{}, nil, fmt.Errorf("%w: local row count %d differs from epoch record_count %d", roomarchive.ErrArchiveCorrupt, len(epochRows), epoch.RecordCount)
	}
	rootSHA, err := roomarchive.ComputeEpochRoot(epochRows)
	if err != nil {
		return roomarchive.Epoch{}, nil, err
	}
	if rootSHA != epoch.RootSHA256 || epochRows[0].Seq != epoch.SeqFrom || epochRows[len(epochRows)-1].Seq != epoch.SeqTo {
		return roomarchive.Epoch{}, nil, fmt.Errorf("%w: local epoch rows do not match sealed commitment", roomarchive.ErrArchiveCorrupt)
	}
	return epoch, epochRows, nil
}

// RecordRemoteReceipt durably and idempotently persists the RemoteReceipt
// carried by a live source-minted VerifiedRemoteProof for a sealed Epoch.
// Zero/forged/unverified proofs fail closed with ErrRemoteReceiptRequired;
// unknown epochs fail with ErrEpochInvalid; conflicting receipts fail with *ConflictError.
func (s *Store) RecordRemoteReceipt(ctx context.Context, proof roomarchive.VerifiedRemoteProof) error {
	if err := s.checkOpen(); err != nil {
		return err
	}
	if !proof.Valid() {
		return fmt.Errorf("%w: valid source-minted VerifiedRemoteProof required", roomarchive.ErrRemoteReceiptRequired)
	}
	receipt := proof.Receipt()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("%w: begin remote receipt tx: %v", roomarchive.ErrArchiveUnavailable, err)
	}
	defer func() { _ = tx.Rollback() }()

	epoch, err := readEpochTx(ctx, tx, receipt.EpochID)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: unknown epoch %s", roomarchive.ErrEpochInvalid, receipt.EpochID)
	}
	if err != nil {
		return fmt.Errorf("%w: query archive_epochs: %v", roomarchive.ErrArchiveUnavailable, err)
	}
	if err := proof.ValidateForEpoch(epoch); err != nil {
		return err
	}

	existing, err := readReceiptTx(ctx, tx, receipt.EpochID)
	if err == nil {
		if existing == receipt {
			return nil
		}
		return &roomarchive.ConflictError{
			Key:            roomarchive.Key{Kind: roomarchive.KindRoomEvent, CanonicalKey: "remote_receipt:" + receipt.EpochID},
			ExistingSHA256: existing.ReceiptSHA256,
			IncomingSHA256: receipt.ReceiptSHA256,
		}
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: query archive_remote_receipts: %v", roomarchive.ErrArchiveUnavailable, err)
	}

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO archive_remote_receipts (epoch_id, seq_from, seq_to, record_count, root_sha256, remote_endpoint, remote_commit_ref, receipt_sha256, verified_at_utc) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		receipt.EpochID, receipt.SeqFrom, receipt.SeqTo, receipt.RecordCount, receipt.RootSHA256,
		receipt.RemoteEndpoint, receipt.RemoteCommitRef, receipt.ReceiptSHA256, receipt.VerifiedAtUTC,
	); err != nil {
		return fmt.Errorf("%w: insert archive_remote_receipts: %v", roomarchive.ErrArchiveUnavailable, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("%w: commit remote receipt: %v", roomarchive.ErrArchiveUnavailable, err)
	}
	return nil
}

// VerifyRemoteReceipt performs a fresh read of archive_epochs and
// archive_remote_receipts and proves exact commitment and self-digest equality.
// Persisted metadata alone NEVER authorizes local epoch compaction; callers
// must additionally pass a live VerifiedRemoteProof to CompactSealedEpoch.
func (s *Store) VerifyRemoteReceipt(ctx context.Context, epochID string) (roomarchive.Epoch, roomarchive.RemoteReceipt, error) {
	if err := s.checkOpen(); err != nil {
		return roomarchive.Epoch{}, roomarchive.RemoteReceipt{}, err
	}
	if epochID == "" {
		return roomarchive.Epoch{}, roomarchive.RemoteReceipt{}, roomarchive.ErrRemoteReceiptRequired
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return roomarchive.Epoch{}, roomarchive.RemoteReceipt{}, fmt.Errorf("%w: begin verify receipt tx: %v", roomarchive.ErrArchiveUnavailable, err)
	}
	defer func() { _ = tx.Rollback() }()
	return verifyRemoteReceiptTx(ctx, tx, epochID)
}

// CompactSealedEpoch removes old immutable local payload rows for epochID ONLY
// when strictLocalCap is true, proof is a live source-minted VerifiedRemoteProof
// bound to epochID, AND a persisted RemoteReceipt in archive_remote_receipts
// matches both the sealed epoch and proof. Otherwise it FAILS CLOSED with
// ErrRemoteReceiptRequired and deletes ZERO rows.
func (s *Store) CompactSealedEpoch(ctx context.Context, epochID string, proof roomarchive.VerifiedRemoteProof, strictLocalCap bool) error {
	if err := s.checkOpen(); err != nil {
		return err
	}
	if !strictLocalCap {
		return fmt.Errorf("%w: strictLocalCap is false", roomarchive.ErrRemoteReceiptRequired)
	}
	if !proof.Valid() {
		return fmt.Errorf("%w: valid source-minted VerifiedRemoteProof required", roomarchive.ErrRemoteReceiptRequired)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("%w: begin compact epoch tx: %v", roomarchive.ErrArchiveUnavailable, err)
	}
	defer func() { _ = tx.Rollback() }()

	epoch, persistedReceipt, err := verifyRemoteReceiptTx(ctx, tx, epochID)
	if err != nil {
		return err
	}
	if err := proof.ValidateForEpoch(epoch); err != nil {
		return err
	}
	if err := proof.MatchesPersistedReceipt(persistedReceipt); err != nil {
		return err
	}
	if epoch.State == roomarchive.EpochStateCompacted {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM archive_records WHERE seq >= ? AND seq <= ?`, epoch.SeqFrom, epoch.SeqTo); err != nil {
		return fmt.Errorf("%w: delete compacted epoch rows: %v", roomarchive.ErrArchiveUnavailable, err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE archive_epochs SET state = 'compacted', compacted_at_utc = ? WHERE epoch_id = ?`, s.utcNow(), epoch.EpochID); err != nil {
		return fmt.Errorf("%w: update compacted epoch state: %v", roomarchive.ErrArchiveUnavailable, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("%w: commit compact epoch: %v", roomarchive.ErrArchiveUnavailable, err)
	}
	return nil
}

// VerifyEpochRemote reads the sealed local epoch and all local rows, verifies
// independent remote durability acceptance and defense-in-depth per-record
// read-back against a distinct DurableRemoteCustodySink, and mints a
// package-sealed VerifiedRemoteProof on success.
func (s *Store) VerifyEpochRemote(ctx context.Context, epoch roomarchive.Epoch, remote roomarchive.Store) (roomarchive.VerifiedRemoteProof, error) {
	if err := s.checkOpen(); err != nil {
		return roomarchive.VerifiedRemoteProof{}, err
	}
	proof, err := roomarchive.VerifyEpochRemote(ctx, s, remote, epoch.EpochID)
	if err != nil {
		return roomarchive.VerifiedRemoteProof{}, err
	}
	if err := proof.ValidateForEpoch(epoch); err != nil {
		return roomarchive.VerifiedRemoteProof{}, err
	}
	return proof, nil
}

// Close closes the store (and underlying *sql.DB if owned).
func (s *Store) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	owned := s.ownedDB
	db := s.db
	s.mu.Unlock()
	if owned && db != nil {
		return db.Close()
	}
	return nil
}

func readEpochTx(ctx context.Context, tx *sql.Tx, epochID string) (roomarchive.Epoch, error) {
	var ep roomarchive.Epoch
	err := tx.QueryRowContext(ctx,
		`SELECT epoch_id, seq_from, seq_to, record_count, root_sha256, sealed_at_utc, state, compacted_at_utc FROM archive_epochs WHERE epoch_id = ?`,
		epochID,
	).Scan(&ep.EpochID, &ep.SeqFrom, &ep.SeqTo, &ep.RecordCount, &ep.RootSHA256, &ep.SealedAtUTC, &ep.State, &ep.CompactedAtUTC)
	return ep, err
}

func readReceiptTx(ctx context.Context, tx *sql.Tx, epochID string) (roomarchive.RemoteReceipt, error) {
	var rr roomarchive.RemoteReceipt
	err := tx.QueryRowContext(ctx,
		`SELECT epoch_id, seq_from, seq_to, record_count, root_sha256, remote_endpoint, remote_commit_ref, receipt_sha256, verified_at_utc FROM archive_remote_receipts WHERE epoch_id = ?`,
		epochID,
	).Scan(&rr.EpochID, &rr.SeqFrom, &rr.SeqTo, &rr.RecordCount, &rr.RootSHA256, &rr.RemoteEndpoint, &rr.RemoteCommitRef, &rr.ReceiptSHA256, &rr.VerifiedAtUTC)
	return rr, err
}

func verifyRemoteReceiptTx(ctx context.Context, tx *sql.Tx, epochID string) (roomarchive.Epoch, roomarchive.RemoteReceipt, error) {
	ep, err := readEpochTx(ctx, tx, epochID)
	if errors.Is(err, sql.ErrNoRows) {
		return roomarchive.Epoch{}, roomarchive.RemoteReceipt{}, fmt.Errorf("%w: unknown epoch %s", roomarchive.ErrRemoteReceiptRequired, epochID)
	}
	if err != nil {
		return roomarchive.Epoch{}, roomarchive.RemoteReceipt{}, fmt.Errorf("%w: read epoch: %v", roomarchive.ErrArchiveUnavailable, err)
	}
	rr, err := readReceiptTx(ctx, tx, epochID)
	if errors.Is(err, sql.ErrNoRows) {
		return roomarchive.Epoch{}, roomarchive.RemoteReceipt{}, fmt.Errorf("%w: missing remote receipt for %s", roomarchive.ErrRemoteReceiptRequired, epochID)
	}
	if err != nil {
		return roomarchive.Epoch{}, roomarchive.RemoteReceipt{}, fmt.Errorf("%w: read remote receipt: %v", roomarchive.ErrArchiveUnavailable, err)
	}
	if err := roomarchive.ValidateRemoteReceipt(rr); err != nil {
		return roomarchive.Epoch{}, roomarchive.RemoteReceipt{}, fmt.Errorf("%w: %v", roomarchive.ErrRemoteReceiptRequired, err)
	}
	if ep.EpochID != rr.EpochID ||
		ep.SeqFrom != rr.SeqFrom ||
		ep.SeqTo != rr.SeqTo ||
		ep.RecordCount != rr.RecordCount ||
		ep.RootSHA256 != rr.RootSHA256 {
		return roomarchive.Epoch{}, roomarchive.RemoteReceipt{}, fmt.Errorf("%w: epoch/receipt commitment mismatch", roomarchive.ErrRemoteReceiptRequired)
	}
	return ep, rr, nil
}
