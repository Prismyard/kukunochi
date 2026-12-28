// Package sqlstore implements roomarchive.Store, roomarchive.EpochStore, and
// backup/restore over plain database/sql using portable SQLite 3.x / libsql
// DDL restricted strictly to INTEGER, TEXT, and BLOB column types.
package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/prismyard/kukunochi/internal/state"
)

// Migration defines one immutable, versioned DDL step.
type Migration struct {
	Version     int64
	Description string
	Statements  []string
	DDLSHA256   string
}

const createMigrationsTableSQL = `CREATE TABLE IF NOT EXISTS archive_schema_migrations (
    version        INTEGER PRIMARY KEY,
    applied_at_utc TEXT    NOT NULL,
    description    TEXT    NOT NULL,
    ddl_sha256     TEXT    NOT NULL CHECK (length(ddl_sha256) = 64)
)`

var migrationV1Statements = []string{
	`CREATE TABLE IF NOT EXISTS archive_records (
    seq                  INTEGER PRIMARY KEY AUTOINCREMENT,
    kind                 TEXT    NOT NULL CHECK (kind IN (
                             'retired_card',
                             'graveyard_headstone',
                             'landed_train_bookmark',
                             'buried_bookmark',
                             'room_event'
                         )),
    canonical_key        TEXT    NOT NULL CHECK (length(canonical_key) BETWEEN 1 AND 256),
    content_sha256       TEXT    NOT NULL CHECK (length(content_sha256) = 64),
    source_schema        TEXT    NOT NULL CHECK (length(source_schema) BETWEEN 1 AND 128),
    workspace_name       TEXT    NOT NULL DEFAULT '',
    repository_id        TEXT    NOT NULL DEFAULT '',
    node_name            TEXT    NOT NULL DEFAULT '',
    event_id             TEXT    NOT NULL DEFAULT '',
    landing_tx_id        TEXT    NOT NULL DEFAULT '',
    candidate_commit     TEXT    NOT NULL DEFAULT '',
    working_copy_commit  TEXT    NOT NULL DEFAULT '',
    tree_id              TEXT    NOT NULL DEFAULT '',
    bookmark_name        TEXT    NOT NULL DEFAULT '',
    card_sha256          TEXT    NOT NULL DEFAULT '',
    grave_entry_id       TEXT    NOT NULL DEFAULT '',
    original_filename    TEXT    NOT NULL DEFAULT '',
    original_file_sha256 TEXT    NOT NULL DEFAULT '',
    occurred_at_utc      TEXT    NOT NULL,
    ingested_at_utc      TEXT    NOT NULL,
    payload_json         TEXT    NOT NULL,

    UNIQUE (kind, canonical_key)
)`,
	`CREATE INDEX IF NOT EXISTS idx_archive_records_workspace
    ON archive_records (workspace_name, kind, occurred_at_utc)`,
	`CREATE INDEX IF NOT EXISTS idx_archive_records_landing
    ON archive_records (landing_tx_id)
    WHERE landing_tx_id <> ''`,
	`CREATE INDEX IF NOT EXISTS idx_archive_records_bookmark
    ON archive_records (bookmark_name)
    WHERE bookmark_name <> ''`,
	`CREATE INDEX IF NOT EXISTS idx_archive_records_grave
    ON archive_records (grave_entry_id)
    WHERE grave_entry_id <> ''`,
	`CREATE INDEX IF NOT EXISTS idx_archive_records_kind_seq
    ON archive_records (kind, seq)`,
	`CREATE TABLE IF NOT EXISTS archive_conflicts (
    conflict_id       INTEGER PRIMARY KEY AUTOINCREMENT,
    kind              TEXT    NOT NULL,
    canonical_key     TEXT    NOT NULL,
    existing_sha256   TEXT    NOT NULL CHECK (length(existing_sha256) = 64),
    incoming_sha256   TEXT    NOT NULL CHECK (length(incoming_sha256) = 64),
    incoming_filename TEXT    NOT NULL DEFAULT '',
    detected_at_utc   TEXT    NOT NULL,
    resolved          INTEGER NOT NULL DEFAULT 0 CHECK (resolved IN (0, 1)),

    UNIQUE (kind, canonical_key, existing_sha256, incoming_sha256)
)`,
	`CREATE INDEX IF NOT EXISTS idx_archive_conflicts_open
    ON archive_conflicts (resolved, conflict_id)`,
	`CREATE TABLE IF NOT EXISTS archive_prune_log (
    prune_id           INTEGER PRIMARY KEY AUTOINCREMENT,
    record_seq         INTEGER NOT NULL,
    kind               TEXT    NOT NULL,
    canonical_key      TEXT    NOT NULL,
    content_sha256     TEXT    NOT NULL CHECK (length(content_sha256) = 64),
    pruned_path        TEXT    NOT NULL,
    pruned_file_sha256 TEXT    NOT NULL CHECK (length(pruned_file_sha256) = 64),
    verified_at_utc    TEXT    NOT NULL,
    pruned_at_utc      TEXT    NOT NULL,

    UNIQUE (kind, canonical_key, pruned_path, pruned_file_sha256)
)`,
	`CREATE INDEX IF NOT EXISTS idx_archive_prune_log_record
    ON archive_prune_log (record_seq)`,
	`CREATE TABLE IF NOT EXISTS archive_epochs (
    epoch_id         TEXT    PRIMARY KEY,
    seq_from         INTEGER NOT NULL CHECK (seq_from >= 1),
    seq_to           INTEGER NOT NULL CHECK (seq_to >= seq_from),
    record_count     INTEGER NOT NULL CHECK (record_count >= 1),
    root_sha256      TEXT    NOT NULL CHECK (length(root_sha256) = 64),
    sealed_at_utc    TEXT    NOT NULL,
    state            TEXT    NOT NULL CHECK (state IN ('sealed', 'compacted')),
    compacted_at_utc TEXT    NOT NULL DEFAULT '',

    UNIQUE (seq_from, seq_to)
)`,
	`CREATE INDEX IF NOT EXISTS idx_archive_epochs_state
    ON archive_epochs (state, seq_from)`,
	`CREATE TABLE IF NOT EXISTS archive_remote_receipts (
    epoch_id          TEXT    PRIMARY KEY,
    seq_from          INTEGER NOT NULL CHECK (seq_from >= 1),
    seq_to            INTEGER NOT NULL CHECK (seq_to >= seq_from),
    record_count      INTEGER NOT NULL CHECK (record_count >= 1),
    root_sha256       TEXT    NOT NULL CHECK (length(root_sha256) = 64),
    remote_endpoint   TEXT    NOT NULL,
    remote_commit_ref TEXT    NOT NULL,
    receipt_sha256    TEXT    NOT NULL CHECK (length(receipt_sha256) = 64),
    verified_at_utc   TEXT    NOT NULL
)`,
}

// SchemaMigrations returns the ordered list of compiled archive schema migrations.
func SchemaMigrations() []Migration {
	stmts := append([]string(nil), migrationV1Statements...)
	return []Migration{
		{
			Version:     1,
			Description: "core immutable room archive schema v1",
			Statements:  stmts,
			DDLSHA256:   state.Digest([]byte(strings.Join(stmts, "\n;\n"))),
		},
	}
}

// Migrate idempotently applies all compiled schema migrations to db.
// It fails closed if the database contains an unknown newer migration version
// or if an applied migration's recorded ddl_sha256 differs from this binary's DDL.
func Migrate(ctx context.Context, db *sql.DB, now func() time.Time) error {
	if db == nil {
		return errors.New("sqlstore: nil database handle")
	}
	if now == nil {
		now = time.Now
	}
	if _, err := db.ExecContext(ctx, createMigrationsTableSQL); err != nil {
		return fmt.Errorf("sqlstore: ensure archive_schema_migrations: %w", err)
	}

	applied, err := loadAppliedMigrations(ctx, db)
	if err != nil {
		return err
	}

	migrations := SchemaMigrations()
	var maxVersion int64
	for _, m := range migrations {
		if m.Version > maxVersion {
			maxVersion = m.Version
		}
	}
	for version := range applied {
		if version > maxVersion {
			return fmt.Errorf("sqlstore: database schema version %d is newer than supported version %d", version, maxVersion)
		}
	}

	for _, m := range migrations {
		if storedSHA, ok := applied[m.Version]; ok {
			if storedSHA != m.DDLSHA256 {
				return fmt.Errorf("sqlstore: schema migration v%d ddl_sha256 drift (stored=%s want=%s)", m.Version, storedSHA, m.DDLSHA256)
			}
			continue
		}
		if err := applyMigration(ctx, db, m, now().UTC().Format(time.RFC3339Nano)); err != nil {
			return err
		}
	}
	return nil
}

func loadAppliedMigrations(ctx context.Context, db *sql.DB) (map[int64]string, error) {
	rows, err := db.QueryContext(ctx, `SELECT version, ddl_sha256 FROM archive_schema_migrations ORDER BY version ASC`)
	if err != nil {
		return nil, fmt.Errorf("sqlstore: query archive_schema_migrations: %w", err)
	}
	defer rows.Close()

	applied := make(map[int64]string)
	for rows.Next() {
		var version int64
		var ddlSHA string
		if err := rows.Scan(&version, &ddlSHA); err != nil {
			return nil, fmt.Errorf("sqlstore: scan archive_schema_migrations: %w", err)
		}
		applied[version] = ddlSHA
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlstore: iterate archive_schema_migrations: %w", err)
	}
	return applied, nil
}

func applyMigration(ctx context.Context, db *sql.DB, m Migration, appliedAt string) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("sqlstore: begin migration v%d: %w", m.Version, err)
	}
	defer func() { _ = tx.Rollback() }()

	for i, stmt := range m.Statements {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("sqlstore: migration v%d statement %d: %w", m.Version, i+1, err)
		}
	}
	if _, err := tx.ExecContext(
		ctx,
		`INSERT INTO archive_schema_migrations (version, applied_at_utc, description, ddl_sha256) VALUES (?, ?, ?, ?)`,
		m.Version, appliedAt, m.Description, m.DDLSHA256,
	); err != nil {
		return fmt.Errorf("sqlstore: record migration v%d: %w", m.Version, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("sqlstore: commit migration v%d: %w", m.Version, err)
	}
	return nil
}
