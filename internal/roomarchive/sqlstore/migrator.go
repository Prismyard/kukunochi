package sqlstore

import (
	"context"

	"github.com/prismyard/kukunochi/internal/roomarchive"
)

// NewMigrator constructs an idempotent filesystem reconciler/migrator bound to
// store. Pruning is only licensed when store.Durable() == true (local SQLite)
// and every migrated record passes a fresh Store.Verify(ctx, ack) read-back.
func NewMigrator(store *Store, cfg roomarchive.MigrateConfig) *roomarchive.Reconciler {
	return roomarchive.NewReconciler(store, cfg)
}

// MigrateFilesystem executes one idempotent scan -> Ingest -> Verify ->
// optional reader-aware prune pass over historical card, graveyard, and
// bookmark directories.
func MigrateFilesystem(ctx context.Context, store *Store, cfg roomarchive.MigrateConfig) (roomarchive.MigrateReport, error) {
	return NewMigrator(store, cfg).Run(ctx)
}
