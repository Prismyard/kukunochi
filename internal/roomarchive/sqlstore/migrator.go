package sqlstore

import (
	"context"

	"github.com/prismyard/kukunochi/internal/roomarchive"
)

func NewMigrator(store *Store, cfg roomarchive.MigrateConfig) *roomarchive.Reconciler {
	return roomarchive.NewReconciler(store, cfg)
}

func MigrateFilesystem(ctx context.Context, store *Store, cfg roomarchive.MigrateConfig) (roomarchive.MigrateReport, error) {
	return NewMigrator(store, cfg).Run(ctx)
}

