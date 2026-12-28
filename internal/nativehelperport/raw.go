package nativehelperport

import (
	"context"
	"path/filepath"

	"github.com/prismyard/kukunochi/internal/rawtree"
)

// RawTree uses the already-native raw-object comparator. Serial work preserves
// the legacy traversal/error order. The caller must supply an explicit env.
// Sparse materialization is an extension of the Go guard, not the frozen helper.
func RawTree(ctx context.Context, options rawtree.Options) (rawtree.Result, error) {
	options.Workers = 1
	if options.Environment == nil {
		options.Environment = []string{}
	}
	result, err := rawtree.Check(ctx, options)
	if err != nil {
		return result, err
	}
	return result, nil
}

// DefaultTreeMatched is the in-process replacement for physpath's Python
// invocation. Every refusal is the audit's MISMATCH observation.
func DefaultTreeMatched(ctx context.Context, repository, commit, home, executionPath string) bool {
	_, err := RawTree(ctx, rawtree.Options{GitDir: filepath.Join(repository, ".git"), Commit: commit, Workspace: repository, ExcludeRoots: []string{".jj", ".git"}, AllowTrackedIgnoreExtras: true, Environment: []string{"PATH=" + executionPath, "LC_ALL=C", "HOME=" + home, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_NO_REPLACE_OBJECTS=1", "GIT_OPTIONAL_LOCKS=0"}})
	return err == nil
}
