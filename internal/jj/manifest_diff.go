package jj

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/prismyard/kukunochi/internal/helpers"
)

// ManifestDiffTemplate is G's diff_jsonl_with_sources template. Callers may
// consume its rows but cannot select a different template through this API.
const ManifestDiffTemplate = `"{\"status\":" ++ json(status) ++ ",\"path\":" ++ json(path) ++ ",\"source\":" ++ json(source.path()) ++ ",\"target_type\":" ++ json(try(target.file_type(), "absent")) ++ "}\n"`

// ManifestDiffTo streams the one closed manifest diff at a pinned operation.
// The caller owns parsing and must publish nothing until this read and all
// semantic checks succeed. Only stderr is byte-bounded; stdout has no total
// cutoff here. This is not a general query or an execution-selection surface.
func (r Reader) ManifestDiffTo(ctx context.Context, root, operation, from, to string, dst io.Writer) error {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || strings.IndexByte(root, 0) >= 0 || !scopeHex(operation, 128) || !scopeHex(from, 40) || !scopeHex(to, 40) || dst == nil {
		return &QueryFailure{Err: errors.New("manifest diff requires an absolute clean repository, exact operation/commit IDs and a destination")}
	}
	argv := []string{
		"-R", root, "--at-operation", operation, "--ignore-working-copy",
		"diff", "--from", "commit_id(" + from + ")", "--to", "commit_id(" + to + ")", "-T", ManifestDiffTemplate,
	}
	result := helpers.RunProcessTo(ctx, helpers.ProcessSpec{
		Path: r.Executable, Args: argv, Dir: r.Dir,
		Env: append([]string(nil), r.Env...),
	}, dst)
	failure := errors.Join(result.Err, ctx.Err())
	if failure == nil && result.Exit == 0 && len(result.Stderr) == 0 {
		return nil
	}
	if failure == nil {
		if result.Exit != 0 {
			failure = fmt.Errorf("manifest diff exited with status %d", result.Exit)
		} else {
			failure = errors.New("manifest diff emitted stderr")
		}
	}
	return &QueryFailure{Stderr: append([]byte(nil), result.Stderr...), Exit: result.Exit, Err: failure}
}
