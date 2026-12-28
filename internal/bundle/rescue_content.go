package bundle

import (
	"context"
	"path"
	"strings"
)

// RescueContentAllowed applies the publisher's path and content checks before
// admitting a captured regular file to a fresh workspace. Diagnostics from the
// scanner include private paths and must not cross the rescue boundary.
func RescueContentAllowed(ctx context.Context, name string, executable bool, data []byte) bool {
	if ctx == nil || ctx.Err() != nil || !safePath(name) || DeniedPath(name) || strings.Contains(name, "\\") {
		return false
	}
	if base := path.Base(name); strings.EqualFold(base, ".git") || strings.EqualFold(base, ".jj") {
		return false
	}
	mode := "100644"
	if executable {
		mode = "100755"
	}
	n, err := validateContentBytes(ctx, Entry{Path: name, Mode: mode}, data)
	return err == nil && n == int64(len(data)) && ctx.Err() == nil
}
