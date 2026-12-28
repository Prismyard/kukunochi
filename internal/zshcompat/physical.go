// Package zshcompat isolates compatibility operations whose retained oracle
// semantics are defined by zsh rather than filepath's lexical rules.
package zshcompat

import (
	"context"
	"errors"

	"github.com/prismyard/kukunochi/internal/helpers"
)

const physicalScript = `print -r -- ${1:P}`

var ErrPhysicalPath = errors.New("zsh physical-path expansion failed")

// Physical resolves one path with the same ${value:P} primitive used by G.
// In particular it preserves zsh's behavior for an empty value, symlink/..
// pairs, and nonexistent dotted suffixes; filepath.Clean is not substituted.
func Physical(ctx context.Context, cwd, value string, env []string) (string, error) {
	result := helpers.RunProcess(ctx, helpers.ProcessSpec{
		Path: "/usr/bin/zsh",
		Args: []string{"-fc", physicalScript, "zsh", value},
		Dir:  cwd,
		Env:  env,
	})
	if result.Err != nil || result.Exit != 0 || len(result.Stderr) != 0 ||
		len(result.Stdout) == 0 || result.Stdout[len(result.Stdout)-1] != '\n' {
		return "", ErrPhysicalPath
	}
	return string(result.Stdout[:len(result.Stdout)-1]), nil
}
