package zshcompat

import (
	"bytes"
	"context"
	"errors"
	"strconv"

	"github.com/prismyard/kukunochi/internal/helpers"
)

const textLengthScript = "emulate -L zsh\nvalue=$1\nprint -r -- ${#value}"

var ErrTextLength = errors.New("zsh text-length observation failed")

// TextLength observes zsh's locale-sensitive character count through one fixed
// primitive. The value is an argv word, never shell source or an executed check.
func TextLength(ctx context.Context, cwd, value string, environment []string) (int, error) {
	result := helpers.RunProcess(ctx, helpers.ProcessSpec{
		Path: "/usr/bin/zsh", Args: []string{"-fc", textLengthScript, "zsh", value},
		Dir: cwd, Env: append([]string(nil), environment...), OutputLimit: 32,
	})
	if result.Err != nil || result.Exit != 0 || ctx.Err() != nil || len(result.Stderr) != 0 ||
		len(result.Stdout) < 2 || result.Stdout[len(result.Stdout)-1] != '\n' {
		return 0, ErrTextLength
	}
	raw := result.Stdout[:len(result.Stdout)-1]
	if bytes.IndexFunc(raw, func(r rune) bool { return r < '0' || r > '9' }) >= 0 || len(raw) > 1 && raw[0] == '0' {
		return 0, ErrTextLength
	}
	length, err := strconv.Atoi(string(raw))
	if err != nil || length > len(value) {
		return 0, ErrTextLength
	}
	return length, nil
}
