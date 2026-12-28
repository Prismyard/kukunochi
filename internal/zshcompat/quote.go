package zshcompat

import (
	"bytes"
	"context"
	"errors"

	"github.com/prismyard/kukunochi/internal/helpers"
)

const quoteWordScript = "emulate -L zsh\nvalue=$1\nprint -r -- ${(q-)value}"

var ErrQuoteWord = errors.New("zsh legacy word-quote observation failed")

// QuoteWord observes G's locale-sensitive ${(q-)value}, not shell_paste_word.
// The operand remains argv data and can never become shell source.
func QuoteWord(ctx context.Context, cwd, value string, environment []string) (string, error) {

	if len(value) > 4*4096 || bytes.IndexAny([]byte(value), "\x00\r\n") >= 0 {
		return "", ErrQuoteWord
	}
	result := helpers.RunProcess(ctx, helpers.ProcessSpec{Path: "/usr/bin/zsh", Args: []string{"-fc", quoteWordScript, "zsh", value}, Dir: cwd, Env: append([]string(nil), environment...), OutputLimit: 128 << 10})
	if result.Err != nil || result.Exit != 0 || ctx.Err() != nil || len(result.Stderr) != 0 || len(result.Stdout) < 1 || result.Stdout[len(result.Stdout)-1] != '\n' {
		return "", ErrQuoteWord
	}
	raw := result.Stdout[:len(result.Stdout)-1]
	if bytes.IndexAny(raw, "\x00\r\n") >= 0 {
		return "", ErrQuoteWord
	}
	return string(raw), nil
}
