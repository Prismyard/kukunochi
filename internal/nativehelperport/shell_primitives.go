package nativehelperport

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/sysport"
	"github.com/prismyard/kukunochi/internal/zshcompat"
)

func shellDirectory(cwd string) (string, bool) {
	if !filepath.IsAbs(cwd) {
		base, err := os.Getwd()
		if err != nil {
			return "", false
		}
		if cwd == "" {
			cwd = base
		} else {
			cwd = strings.TrimRight(base, "/") + "/" + cwd
		}
	}
	info, err := os.Stat(cwd)
	if err != nil || !info.IsDir() {
		return "", false
	}

	if sysport.Faccessat(-100, cwd, 1, 0x200) != nil {
		return "", false
	}
	return cwd, true
}

// TextLength supports the guard's C and UTF-8 locale profiles. Unproven locale
// encodings and invalid UTF-8 in a multibyte locale refuse, without spawning zsh.
func TextLength(ctx context.Context, cwd, value string, environment []string) (int, error) {
	if ctx.Err() != nil || strings.ContainsRune(value, 0) {
		return 0, zshcompat.ErrTextLength
	}
	if _, ok := shellDirectory(cwd); !ok {
		return 0, zshcompat.ErrTextLength
	}
	c := ConfigSource{Environment: environment}
	locale, _ := c.env("LC_ALL")
	if locale == "" {
		locale, _ = c.env("LC_CTYPE")
	}
	if locale == "" {
		locale, _ = c.env("LANG")
	}
	switch locale {
	case "", "C", "POSIX":
		return len(value), nil
	case "C.utf8", "C.UTF-8":
		if !utf8.ValidString(value) {
			return 0, zshcompat.ErrTextLength
		}
		return utf8.RuneCountInString(value), nil
	}
	return 0, zshcompat.ErrTextLength
}

// QuoteWord implements the printable-ASCII ${(q-)...} subset. Locale-sensitive
// control and non-ASCII spellings are deliberately held for later differential
// refinement. Refusal is safer than emitting a different legacy fix-line byte.
func QuoteWord(ctx context.Context, cwd, value string, environment []string) (string, error) {
	if ctx.Err() != nil || len(value) > 16384 {
		return "", zshcompat.ErrQuoteWord
	}
	if _, ok := shellDirectory(cwd); !ok {
		return "", zshcompat.ErrQuoteWord
	}
	for _, b := range []byte(value) {
		if b < 32 || b > 126 {
			return "", zshcompat.ErrQuoteWord
		}
	}
	if value == "" {
		return "''", nil
	}
	segments := strings.Split(value, "'")
	for i, s := range segments {
		if strings.ContainsAny(s, " \t\\\"$`;&|<>()[]{}*?^#") || (i == 0 && strings.HasPrefix(s, "~")) || (i == 0 && strings.HasPrefix(s, "=")) {
			segments[i] = "'" + s + "'"
		}
	}
	return strings.Join(segments, `\'`), nil
}

// Physical resolves existing paths and preserves an unresolved suffix verbatim
// (including ..), as ${value:P} does. Over-PATH_MAX inputs, loops, inaccessible
// prefixes and dangling symlinks are held until their exact fallback is proven.
func Physical(ctx context.Context, cwd, value string) (string, error) {
	if ctx.Err() != nil || strings.ContainsRune(value, 0) {
		return "", zshcompat.ErrPhysicalPath
	}
	// The old child process must chdir even when its operand is absolute.
	var ok bool
	cwd, ok = shellDirectory(cwd)
	if !ok {
		return "", zshcompat.ErrPhysicalPath
	}
	if value == "" {
		value = cwd
	} else if !filepath.IsAbs(value) {
		value = strings.TrimRight(cwd, "/") + "/" + value
	}
	if len(value) >= 4096 {
		return "", zshcompat.ErrPhysicalPath
	}
	return physical(value, 0)
}
func physical(path string, depth int) (string, error) {
	if depth >= 40 {
		return "", zshcompat.ErrPhysicalPath
	}
	parts := strings.Split(path, "/")
	resolved := "/"
	for i, part := range parts {
		if part == "" || part == "." {
			continue
		}
		candidate := strings.TrimRight(resolved, "/") + "/" + part
		info, err := os.Lstat(candidate)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				suffix := strings.Join(parts[i:], "/")
				prefix := strings.TrimRight(resolved, "/")

				if resolved == "/" && i > 1 {
					prefix = "/"
				}
				return prefix + "/" + suffix, nil
			}
			return "", zshcompat.ErrPhysicalPath
		}
		if info.Mode()&os.ModeSymlink != 0 {
			targetInfo, err := os.Stat(candidate)
			if err != nil || !targetInfo.IsDir() && i < len(parts)-1 {
				return "", zshcompat.ErrPhysicalPath
			}
			target, err := os.Readlink(candidate)
			if err != nil {
				return "", zshcompat.ErrPhysicalPath
			}
			if !filepath.IsAbs(target) {
				target = strings.TrimRight(resolved, "/") + "/" + target
			}
			next, err := physical(target, depth+1)
			if err != nil {
				return "", err
			}
			resolved = next
		} else if part == ".." {
			resolved = filepath.Dir(resolved)
		} else {
			resolved = candidate
		}
		if !info.IsDir() && info.Mode()&os.ModeSymlink == 0 && i < len(parts)-1 {
			return "", zshcompat.ErrPhysicalPath
		}
	}
	return resolved, nil
}
