package jqval

import (
	"regexp"
	"strings"
)

// Test implements the Oniguruma Perl_NT end-anchor behaviour used by jq 1.8.2.
// Go's RE2 `$` is strict end-of-text; jq's `$` also matches immediately before
// one final newline. The guard's patterns otherwise lie in RE2's syntax.
func (v Value) Test(pattern string) (bool, error) {
	if v.kind != KindString {
		return false, ErrType
	}
	translated := translateFinalNewlineAnchors(pattern)
	compiled, err := regexp.Compile(translated)
	if err != nil {
		return false, err
	}
	return compiled.MatchString(v.text), nil
}

func translateFinalNewlineAnchors(pattern string) string {
	var out strings.Builder
	escaped := false
	inClass := false
	for _, char := range pattern {
		if escaped {
			out.WriteRune(char)
			escaped = false
			continue
		}
		switch char {
		case '\\':
			out.WriteRune(char)
			escaped = true
		case '[':
			inClass = true
			out.WriteRune(char)
		case ']':
			inClass = false
			out.WriteRune(char)
		case '$':
			if inClass {
				out.WriteRune(char)
			} else {
				out.WriteString("(?:\\n)?\\z")
			}
		default:
			out.WriteRune(char)
		}
	}
	return out.String()
}
