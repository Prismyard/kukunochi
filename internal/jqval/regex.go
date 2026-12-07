package jqval

import (
	"regexp"
	"strings"
)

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

