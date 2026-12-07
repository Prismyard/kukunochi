package kukulocal

import (
	"path/filepath"
	"strconv"
	"strings"
)

func displayCheck(argv []string) string {
	words := make([]string, len(argv))
	for i, arg := range argv {
		if i == 0 {
			arg = filepath.Base(arg)
		}
		words[i] = strconv.QuoteToGraphic(arg)
	}
	return strings.Join(words, " ")
}

