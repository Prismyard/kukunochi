package zshcompat

import "strings"

// PasteWord matches G's shell_paste_word byte spelling. It emits one inert
// bash/zsh word, never raw controls or non-ASCII bytes. It does not execute it.
func PasteWord(value string) string {
	printable := true
	for index := 0; index < len(value); index++ {
		if value[index] < 0x20 || value[index] > 0x7e {
			printable = false
			break
		}
	}
	if printable {
		return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
	}
	var quoted strings.Builder
	quoted.WriteString("$'")
	for index := 0; index < len(value); index++ {
		character := value[index]
		if character >= 0x20 && character <= 0x7e && character != '!' && character != '\\' && character != '\'' {
			quoted.WriteByte(character)
			continue
		}
		quoted.WriteByte('\\')
		quoted.WriteByte('0' + character>>6)
		quoted.WriteByte('0' + (character>>3)&7)
		quoted.WriteByte('0' + character&7)
	}
	quoted.WriteByte('\'')
	return quoted.String()
}
