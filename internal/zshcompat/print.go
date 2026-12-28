package zshcompat

import (
	"bytes"
	"unicode/utf8"
)

// PrintArgument reproduces the byte-producing escape rules of the frozen
// oracle's `print -- "$value"` calls. In particular, print is not raw: a
// backslash introduces an escape, and \c discards the remainder of this one
// argument as well as its trailing newline. The next print call still runs.
//
// The native guard's admitted profile is UTF-8. The C-locale corpus has the
// same bytes for every non-Unicode Z3 row; its additional diagnostics for
// non-ASCII \u/\U escapes remain an integration-edge concern rather than a
// reason to make ordinary audit rows raw.
func PrintArgument(out *bytes.Buffer, raw []byte) (trailingNewline bool) {
	for index := 0; index < len(raw); index++ {
		if raw[index] != '\\' {
			out.WriteByte(raw[index])
			continue
		}
		if index+1 == len(raw) {
			out.WriteByte('\\')
			break
		}

		index++
		escape := raw[index]
		switch escape {
		case 'a':
			out.WriteByte('\a')
		case 'b':
			out.WriteByte('\b')
		case 'c':
			return false
		case 'e', 'E':
			out.WriteByte(0x1b)
		case 'f':
			out.WriteByte('\f')
		case 'n':
			out.WriteByte('\n')
		case 'r':
			out.WriteByte('\r')
		case 't':
			out.WriteByte('\t')
		case 'v':
			out.WriteByte('\v')
		case '\\':
			out.WriteByte('\\')
		case 'x':
			value, consumed := consumeZshDigits(raw[index+1:], 16, 2)
			out.WriteByte(byte(value))
			index += consumed
		case 'u':
			value, consumed := consumeZshDigits(raw[index+1:], 16, 4)
			appendZshRune(out, value)
			index += consumed
		case 'U':
			value, consumed := consumeZshDigits(raw[index+1:], 16, 8)
			appendZshRune(out, value)
			index += consumed
		case 'M':
			if value, consumed, ok := consumeZshControl(raw[index+1:]); ok {
				out.WriteByte(value | 0x80)
				index += consumed
			}
		case 'C':
			if value, consumed, ok := consumeZshControl(raw[index+1:]); ok {
				if value == '?' {
					out.WriteByte(0x7f)
				} else {
					out.WriteByte(value & 0x1f)
				}
				index += consumed
			}
		default:
			if escape >= '0' && escape <= '7' {
				value, consumed := consumeZshDigits(raw[index:], 8, 3)
				out.WriteByte(byte(value))
				index += consumed - 1
			} else {

				out.WriteByte(escape)
			}
		}
	}
	return true
}

func consumeZshDigits(raw []byte, base, limit int) (uint32, int) {
	var value uint32
	consumed := 0
	for consumed < len(raw) && consumed < limit {
		digit, ok := zshDigit(raw[consumed], base)
		if !ok {
			break
		}
		value = value*uint32(base) + uint32(digit)
		consumed++
	}
	return value, consumed
}

func zshDigit(value byte, base int) (byte, bool) {
	switch {
	case value >= '0' && value <= '9':
		value -= '0'
	case value >= 'a' && value <= 'f':
		value = value - 'a' + 10
	case value >= 'A' && value <= 'F':
		value = value - 'A' + 10
	default:
		return 0, false
	}
	return value, int(value) < base
}

func appendZshRune(out *bytes.Buffer, value uint32) {
	var encoded [utf8.UTFMax]byte
	width := utf8.EncodeRune(encoded[:], rune(value))
	out.Write(encoded[:width])
}

func consumeZshControl(raw []byte) (byte, int, bool) {
	if len(raw) == 0 {
		return 0, 0, false
	}
	if raw[0] == '-' {
		if len(raw) == 1 {
			return 0, 0, false
		}
		return raw[1], 2, true
	}
	return raw[0], 1, true
}
