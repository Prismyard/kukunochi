package jqjson

import (
	"encoding/binary"
	"unicode/utf8"
)

type pythonEncoding uint8

const (
	pythonUTF8 pythonEncoding = iota
	pythonUTF16BE
	pythonUTF16LE
	pythonUTF32BE
	pythonUTF32LE
)

func decodePythonBytes(raw []byte) ([]rune, error) {
	encoding, skip := detectPythonEncoding(raw)
	raw = raw[skip:]
	switch encoding {
	case pythonUTF8:
		return decodeUTF8SurrogatePass(raw)
	case pythonUTF16BE:
		return decodeUTF16SurrogatePass(raw, binary.BigEndian)
	case pythonUTF16LE:
		return decodeUTF16SurrogatePass(raw, binary.LittleEndian)
	case pythonUTF32BE:
		return decodeUTF32SurrogatePass(raw, binary.BigEndian)
	case pythonUTF32LE:
		return decodeUTF32SurrogatePass(raw, binary.LittleEndian)
	default:
		return nil, ErrEncoding
	}
}

// detectPythonEncoding mirrors json.detect_encoding's BOM and zero-byte
// heuristics, including UTF-16/32 inputs without a BOM.
func detectPythonEncoding(raw []byte) (pythonEncoding, int) {
	if len(raw) >= 4 {
		switch {
		case raw[0] == 0x00 && raw[1] == 0x00 && raw[2] == 0xfe && raw[3] == 0xff:
			return pythonUTF32BE, 4
		case raw[0] == 0xff && raw[1] == 0xfe && raw[2] == 0x00 && raw[3] == 0x00:
			return pythonUTF32LE, 4
		}
	}
	if len(raw) >= 3 && raw[0] == 0xef && raw[1] == 0xbb && raw[2] == 0xbf {
		return pythonUTF8, 3
	}
	if len(raw) >= 2 {
		if raw[0] == 0xfe && raw[1] == 0xff {
			return pythonUTF16BE, 2
		}
		if raw[0] == 0xff && raw[1] == 0xfe {
			return pythonUTF16LE, 2
		}
	}
	if len(raw) >= 4 {
		switch {
		case raw[0] == 0 && raw[1] == 0:
			return pythonUTF32BE, 0
		case raw[0] == 0:
			return pythonUTF16BE, 0
		case raw[1] == 0 && raw[2] == 0 && raw[3] == 0:
			return pythonUTF32LE, 0
		case raw[1] == 0:
			return pythonUTF16LE, 0
		}
	}

	if len(raw) == 2 {
		if raw[0] == 0 {
			return pythonUTF16BE, 0
		}
		if raw[1] == 0 {
			return pythonUTF16LE, 0
		}
	}
	return pythonUTF8, 0
}

func decodeUTF8SurrogatePass(raw []byte) ([]rune, error) {
	result := make([]rune, 0, len(raw))
	for index := 0; index < len(raw); {
		lead := raw[index]
		if lead < utf8.RuneSelf {
			result = append(result, rune(lead))
			index++
			continue
		}
		width := utf8SequenceWidth(lead)
		if width == 0 || index+width > len(raw) {
			return nil, ErrEncoding
		}
		value := rune(lead & byte(0x7f>>width))
		for offset := 1; offset < width; offset++ {
			continuation := raw[index+offset]
			if continuation&0xc0 != 0x80 {
				return nil, ErrEncoding
			}
			value = value<<6 | rune(continuation&0x3f)
		}
		minimum := []rune{0, 0, 0x80, 0x800, 0x10000}[width]
		if value < minimum || value > utf8.MaxRune {
			return nil, ErrEncoding
		}
		result = append(result, value)
		index += width
	}
	return result, nil
}

func decodeUTF16SurrogatePass(raw []byte, order binary.ByteOrder) ([]rune, error) {
	if len(raw)%2 != 0 {
		return nil, ErrEncoding
	}
	result := make([]rune, 0, len(raw)/2)
	for index := 0; index < len(raw); index += 2 {
		unit := rune(order.Uint16(raw[index:]))
		if unit >= 0xd800 && unit <= 0xdbff && index+4 <= len(raw) {
			low := rune(order.Uint16(raw[index+2:]))
			if low >= 0xdc00 && low <= 0xdfff {
				result = append(result, 0x10000+(unit-0xd800)<<10+(low-0xdc00))
				index += 2
				continue
			}
		}
		result = append(result, unit)
	}
	return result, nil
}

func decodeUTF32SurrogatePass(raw []byte, order binary.ByteOrder) ([]rune, error) {
	if len(raw)%4 != 0 {
		return nil, ErrEncoding
	}
	result := make([]rune, 0, len(raw)/4)
	for index := 0; index < len(raw); index += 4 {
		value := order.Uint32(raw[index:])
		if value > utf8.MaxRune {
			return nil, ErrEncoding
		}
		result = append(result, rune(value))
	}
	return result, nil
}

func utf8SequenceWidth(lead byte) int {
	switch {
	case lead >= 0xc2 && lead <= 0xdf:
		return 2
	case lead >= 0xe0 && lead <= 0xef:
		return 3
	case lead >= 0xf0 && lead <= 0xf4:
		return 4
	default:
		return 0
	}
}

// DecodeArg reproduces jq --arg's maximal-subpart UTF-8 replacement. This is
// observably different from both utf8.DecodeRune and strings.ToValidUTF8.
func DecodeArg(raw []byte) string {
	result := make([]rune, 0, len(raw))
	for index := 0; index < len(raw); {
		lead := raw[index]
		if lead < utf8.RuneSelf {
			result = append(result, rune(lead))
			index++
			continue
		}
		width := utf8SequenceWidth(lead)
		if width == 0 {
			result = append(result, utf8.RuneError)
			index++
			continue
		}
		end := index + 1
		for end < len(raw) && end < index+width && raw[end]&0xc0 == 0x80 {
			end++
		}
		if end < index+width {
			result = append(result, utf8.RuneError)
			index = end
			continue
		}
		value := rune(lead & byte(0x7f>>width))
		for offset := 1; offset < width; offset++ {
			value = value<<6 | rune(raw[index+offset]&0x3f)
		}
		minimum := []rune{0, 0, 0x80, 0x800, 0x10000}[width]
		if value < minimum || value > utf8.MaxRune || (value >= 0xd800 && value <= 0xdfff) {
			result = append(result, utf8.RuneError)
		} else {
			result = append(result, value)
		}
		index += width
	}
	return string(result)
}
