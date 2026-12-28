// Package jqjson implements the JSON edges the trunk guard previously reached
// through jq 1.8.2 and Python 3.14's json module.
//
// DecodeJQ retains jq's ordered-object and decimal-literal semantics.
// DecodeDuplicateFreeObject is deliberately separate: it retains Python's
// encoding detection, non-finite constants and recursive duplicate check. A
// receipt validator that needs both oracle gates calls both; neither function
// silently widens the other's accept set.
package jqjson

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/jqval"
)

var (
	ErrSyntax         = errors.New("jqjson: malformed JSON")
	ErrEncoding       = errors.New("jqjson: invalid input encoding")
	ErrDuplicateKey   = errors.New("jqjson: duplicate object key")
	ErrTopLevelObject = errors.New("jqjson: top-level value is not an object")
	ErrDepth          = errors.New("jqjson: nesting depth exceeded")
)

const maxDepth = 10_000

type parseProfile struct {
	allowConstants         bool
	jqNumberExtensions     bool
	rejectDuplicate        bool
	preserveLoneSurrogates bool
}

type parser struct {
	input   []rune
	index   int
	depth   int
	profile parseProfile
}

type parsedString struct {
	runes    []rune
	value    string
	identity string
}

// DecodeJQ decodes one jq JSON input value. Invalid UTF-8 follows jq's maximal
// subpart replacement rather than Go's per-byte decoder behaviour.
func DecodeJQ(raw []byte) (jqval.Value, error) {

	if len(raw) >= 3 && raw[0] == 0xef && raw[1] == 0xbb && raw[2] == 0xbf {
		raw = raw[3:]
	}
	text := DecodeArg(raw)
	return parseRunes([]rune(text), parseProfile{jqNumberExtensions: true})
}

// DecodeDuplicateFreeObject implements the guard's Python precheck: Python's
// detect_encoding-compatible UTF-8/16/32 input, its NaN/Infinity constants,
// exactly one top-level object, and no duplicate key at any nesting depth.
func DecodeDuplicateFreeObject(raw []byte) (jqval.Value, error) {
	decoded, err := decodePythonBytes(raw)
	if err != nil {
		return jqval.Value{}, err
	}
	value, err := parseRunes(decoded, parseProfile{
		allowConstants:         true,
		rejectDuplicate:        true,
		preserveLoneSurrogates: true,
	})
	if err != nil {
		return jqval.Value{}, err
	}
	if value.Kind() != jqval.KindObject {
		return jqval.Value{}, ErrTopLevelObject
	}
	return value, nil
}

func parseRunes(input []rune, profile parseProfile) (jqval.Value, error) {
	decoder := parser{input: input, profile: profile}
	decoder.skipSpace()
	value, err := decoder.parseValue()
	if err != nil {
		return jqval.Value{}, err
	}
	decoder.skipSpace()
	if decoder.index != len(decoder.input) {
		return jqval.Value{}, syntaxAt(decoder.index)
	}
	return value, nil
}

func (p *parser) parseValue() (jqval.Value, error) {
	if p.index >= len(p.input) {
		return jqval.Value{}, syntaxAt(p.index)
	}
	switch p.input[p.index] {
	case 'n':
		if p.consume("null") {
			return jqval.NewNull(), nil
		}
		if p.profile.jqNumberExtensions {
			return p.parseJQNumber()
		}
		return jqval.Value{}, syntaxAt(p.index)
	case 't':
		if !p.consume("true") {
			return jqval.Value{}, syntaxAt(p.index)
		}
		return jqval.NewBool(true), nil
	case 'f':
		if !p.consume("false") {
			return jqval.Value{}, syntaxAt(p.index)
		}
		return jqval.NewBool(false), nil
	case 'N':
		if p.profile.jqNumberExtensions {
			return p.parseJQNumber()
		}
		return p.parseConstant("NaN")
	case 'I':
		if p.profile.jqNumberExtensions {
			return p.parseJQNumber()
		}
		return p.parseConstant("Infinity")
	case '"':
		decoded, err := p.parseString()
		if err != nil {
			return jqval.Value{}, err
		}
		return jqval.NewString(decoded.value), nil
	case '[':
		return p.parseArray()
	case '{':
		return p.parseObject()
	default:
		if p.input[p.index] == '-' && p.profile.allowConstants && p.hasPrefix("-Infinity") {
			return p.parseConstant("-Infinity")
		}
		if p.profile.jqNumberExtensions {
			return p.parseJQNumber()
		}
		return p.parseNumber()
	}
}

// parseJQNumber models the numeric reader jq applies before its decNumber
// literal preservation. In addition to JSON numbers, jq accepts a leading
// plus, leading zeroes, a missing digit on either side of the decimal point,
// and case-insensitive nan/inf/infinity. Finite spellings are normalized into
// strict decimal form before entering jqval so exact-decimal provenance is
// retained.
func (p *parser) parseJQNumber() (jqval.Value, error) {
	start := p.index
	negative := false
	if p.index < len(p.input) && (p.input[p.index] == '+' || p.input[p.index] == '-') {
		negative = p.input[p.index] == '-'
		p.index++
	}
	wordStart := p.index
	for p.index < len(p.input) && isASCIIAlpha(p.input[p.index]) {
		p.index++
	}
	if p.index > wordStart {
		word := strings.ToLower(string(p.input[wordStart:p.index]))
		canonical := ""
		switch word {
		case "nan", "snan":
			canonical = "NaN"
		case "inf", "infinity":
			if negative {
				canonical = "-Infinity"
			} else {
				canonical = "Infinity"
			}
		default:
			return jqval.Value{}, syntaxAt(start)
		}
		number, err := jqval.NewJQSpecialNumber(canonical)
		if err != nil {
			return jqval.Value{}, syntaxAt(start)
		}
		return jqval.NewNumber(number), nil
	}

	integerStart := p.index
	for p.index < len(p.input) && isDigit(p.input[p.index]) {
		p.index++
	}
	integerDigits := p.index - integerStart
	fractionDigits := 0
	if p.index < len(p.input) && p.input[p.index] == '.' {
		p.index++
		fractionStart := p.index
		for p.index < len(p.input) && isDigit(p.input[p.index]) {
			p.index++
		}
		fractionDigits = p.index - fractionStart
	}
	if integerDigits == 0 && fractionDigits == 0 {
		return jqval.Value{}, syntaxAt(start)
	}
	if p.index < len(p.input) && (p.input[p.index] == 'e' || p.input[p.index] == 'E') {
		p.index++
		if p.index < len(p.input) && (p.input[p.index] == '+' || p.input[p.index] == '-') {
			p.index++
		}
		exponentStart := p.index
		for p.index < len(p.input) && isDigit(p.input[p.index]) {
			p.index++
		}
		if exponentStart == p.index {
			return jqval.Value{}, syntaxAt(p.index)
		}
	}
	normalized := normalizeJQNumber(string(p.input[start:p.index]))
	number, err := jqval.NewLiteralNumber(normalized)
	if err != nil {
		return jqval.Value{}, syntaxAt(start)
	}
	return jqval.NewNumber(number), nil
}

func normalizeJQNumber(literal string) string {
	sign := ""
	if strings.HasPrefix(literal, "+") {
		literal = literal[1:]
	} else if strings.HasPrefix(literal, "-") {
		sign, literal = "-", literal[1:]
	}
	exponent := ""
	if index := strings.IndexAny(literal, "eE"); index >= 0 {
		exponent, literal = literal[index:], literal[:index]
	}
	integer, fraction := literal, ""
	hadPoint := false
	if index := strings.IndexByte(literal, '.'); index >= 0 {
		hadPoint = true
		integer, fraction = literal[:index], literal[index+1:]
	}
	integer = strings.TrimLeft(integer, "0")
	if integer == "" {
		integer = "0"
	}
	if hadPoint && fraction != "" {
		integer += "." + fraction
	}
	return sign + integer + exponent
}

func (p *parser) parseConstant(literal string) (jqval.Value, error) {
	if !p.profile.allowConstants || !p.consume(literal) {
		return jqval.Value{}, syntaxAt(p.index)
	}
	number, err := jqval.NewPythonNumber(literal)
	if err != nil {
		return jqval.Value{}, syntaxAt(p.index)
	}
	return jqval.NewNumber(number), nil
}

func (p *parser) parseNumber() (jqval.Value, error) {
	start := p.index
	if p.index < len(p.input) && p.input[p.index] == '-' {
		p.index++
	}
	if p.index >= len(p.input) {
		return jqval.Value{}, syntaxAt(start)
	}
	if p.input[p.index] == '0' {
		p.index++
		if p.index < len(p.input) && isDigit(p.input[p.index]) {
			return jqval.Value{}, syntaxAt(p.index)
		}
	} else if p.input[p.index] >= '1' && p.input[p.index] <= '9' {
		for p.index < len(p.input) && isDigit(p.input[p.index]) {
			p.index++
		}
	} else {
		return jqval.Value{}, syntaxAt(start)
	}
	if p.index < len(p.input) && p.input[p.index] == '.' {
		p.index++
		fractionStart := p.index
		for p.index < len(p.input) && isDigit(p.input[p.index]) {
			p.index++
		}
		if fractionStart == p.index {
			return jqval.Value{}, syntaxAt(p.index)
		}
	}
	if p.index < len(p.input) && (p.input[p.index] == 'e' || p.input[p.index] == 'E') {
		p.index++
		if p.index < len(p.input) && (p.input[p.index] == '+' || p.input[p.index] == '-') {
			p.index++
		}
		exponentStart := p.index
		for p.index < len(p.input) && isDigit(p.input[p.index]) {
			p.index++
		}
		if exponentStart == p.index {
			return jqval.Value{}, syntaxAt(p.index)
		}
	}
	literal := string(p.input[start:p.index])

	if p.profile.allowConstants && !strings.ContainsAny(literal, ".eE") &&
		len(strings.TrimPrefix(literal, "-")) > 4300 {
		return jqval.Value{}, syntaxAt(start)
	}
	constructor := jqval.NewLiteralNumber
	if p.profile.allowConstants {
		constructor = jqval.NewPythonNumber
	}
	number, err := constructor(literal)
	if err != nil {
		return jqval.Value{}, syntaxAt(start)
	}
	return jqval.NewNumber(number), nil
}

func (p *parser) parseArray() (jqval.Value, error) {
	if err := p.enter(); err != nil {
		return jqval.Value{}, err
	}
	defer p.leave()
	p.index++
	p.skipSpace()
	values := []jqval.Value{}
	if p.index < len(p.input) && p.input[p.index] == ']' {
		p.index++
		return jqval.NewArray(values)
	}
	for {
		value, err := p.parseValue()
		if err != nil {
			return jqval.Value{}, err
		}
		values = append(values, value)
		p.skipSpace()
		if p.index >= len(p.input) {
			return jqval.Value{}, syntaxAt(p.index)
		}
		switch p.input[p.index] {
		case ']':
			p.index++
			return jqval.NewArray(values)
		case ',':
			p.index++
			p.skipSpace()
		default:
			return jqval.Value{}, syntaxAt(p.index)
		}
	}
}

func (p *parser) parseObject() (jqval.Value, error) {
	if err := p.enter(); err != nil {
		return jqval.Value{}, err
	}
	defer p.leave()
	p.index++
	p.skipSpace()
	members := []jqval.Member{}
	seen := map[string]struct{}{}
	if p.index < len(p.input) && p.input[p.index] == '}' {
		p.index++
		return jqval.NewObject(members)
	}
	for {
		if p.index >= len(p.input) || p.input[p.index] != '"' {
			return jqval.Value{}, syntaxAt(p.index)
		}
		key, err := p.parseString()
		if err != nil {
			return jqval.Value{}, err
		}
		if p.profile.rejectDuplicate {
			if _, duplicate := seen[key.identity]; duplicate {
				return jqval.Value{}, fmt.Errorf("%w: %q", ErrDuplicateKey, key.value)
			}
			seen[key.identity] = struct{}{}
		}
		p.skipSpace()
		if p.index >= len(p.input) || p.input[p.index] != ':' {
			return jqval.Value{}, syntaxAt(p.index)
		}
		p.index++
		p.skipSpace()
		value, err := p.parseValue()
		if err != nil {
			return jqval.Value{}, err
		}
		members = append(members, jqval.Member{Key: key.value, Value: value})
		p.skipSpace()
		if p.index >= len(p.input) {
			return jqval.Value{}, syntaxAt(p.index)
		}
		switch p.input[p.index] {
		case '}':
			p.index++
			return jqval.NewObject(members)
		case ',':
			p.index++
			p.skipSpace()
		default:
			return jqval.Value{}, syntaxAt(p.index)
		}
	}
}

func (p *parser) parseString() (parsedString, error) {
	if p.index >= len(p.input) || p.input[p.index] != '"' {
		return parsedString{}, syntaxAt(p.index)
	}
	p.index++
	decoded := []rune{}
	for p.index < len(p.input) {
		char := p.input[p.index]
		p.index++
		switch {
		case char == '"':
			return parsedString{
				runes:    decoded,
				value:    validString(decoded),
				identity: runeIdentity(decoded),
			}, nil
		case char == '\\':
			if p.index >= len(p.input) {
				return parsedString{}, syntaxAt(p.index)
			}
			escape := p.input[p.index]
			p.index++
			switch escape {
			case '"', '\\', '/':
				decoded = append(decoded, escape)
			case 'b':
				decoded = append(decoded, '\b')
			case 'f':
				decoded = append(decoded, '\f')
			case 'n':
				decoded = append(decoded, '\n')
			case 'r':
				decoded = append(decoded, '\r')
			case 't':
				decoded = append(decoded, '\t')
			case 'u':
				unit, err := p.parseHexUnit()
				if err != nil {
					return parsedString{}, err
				}
				if unit >= 0xd800 && unit <= 0xdbff && p.hasPrefix("\\u") {
					saved := p.index
					p.index += 2
					low, lowErr := p.parseHexUnit()
					if lowErr == nil && low >= 0xdc00 && low <= 0xdfff {
						decoded = append(decoded, 0x10000+(unit-0xd800)<<10+(low-0xdc00))
						continue
					}
					p.index = saved
				}
				if unit >= 0xd800 && unit <= 0xdfff {

					if !p.profile.preserveLoneSurrogates {
						return parsedString{}, syntaxAt(p.index - 4)
					}
				}
				decoded = append(decoded, unit)
			default:
				return parsedString{}, syntaxAt(p.index - 1)
			}
		case char < 0x20:
			return parsedString{}, syntaxAt(p.index - 1)
		case char >= 0xd800 && char <= 0xdfff:
			if p.profile.preserveLoneSurrogates {
				decoded = append(decoded, char)
			} else {
				decoded = append(decoded, utf8.RuneError)
			}
		default:
			decoded = append(decoded, char)
		}
	}
	return parsedString{}, syntaxAt(p.index)
}

func (p *parser) parseHexUnit() (rune, error) {
	if p.index+4 > len(p.input) {
		return 0, syntaxAt(p.index)
	}
	var value rune
	for count := 0; count < 4; count++ {
		digit, ok := hexDigit(p.input[p.index+count])
		if !ok {
			return 0, syntaxAt(p.index + count)
		}
		value = value*16 + rune(digit)
	}
	p.index += 4
	return value, nil
}

func (p *parser) enter() error {
	p.depth++
	if p.depth > maxDepth {
		return ErrDepth
	}
	return nil
}

func (p *parser) leave() { p.depth-- }

func (p *parser) skipSpace() {
	for p.index < len(p.input) {
		switch p.input[p.index] {
		case ' ', '\t', '\r', '\n':
			p.index++
		default:
			return
		}
	}
}

func (p *parser) consume(text string) bool {
	if !p.hasPrefix(text) {
		return false
	}
	p.index += len([]rune(text))
	return true
}

func (p *parser) hasPrefix(text string) bool {
	want := []rune(text)
	return p.index+len(want) <= len(p.input) && string(p.input[p.index:p.index+len(want)]) == text
}

func syntaxAt(index int) error { return fmt.Errorf("%w at rune %d", ErrSyntax, index) }

func isDigit(char rune) bool { return char >= '0' && char <= '9' }

func isASCIIAlpha(char rune) bool {
	return char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z'
}

func hexDigit(char rune) (int, bool) {
	switch {
	case char >= '0' && char <= '9':
		return int(char - '0'), true
	case char >= 'a' && char <= 'f':
		return int(char-'a') + 10, true
	case char >= 'A' && char <= 'F':
		return int(char-'A') + 10, true
	default:
		return 0, false
	}
}

func validString(input []rune) string {
	var out strings.Builder
	for _, char := range input {
		if char >= 0xd800 && char <= 0xdfff {
			out.WriteRune(utf8.RuneError)
		} else {
			out.WriteRune(char)
		}
	}
	return out.String()
}

// runeIdentity preserves lone-surrogate identity for Python's duplicate check
// even though the public jq value normalises such strings to valid UTF-8.
func runeIdentity(input []rune) string {
	raw := make([]byte, len(input)*4)
	for index, char := range input {
		binary.BigEndian.PutUint32(raw[index*4:], uint32(char))
	}
	return string(raw)
}
