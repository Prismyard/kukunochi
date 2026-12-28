package jqjson

import (
	"bytes"
	"errors"
	"sort"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/jqval"
)

type Style uint8

const (
	Pretty Style = iota
	Compact
	CompactSorted
)

var ErrMarshal = errors.New("jqjson: value cannot be encoded")

// Marshal returns jq's JSON value bytes without the command-line encoder's
// trailing newline. This is the exact form hashed by the guard after zsh
// command substitution strips jq -cS's newline.
func Marshal(value jqval.Value, style Style) ([]byte, error) {
	if style > CompactSorted {
		return nil, ErrMarshal
	}
	encoder := marshaler{style: style}
	if err := encoder.value(value, 0); err != nil {
		return nil, err
	}
	return encoder.out.Bytes(), nil
}

type marshaler struct {
	out   bytes.Buffer
	style Style
}

func (m *marshaler) value(value jqval.Value, depth int) error {
	switch value.Kind() {
	case jqval.KindNull:
		m.out.WriteString("null")
	case jqval.KindBoolean:
		boolean, _ := value.BoolValue()
		if boolean {
			m.out.WriteString("true")
		} else {
			m.out.WriteString("false")
		}
	case jqval.KindNumber:
		number, _ := value.NumberValue()
		if !number.Valid() {
			return ErrMarshal
		}
		switch {
		case number.IsNaN():

			m.out.WriteString("null")
		case number.IsInfinity():
			if rendered, ok := number.Float64(); ok && rendered < 0 {
				m.out.WriteString("-1.7976931348623157e+308")
			} else {
				m.out.WriteString("1.7976931348623157e+308")
			}
		default:
			m.out.WriteString(number.Render())
		}
	case jqval.KindString:
		text, _ := value.StringValue()
		m.string(text)
	case jqval.KindArray:
		values, _ := value.ArrayValues()
		return m.array(values, depth)
	case jqval.KindObject:
		members, _ := value.ObjectMembers()
		return m.object(members, depth)
	default:
		return ErrMarshal
	}
	return nil
}

func (m *marshaler) array(values []jqval.Value, depth int) error {
	m.out.WriteByte('[')
	if len(values) == 0 {
		m.out.WriteByte(']')
		return nil
	}
	for index, value := range values {
		if index != 0 {
			m.out.WriteByte(',')
		}
		if m.style == Pretty {
			m.out.WriteByte('\n')
			m.indent(depth + 1)
		}
		if err := m.value(value, depth+1); err != nil {
			return err
		}
	}
	if m.style == Pretty {
		m.out.WriteByte('\n')
		m.indent(depth)
	}
	m.out.WriteByte(']')
	return nil
}

func (m *marshaler) object(members []jqval.Member, depth int) error {
	if m.style == CompactSorted {
		members = append([]jqval.Member(nil), members...)
		sort.Slice(members, func(i, j int) bool { return members[i].Key < members[j].Key })
	}
	m.out.WriteByte('{')
	if len(members) == 0 {
		m.out.WriteByte('}')
		return nil
	}
	for index, member := range members {
		if index != 0 {
			m.out.WriteByte(',')
		}
		if m.style == Pretty {
			m.out.WriteByte('\n')
			m.indent(depth + 1)
		}
		m.string(member.Key)
		m.out.WriteByte(':')
		if m.style == Pretty {
			m.out.WriteByte(' ')
		}
		if err := m.value(member.Value, depth+1); err != nil {
			return err
		}
	}
	if m.style == Pretty {
		m.out.WriteByte('\n')
		m.indent(depth)
	}
	m.out.WriteByte('}')
	return nil
}

func (m *marshaler) indent(depth int) {
	for count := 0; count < depth*2; count++ {
		m.out.WriteByte(' ')
	}
}

func (m *marshaler) string(text string) {

	text = DecodeArg([]byte(text))
	m.out.WriteByte('"')
	for _, char := range text {
		switch char {
		case '"', '\\':
			m.out.WriteByte('\\')
			m.out.WriteRune(char)
		case '\b':
			m.out.WriteString("\\b")
		case '\t':
			m.out.WriteString("\\t")
		case '\n':
			m.out.WriteString("\\n")
		case '\f':
			m.out.WriteString("\\f")
		case '\r':
			m.out.WriteString("\\r")
		default:
			if char < 0x20 || char == 0x7f {
				const hex = "0123456789abcdef"
				m.out.WriteString("\\u00")
				m.out.WriteByte(hex[byte(char)>>4])
				m.out.WriteByte(hex[byte(char)&0x0f])
			} else if char == utf8.RuneError {
				m.out.WriteRune(char)
			} else {
				m.out.WriteRune(char)
			}
		}
	}
	m.out.WriteByte('"')
}
