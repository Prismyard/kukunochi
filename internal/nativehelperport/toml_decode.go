package nativehelperport

import (
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

func sortedKeys(m object) []string {
	k := make([]string, 0, len(m))
	for s := range m {
		k = append(k, s)
	}
	sort.Strings(k)
	return k
}

// Insertion order includes maps nested in arrays, so the post-parse shape and
// profile walls choose the same first refusal as Python.
type tomlOrder struct {
	keys     []string
	fields   map[string]*tomlOrder
	array    bool
	elements []*tomlOrder
}
type tomlNode struct {
	value                                              any
	fields                                             map[string]*tomlNode
	keys                                               []string
	elements                                           []*tomlNode
	table, array, explicit, dotted, frozen, arrayTable bool
}

func tomlTable() *tomlNode { return &tomlNode{table: true, fields: map[string]*tomlNode{}} }
func (n *tomlNode) put(key string, value *tomlNode) {
	if _, present := n.fields[key]; !present {
		n.keys = append(n.keys, key)
	}
	n.fields[key] = value
}
func (n *tomlNode) decoded() (any, *tomlOrder) {
	o := &tomlOrder{}
	if n.table {
		v := map[string]any{}
		o.keys, o.fields = n.keys, map[string]*tomlOrder{}
		for _, key := range n.keys {
			v[key], o.fields[key] = n.fields[key].decoded()
		}
		return v, o
	}
	if n.array {
		v := make([]any, len(n.elements))
		o.array = true
		for i, child := range n.elements {
			var order *tomlOrder
			v[i], order = child.decoded()
			o.elements = append(o.elements, order)
		}
		return v, o
	}
	return n.value, o
}

// The owned TOML 1.0 decoder serves only this closed profile. Independent parse
// ceilings bound resources above the tighter post-parse shape limits. Large
// valid numeric values retain their type; only integer 4194304 is admissible.
type tomlDecoder struct {
	text       string
	pos, nodes int
	valid      bool
}

func (p *tomlDecoder) table() *tomlNode {
	p.nodes++
	if p.nodes > 131072 {
		p.valid = false
		return nil
	}
	return tomlTable()
}

func boundedTOMLTree(root *tomlNode) bool {
	type visit struct {
		node  *tomlNode
		depth int
	}
	stack := []visit{{root, 0}}
	count := 0
	for len(stack) > 0 {
		item := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		count++
		if item.node == nil || item.depth > 512 || count > 131072 {
			return false
		}
		for _, child := range item.node.fields {
			stack = append(stack, visit{child, item.depth + 1})
		}
		for _, child := range item.node.elements {
			stack = append(stack, visit{child, item.depth + 1})
		}
	}
	return true
}

func decodeProfileTOML(data []byte) (map[string]any, *tomlOrder, bool) {
	if len(data) > byteLimit || !utf8.Valid(data) {
		return nil, nil, false
	}
	p := &tomlDecoder{text: strings.ReplaceAll(string(data), "\r\n", "\n"), valid: true}
	root := p.table()
	current := root
	for p.valid {
		p.space(true)
		if p.pos == len(p.text) {
			if !p.valid || !boundedTOMLTree(root) {
				break
			}
			v, order := root.decoded()
			return v.(map[string]any), order, true
		}
		if p.take("[") {
			array := p.take("[")
			p.space(false)
			keys := p.key()
			if !p.take("]") || array && !p.take("]") {
				break
			}
			parent := p.nest(root, keys[:max(0, len(keys)-1)], false)
			if parent == nil || len(keys) == 0 {
				break
			}
			key := keys[len(keys)-1]
			child := parent.fields[key]
			if array {
				if child == nil {
					child = &tomlNode{array: true, arrayTable: true}
					parent.put(key, child)
				}
				if !child.arrayTable || child.frozen {
					break
				}
				current = p.table()
				child.elements = append(child.elements, current)
			} else {
				if child == nil {
					child = p.table()
					if child == nil {
						break
					}
					parent.put(key, child)
				}
				if !child.table || child.frozen || child.explicit || child.dotted {
					break
				}
				child.explicit = true
				current = child
			}
		} else {
			keys := p.key()
			if !p.take("=") {
				break
			}
			p.space(false)
			value := p.value(0)
			if !p.assign(current, keys, value) {
				break
			}
		}
		p.space(false)
		p.comment()
		if p.pos < len(p.text) && !p.take("\n") {
			break
		}
	}
	return nil, nil, false
}
func (p *tomlDecoder) take(s string) bool {
	if strings.HasPrefix(p.text[p.pos:], s) {
		p.pos += len(s)
		return true
	}
	return false
}
func (p *tomlDecoder) comment() {
	if !p.take("#") {
		return
	}
	for p.pos < len(p.text) && p.text[p.pos] != '\n' {
		c := p.text[p.pos]
		if c < 32 && c != '\t' || c == 127 {
			p.valid = false
		}
		p.pos++
	}
}
func (p *tomlDecoder) space(lines bool) {
	for p.pos < len(p.text) {
		switch p.text[p.pos] {
		case ' ', '\t':
			p.pos++
		case '\n':
			if !lines {
				return
			}
			p.pos++
		case '#':
			if !lines {
				return
			}
			p.comment()
		default:
			return
		}
	}
}
func tomlBare(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-'
}
func (p *tomlDecoder) key() []string {
	var keys []string
	for p.valid {
		p.space(false)
		if p.pos == len(p.text) {
			break
		}
		var key string
		if p.text[p.pos] == '"' || p.text[p.pos] == '\'' {
			key = p.string(false)
		} else {
			start := p.pos
			for p.pos < len(p.text) && tomlBare(p.text[p.pos]) {
				p.pos++
			}
			if p.pos == start {
				break
			}
			key = p.text[start:p.pos]
		}
		keys = append(keys, key)
		if len(keys) > 512 {
			break
		}
		p.space(false)
		if !p.take(".") {
			return keys
		}
	}
	p.valid = false
	return nil
}
func (p *tomlDecoder) nest(parent *tomlNode, keys []string, assignment bool) *tomlNode {
	for _, key := range keys {
		if parent == nil || !parent.table || parent.frozen {
			return nil
		}
		child := parent.fields[key]
		if child == nil {
			child = p.table()
			if child == nil {
				return nil
			}
			parent.put(key, child)
		}
		if child.arrayTable && len(child.elements) != 0 {
			if assignment {
				return nil
			}
			child = child.elements[len(child.elements)-1]
		}
		if !child.table || child.frozen || assignment && child.explicit {
			return nil
		}
		if assignment {
			child.dotted = true
		}
		parent = child
	}
	return parent
}
func (p *tomlDecoder) assign(parent *tomlNode, keys []string, value *tomlNode) bool {
	if !p.valid || len(keys) == 0 || value == nil {
		return false
	}
	parent = p.nest(parent, keys[:len(keys)-1], true)
	if parent == nil || parent.frozen {
		return false
	}
	key := keys[len(keys)-1]
	if _, present := parent.fields[key]; present {
		return false
	}
	parent.put(key, value)
	return true
}
func (p *tomlDecoder) string(allowMultiline bool) string {
	quote := p.text[p.pos]
	p.pos++
	multiline := allowMultiline && p.take(strings.Repeat(string(quote), 2))
	if multiline {
		p.take("\n")
	}
	var result strings.Builder
	for p.pos < len(p.text) {
		c := p.text[p.pos]
		p.pos++
		if c == quote {
			if !multiline {
				return result.String()
			}
			count := 1
			for p.pos < len(p.text) && p.text[p.pos] == quote {
				count++
				p.pos++
			}
			if count >= 3 {
				if count > 5 {
					break
				}
				result.WriteString(strings.Repeat(string(quote), count-3))
				return result.String()
			}
			result.WriteString(strings.Repeat(string(quote), count))
			continue
		}
		if c < 32 && c != '\t' && !(c == '\n' && multiline) || c == 127 {
			break
		}
		if c != '\\' || quote == '\'' {
			result.WriteByte(c)
			continue
		}
		if p.pos == len(p.text) {
			break
		}
		escape := p.text[p.pos]
		p.pos++
		if multiline && (escape == '\n' || escape == ' ' || escape == '\t') {
			for escape == ' ' || escape == '\t' {
				if p.pos == len(p.text) {
					break
				}
				escape = p.text[p.pos]
				p.pos++
			}
			if escape != '\n' {
				break
			}
			for p.pos < len(p.text) && strings.ContainsRune(" \t\n", rune(p.text[p.pos])) {
				p.pos++
			}
			continue
		}
		switch escape {
		case 'b':
			result.WriteByte('\b')
		case 't':
			result.WriteByte('\t')
		case 'n':
			result.WriteByte('\n')
		case 'f':
			result.WriteByte('\f')
		case 'r':
			result.WriteByte('\r')
		case '"', '\\':
			result.WriteByte(escape)
		case 'u', 'U':
			n := 4
			if escape == 'U' {
				n = 8
			}
			if len(p.text)-p.pos < n {
				p.valid = false
				return ""
			}
			hex := p.text[p.pos : p.pos+n]
			for _, digit := range hex {
				if !strings.ContainsRune("0123456789abcdefABCDEF", digit) {
					p.valid = false
				}
			}
			v, err := strconv.ParseUint(hex, 16, 32)
			if err != nil || !utf8.ValidRune(rune(v)) {
				p.valid = false
				return ""
			}
			p.pos += n
			result.WriteRune(rune(v))
		default:
			p.valid = false
			return ""
		}
	}
	p.valid = false
	return ""
}

var tomlInteger = regexp.MustCompile(`^(?:[+-]?(?:0|[1-9](?:_?[0-9])*)|0x[0-9a-fA-F](?:_?[0-9a-fA-F])*|0o[0-7](?:_?[0-7])*|0b[01](?:_?[01])*)$`)
var tomlFloat = regexp.MustCompile(`^[+-]?(?:0|[1-9](?:_?[0-9])*)(?:\.[0-9](?:_?[0-9])*(?:[eE][+-]?[0-9](?:_?[0-9])*)?|[eE][+-]?[0-9](?:_?[0-9])*)$`)
var tomlDateTime = regexp.MustCompile(`^[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])(?:[Tt ](?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](?:\.[0-9]+)?(?:[Zz]|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])?)?$`)
var tomlLocalTime = regexp.MustCompile(`^(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](?:\.[0-9]+)?$`)

func (p *tomlDecoder) value(depth int) *tomlNode {
	p.nodes++
	if depth > 512 || p.nodes > 131072 || p.pos == len(p.text) {
		p.valid = false
		return nil
	}
	if p.text[p.pos] == '"' || p.text[p.pos] == '\'' {
		return &tomlNode{value: p.string(true)}
	}
	if p.take("[") {
		v := &tomlNode{array: true, frozen: true}
		for p.valid {
			p.space(true)
			if p.take("]") {
				return v
			}
			v.elements = append(v.elements, p.value(depth+1))
			p.space(true)
			if !p.take(",") {
				if p.take("]") {
					return v
				}
				break
			}
		}
		p.valid = false
		return nil
	}
	if p.take("{") {
		v := p.table()
		if v == nil {
			return nil
		}
		p.space(false)
		if p.take("}") {
			v.frozen = true
			return v
		}
		for p.valid {
			keys := p.key()
			if !p.take("=") {
				break
			}
			p.space(false)
			if !p.assign(v, keys, p.value(depth+1)) {
				break
			}
			p.space(false)
			if p.take("}") {
				v.frozen = true
				return v
			}
			if !p.take(",") {
				break
			}
			p.space(false)
		}
		p.valid = false
		return nil
	}
	start := p.pos
	for p.pos < len(p.text) && !strings.ContainsRune(" \t\n#]},", rune(p.text[p.pos])) {
		p.pos++
	}
	if p.pos-start == 10 && p.pos+1 < len(p.text) && p.text[p.pos] == ' ' && p.text[start+4] == '-' && p.text[start+7] == '-' && p.text[p.pos+1] >= '0' && p.text[p.pos+1] <= '9' {
		p.pos++
		for p.pos < len(p.text) && !strings.ContainsRune(" \t\n#]},", rune(p.text[p.pos])) {
			p.pos++
		}
	}
	literal := p.text[start:p.pos]
	var value any
	switch literal {
	case "true", "false":
		value = literal == "true"
	case "inf", "+inf", "-inf":
		value = math.Inf(1)
	case "nan", "+nan", "-nan":
		value = math.NaN()
	default:
		plain := strings.ReplaceAll(literal, "_", "")
		switch {
		case tomlInteger.MatchString(literal):
			base := 10
			if strings.HasPrefix(plain, "0x") || strings.HasPrefix(plain, "0o") || strings.HasPrefix(plain, "0b") {
				base = 0
			} else if len(strings.TrimLeft(plain, "+-")) > 4300 {
				p.valid = false
				return nil
			}
			v, err := strconv.ParseInt(plain, base, 64)
			if err != nil {
				v = 0
			}
			value = v
		case tomlFloat.MatchString(literal):
			value, _ = strconv.ParseFloat(plain, 64)
		case tomlDateTime.MatchString(literal):
			v := strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(literal, "t", "T"), "z", "Z"), " ", "T")
			layout := time.RFC3339Nano
			if len(v) == 10 {
				layout = "2006-01-02"
			} else if !strings.ContainsAny(v[19:], "Z+-") {
				layout = "2006-01-02T15:04:05.999999999"
			}
			parsed, err := time.Parse(layout, v)
			if err != nil || parsed.Year() == 0 {
				p.valid = false
			}
			value = parsed
		case tomlLocalTime.MatchString(literal):
			parsed, err := time.Parse("15:04:05.999999999", literal)
			if err != nil {
				p.valid = false
			}
			value = parsed
		default:
			p.valid = false
		}
	}
	return &tomlNode{value: value}
}

// DecodeTOML exposes the existing bounded, duplicate-refusing TOML decoder.
// Callers own the accepted schema; parsing never evaluates commands.
func DecodeTOML(data []byte) (map[string]any, bool) {
	value, _, ok := decodeProfileTOML(data)
	return value, ok
}
