package receipt

// jsonKind and jsonOps are the deliberately narrow seam between receipt law
// and the jq-compatible JSON substrate. Receipt validation owns schemas and
// relations; the substrate owns parsing, duplicate handling, jq numeric
// provenance, regular-expression behavior, equality, and canonical encoding.
// Keeping the seam here prevents either layer from reimplementing the other.
type jsonKind uint8

const (
	jsonInvalid jsonKind = iota
	jsonNull
	jsonBoolean
	jsonNumber
	jsonString
	jsonArray
	jsonObject
)

type jsonOps interface {
	decode(raw []byte, duplicateFree bool) (any, error)
	kind(any) jsonKind
	field(any, string) (any, bool)
	keys(any) ([]string, bool)
	string(any) (string, bool)
	boolean(any) (bool, bool)
	array(any) ([]any, bool)
	equal(any, any) bool
	test(any, string) (bool, error)
	numberIntegral(any) bool
	numberCompareInt(any, int64) (int, bool)
	numberEqualsComputedLength(any, int) bool
	marshalCompactSorted(any) ([]byte, error)
}

type jsonView struct {
	ops jsonOps
	raw any
}

func (v jsonView) kind() jsonKind {
	if v.ops == nil {
		return jsonInvalid
	}
	return v.ops.kind(v.raw)
}

func (v jsonView) field(name string) (jsonView, bool) {
	if v.ops == nil {
		return jsonView{}, false
	}
	value, ok := v.ops.field(v.raw, name)
	return jsonView{ops: v.ops, raw: value}, ok
}

func (v jsonView) path(names ...string) (jsonView, bool) {
	current := v
	for _, name := range names {
		var ok bool
		current, ok = current.field(name)
		if !ok {
			return jsonView{}, false
		}
	}
	return current, true
}

func (v jsonView) string() (string, bool) {
	if v.ops == nil {
		return "", false
	}
	return v.ops.string(v.raw)
}

func (v jsonView) boolean() (bool, bool) {
	if v.ops == nil {
		return false, false
	}
	return v.ops.boolean(v.raw)
}

func (v jsonView) array() ([]jsonView, bool) {
	if v.ops == nil {
		return nil, false
	}
	values, ok := v.ops.array(v.raw)
	if !ok {
		return nil, false
	}
	views := make([]jsonView, len(values))
	for index := range values {
		views[index] = jsonView{ops: v.ops, raw: values[index]}
	}
	return views, true
}

func (v jsonView) equal(other jsonView) bool {
	return v.ops != nil && v.ops == other.ops && v.ops.equal(v.raw, other.raw)
}

func (v jsonView) matches(pattern string) bool {
	if v.ops == nil {
		return false
	}
	matched, err := v.ops.test(v.raw, pattern)
	return err == nil && matched
}

func (v jsonView) numberIntegral() bool {
	return v.ops != nil && v.ops.numberIntegral(v.raw)
}

func (v jsonView) numberCompareInt(value int64) (int, bool) {
	if v.ops == nil {
		return 0, false
	}
	return v.ops.numberCompareInt(v.raw, value)
}

func (v jsonView) numberEqualsComputedLength(length int) bool {
	return v.ops != nil && v.ops.numberEqualsComputedLength(v.raw, length)
}

func (v jsonView) keys() ([]string, bool) {
	if v.ops == nil {
		return nil, false
	}
	return v.ops.keys(v.raw)
}

func (v jsonView) marshalCompactSorted() ([]byte, error) {
	return v.ops.marshalCompactSorted(v.raw)
}
