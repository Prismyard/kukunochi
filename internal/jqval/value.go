package jqval

import (
	"errors"
	"sort"
	"unicode/utf8"
)

type Kind uint8

const (
	KindInvalid Kind = iota
	KindNull
	KindBoolean
	KindNumber
	KindString
	KindArray
	KindObject
)

var (
	ErrType          = errors.New("jqval: operation is not defined for this type")
	ErrInvalidValue  = errors.New("jqval: invalid value")
	ErrInvalidMember = errors.New("jqval: object member has an invalid value")
)

type Member struct {
	Key   string
	Value Value
}

type objectValue struct {
	members []Member
	index   map[string]int
}

type Value struct {
	kind    Kind
	boolean bool
	text    string
	number  Number
	array   []Value
	object  *objectValue
}

func NewNull() Value               { return Value{kind: KindNull} }
func NewBool(value bool) Value     { return Value{kind: KindBoolean, boolean: value} }
func NewString(value string) Value { return Value{kind: KindString, text: value} }

func NewNumber(value Number) Value {
	if !value.valid {
		return Value{}
	}
	return Value{kind: KindNumber, number: value}
}

func NewArray(values []Value) (Value, error) {
	copyValues := append([]Value(nil), values...)
	for _, value := range copyValues {
		if value.kind == KindInvalid {
			return Value{}, ErrInvalidValue
		}
	}
	return Value{kind: KindArray, array: copyValues}, nil
}

func NewObject(members []Member) (Value, error) {
	object := &objectValue{index: make(map[string]int, len(members))}
	for _, member := range members {
		if member.Value.kind == KindInvalid {
			return Value{}, ErrInvalidMember
		}
		if index, ok := object.index[member.Key]; ok {
			object.members[index].Value = member.Value
			continue
		}
		object.index[member.Key] = len(object.members)
		object.members = append(object.members, member)
	}
	return Value{kind: KindObject, object: object}, nil
}

func (v Value) Kind() Kind { return v.kind }

func (v Value) TypeName() string {
	switch v.kind {
	case KindNull:
		return "null"
	case KindBoolean:
		return "boolean"
	case KindNumber:
		return "number"
	case KindString:
		return "string"
	case KindArray:
		return "array"
	case KindObject:
		return "object"
	default:
		return ""
	}
}

func (v Value) BoolValue() (bool, bool) {
	return v.boolean, v.kind == KindBoolean
}

func (v Value) StringValue() (string, bool) {
	return v.text, v.kind == KindString
}

func (v Value) NumberValue() (Number, bool) {
	return v.number, v.kind == KindNumber
}

func (v Value) ArrayValues() ([]Value, bool) {
	if v.kind != KindArray {
		return nil, false
	}
	return append([]Value(nil), v.array...), true
}

func (v Value) ObjectMembers() ([]Member, bool) {
	if v.kind != KindObject || v.object == nil {
		return nil, false
	}
	return append([]Member(nil), v.object.members...), true
}

func (v Value) ObjectKeys() ([]string, bool) {
	if v.kind != KindObject || v.object == nil {
		return nil, false
	}
	keys := make([]string, len(v.object.members))
	for index, member := range v.object.members {
		keys[index] = member.Key
	}
	return keys, true
}

func (v Value) SortedObjectKeys() ([]string, bool) {
	keys, ok := v.ObjectKeys()
	if !ok {
		return nil, false
	}
	sort.Strings(keys)
	return keys, true
}

func (v Value) Field(key string) (value Value, ok bool) {
	if v.kind != KindObject || v.object == nil {
		return Value{}, false
	}
	index, ok := v.object.index[key]
	if !ok {
		return Value{}, false
	}
	return v.object.members[index].Value, true
}

func (v Value) Has(key string) bool {
	_, ok := v.Field(key)
	return ok
}

func (v Value) Path(keys ...string) (Value, bool) {
	current := v
	for _, key := range keys {
		next, ok := current.Field(key)
		if !ok {
			return Value{}, false
		}
		current = next
	}
	return current, true
}

func (v Value) Index(index int) (Value, bool) {
	if v.kind != KindArray || index < 0 || index >= len(v.array) {
		return Value{}, false
	}
	return v.array[index], true
}

func (v Value) Truthy() bool {
	return v.kind != KindInvalid && v.kind != KindNull &&
		!(v.kind == KindBoolean && !v.boolean)
}

func (v Value) Length() (Number, error) {
	switch v.kind {
	case KindNull:
		return NewComputedNumber(0), nil
	case KindString:
		return NewComputedNumber(float64(utf8.RuneCountInString(v.text))), nil
	case KindArray:
		return NewComputedNumber(float64(len(v.array))), nil
	case KindObject:
		return NewComputedNumber(float64(len(v.object.members))), nil
	case KindNumber:
		return v.number.Abs(), nil
	default:
		return Number{}, ErrType
	}
}

func (v Value) Equal(other Value) bool {
	if v.kind != other.kind {
		return false
	}
	switch v.kind {
	case KindNull:
		return true
	case KindBoolean:
		return v.boolean == other.boolean
	case KindNumber:
		return v.number.Equal(other.number)
	case KindString:
		return v.text == other.text
	case KindArray:
		if len(v.array) != len(other.array) {
			return false
		}
		for index := range v.array {
			if !v.array[index].Equal(other.array[index]) {
				return false
			}
		}
		return true
	case KindObject:
		if v.object == nil || other.object == nil || len(v.object.members) != len(other.object.members) {
			return false
		}
		for _, member := range v.object.members {
			value, ok := other.Field(member.Key)
			if !ok || !member.Value.Equal(value) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func (v Value) StartsWith(prefix string) (bool, error) {
	if v.kind != KindString {
		return false, ErrType
	}
	return len(prefix) <= len(v.text) && v.text[:len(prefix)] == prefix, nil
}

func (v Value) EndsWith(suffix string) (bool, error) {
	if v.kind != KindString {
		return false, ErrType
	}
	return len(suffix) <= len(v.text) && v.text[len(v.text)-len(suffix):] == suffix, nil
}

func (v Value) Contains(fragment string) (bool, error) {
	if v.kind != KindString {
		return false, ErrType
	}
	for index := 0; index+len(fragment) <= len(v.text); index++ {
		if v.text[index:index+len(fragment)] == fragment {
			return true, nil
		}
	}
	return fragment == "", nil
}

