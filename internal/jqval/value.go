// Package jqval models the jq value semantics used by the trunk guard.
//
// Values are immutable after construction. Objects deliberately retain the
// position of a key's first occurrence and the value of its last occurrence,
// which is jq's observable duplicate-key behaviour. Callers that require the
// guard's Python duplicate-free precondition must enforce it while decoding;
// the value model itself does not erase jq's more permissive input semantics.
package jqval

import (
	"errors"
	"sort"
	"unicode/utf8"
)

// Kind is jq's seven-way type partition plus Invalid for a missing/zero Go
// value. Invalid is never a JSON value; it lets Field and Path keep missing
// distinct from JSON null without inventing a sentinel object.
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

// Member is one decoded object member. NewObject collapses duplicate keys
// with jq's first-position/last-value rule.
type Member struct {
	Key   string
	Value Value
}

type objectValue struct {
	members []Member
	index   map[string]int
}

// Value is an immutable jq value. Its zero value is KindInvalid.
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

// NewArray copies its input and refuses an invalid element.
func NewArray(values []Value) (Value, error) {
	copyValues := append([]Value(nil), values...)
	for _, value := range copyValues {
		if value.kind == KindInvalid {
			return Value{}, ErrInvalidValue
		}
	}
	return Value{kind: KindArray, array: copyValues}, nil
}

// NewObject copies its input and applies jq's duplicate-key rule: the first
// occurrence fixes iteration position and the last occurrence fixes value.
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

// TypeName is jq's type builtin. Invalid has no jq type.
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

// ArrayValues returns a copy so a validator cannot mutate retained input.
func (v Value) ArrayValues() ([]Value, bool) {
	if v.kind != KindArray {
		return nil, false
	}
	return append([]Value(nil), v.array...), true
}

// ObjectMembers returns unique members in jq iteration order: the order of a
// key's first occurrence, paired with its last decoded value.
func (v Value) ObjectMembers() ([]Member, bool) {
	if v.kind != KindObject || v.object == nil {
		return nil, false
	}
	return append([]Member(nil), v.object.members...), true
}

// ObjectKeys returns unique keys in jq iteration order. SortedObjectKeys
// models jq's keys builtin and -S encoder ordering separately.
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

// Field distinguishes an absent member (ok=false) from a present null value.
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

// Path traverses object members. It returns ok=false at the first absent key
// or non-object, without conflating either condition with null.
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

// Index models jq's non-negative array index used by the receipt validators.
func (v Value) Index(index int) (Value, bool) {
	if v.kind != KindArray || index < 0 || index >= len(v.array) {
		return Value{}, false
	}
	return v.array[index], true
}

// Truthy is jq's conditional truth: only false and null are falsey.
func (v Value) Truthy() bool {
	return v.kind != KindInvalid && v.kind != KindNull &&
		!(v.kind == KindBoolean && !v.boolean)
}

// Length implements jq length for the value families used by the guard.
// String length is Unicode code points, not UTF-8 bytes. Number length is its
// absolute value. Booleans and Invalid have no length.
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

// Equal implements jq deep equality. Object insertion order is not semantic;
// duplicate handling has already selected one value for each key.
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
