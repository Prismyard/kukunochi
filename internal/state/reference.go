package state

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/jqjson"
)

type Reference struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

func Hex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
func ParseReference(s string) (Reference, error) {
	i := strings.LastIndexByte(s, '@')
	if i < 1 || !Hex(s[i+1:], 64) {
		return Reference{}, errors.New("expected FILE@64-lowercase-hex")
	}
	path := s[:i]
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return Reference{}, errors.New("reference path must be canonical absolute")
	}
	return Reference{path, s[i+1:]}, nil
}
func (r Reference) Read(max int64) ([]byte, error) {
	raw, e := Read(filepath.Dir(r.Path), filepath.Base(r.Path), max)
	if e != nil {
		return nil, e
	}
	if Digest(raw) != r.SHA256 {
		return nil, errors.New("reference digest mismatch")
	}
	return raw, nil
}

// Decode rejects duplicate keys at every depth before decoding typed UTF-8 JSON.
// unknown fields are a refusal for closed record shapes.
func Decode(raw []byte, value any) error {
	if !utf8.Valid(raw) {
		return errors.New("record is not UTF-8")
	}
	if _, e := jqjson.DecodeDuplicateFreeObject(raw); e != nil {
		return e
	}
	var shape any
	shapeDecoder := json.NewDecoder(bytes.NewReader(raw))
	shapeDecoder.UseNumber()
	if err := shapeDecoder.Decode(&shape); err != nil {
		return err
	}
	target := reflect.TypeOf(value)
	if target == nil || target.Kind() != reflect.Pointer {
		return errors.New("decode target must be a pointer")
	}
	if err := exactShape(shape, target.Elem()); err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	return d.Decode(value)
}

// exactShape runs before encoding/json's case-insensitive struct matching.
// Pointer/interface fields explicitly admit null. omitempty marks an optional
// key, not a case alias. RawMessage is an intentionally open JSON subtree.
func exactShape(value any, t reflect.Type) error {
	if t == reflect.TypeOf(json.RawMessage{}) {
		return nil
	}
	if t.Kind() == reflect.Pointer {
		if value == nil {
			return nil
		}
		return exactShape(value, t.Elem())
	}
	if t.Kind() == reflect.Interface {
		return nil
	}
	if value == nil {
		return errors.New("null in non-nullable field")
	}
	if t.PkgPath() == "time" && t.Name() == "Time" {
		if _, ok := value.(string); !ok {
			return errors.New("timestamp must be string")
		}
		return nil
	}
	switch t.Kind() {
	case reflect.Struct:
		object, ok := value.(map[string]any)
		if !ok {
			return errors.New("expected object")
		}
		known := map[string]bool{}
		for i := 0; i < t.NumField(); i++ {
			field := t.Field(i)
			if !field.IsExported() {
				continue
			}
			tag := field.Tag.Get("json")
			parts := strings.Split(tag, ",")
			name := parts[0]
			if name == "-" {
				continue
			}
			if name == "" {
				name = field.Name
			}
			known[name] = true
			child, present := object[name]
			optional := false
			for _, part := range parts[1:] {
				if part == "omitempty" {
					optional = true
				}
			}
			if !present {
				if optional {
					continue
				}
				return errors.New("missing exact required key: " + name)
			}
			if child == nil && field.Tag.Get("nullable") == "true" {
				continue
			}
			if enum := field.Tag.Get("enum"); enum != "" && child != nil {
				matched := false
				for _, candidate := range strings.Split(enum, "|") {
					if text, ok := child.(string); ok && text == candidate {
						matched = true
					}
				}
				if !matched {
					return errors.New("unknown enum: " + name)
				}
			}
			if err := exactShape(child, field.Type); err != nil {
				return errors.New(name + ": " + err.Error())
			}
		}
		for name := range object {
			if !known[name] {
				return errors.New("unknown exact key: " + name)
			}
		}
	case reflect.Map:
		object, ok := value.(map[string]any)
		if !ok || t.Key().Kind() != reflect.String {
			return errors.New("expected string-keyed object")
		}
		for _, child := range object {
			if err := exactShape(child, t.Elem()); err != nil {
				return err
			}
		}
	case reflect.Slice, reflect.Array:
		if t.Elem().Kind() == reflect.Uint8 {
			if _, ok := value.(string); !ok {
				return errors.New("expected base64 bytes")
			}
			return nil
		}
		array, ok := value.([]any)
		if !ok {
			return errors.New("expected array")
		}
		for _, child := range array {
			if err := exactShape(child, t.Elem()); err != nil {
				return err
			}
		}
	case reflect.String:
		if _, ok := value.(string); !ok {
			return errors.New("expected string")
		}
	case reflect.Bool:
		if _, ok := value.(bool); !ok {
			return errors.New("expected boolean")
		}
	default:
		if _, ok := value.(json.Number); !ok {
			return errors.New("expected number")
		}
	}
	return nil
}
func Encode(value any) ([]byte, error) {
	raw, e := json.Marshal(value)
	if e != nil {
		return nil, e
	}
	return append(raw, '\n'), nil
}
