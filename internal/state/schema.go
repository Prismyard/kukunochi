package state

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
)

// ClosedSchema is the deterministic structural half of a contract. Cross-file
// digest joins and outcome invariants are enforced by the named typed readers,
// not inferred by a UI or by timestamps. Schema artifacts are frozen in tests.
func ClosedSchema(id string, value any) ([]byte, error) {
	var shape func(reflect.Type) map[string]any
	shape = func(t reflect.Type) map[string]any {
		if t.Kind() == reflect.Pointer {
			return map[string]any{"anyOf": []any{shape(t.Elem()), map[string]any{"type": "null"}}}
		}
		if t == reflect.TypeOf(json.RawMessage{}) {
			return map[string]any{"$comment": "Opaque source JSON, retained as evidence and not projected as a typed Board fact"}
		}
		if t.PkgPath() == "time" && t.Name() == "Time" {
			return map[string]any{"type": "string", "format": "date-time"}
		}
		switch t.Kind() {
		case reflect.Struct:
			props := map[string]any{}
			required := []string{}
			for i := 0; i < t.NumField(); i++ {
				f := t.Field(i)
				if !f.IsExported() {
					continue
				}
				tag := strings.Split(f.Tag.Get("json"), ",")
				name := tag[0]
				if name == "-" {
					continue
				}
				if name == "" {
					name = f.Name
				}
				field := shape(f.Type)
				if name == "authority" && f.Type.Kind() == reflect.Bool {
					field["const"] = false
				}
				kind := f.Type
				for kind.Kind() == reflect.Pointer {
					kind = kind.Elem()
				}
				if kind.Kind() == reflect.String {
					switch {
					case strings.HasSuffix(name, "sha256") || name == "transaction_room_key":
						field["pattern"] = "^[0-9a-f]{64}$"
					case name == "attempt_id" || name == "close_id":
						field["pattern"] = "^[0-9a-f]{32}$"
					case name == "operation" || name == "qualified_operation" || name == "final_operation" || name == "working_copy_operation":
						field["pattern"] = "^[0-9a-f]{128}$"
					case name == "path" || name == "root" || name == "repository_root" || name == "git_directory" || name == "shared_repository":
						field["pattern"] = "^/"
						field["maxLength"] = 4096
					}
				}
				if f.Tag.Get("nullable") == "true" {
					field = map[string]any{"anyOf": []any{field, map[string]any{"type": "null"}}}
				}
				if e := f.Tag.Get("enum"); e != "" {
					values := []any{}
					for _, value := range strings.Split(e, "|") {
						values = append(values, value)
					}
					if f.Type.Kind() == reflect.Pointer || f.Tag.Get("nullable") == "true" {
						values = append(values, nil)
					}
					field["enum"] = values
				}
				props[name] = field
				optional := false
				for _, v := range tag[1:] {
					if v == "omitempty" {
						optional = true
					}
				}
				if !optional {
					required = append(required, name)
				}
			}
			return map[string]any{"type": "object", "properties": props, "required": required, "additionalProperties": false}
		case reflect.Slice, reflect.Array:
			if t.Elem().Kind() == reflect.Uint8 {
				return map[string]any{"type": "string", "contentEncoding": "base64"}
			}
			return map[string]any{"type": "array", "items": shape(t.Elem())}
		case reflect.String:
			return map[string]any{"type": "string"}
		case reflect.Bool:
			return map[string]any{"type": "boolean"}
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
			return map[string]any{"type": "integer"}
		case reflect.Interface:
			return map[string]any{"$comment": "Opaque unprojected source value"}
		}
		return map[string]any{"type": "object", "additionalProperties": false}
	}
	t := reflect.TypeOf(value)
	if t == nil {
		return nil, errors.New("schema type unavailable")
	}
	schema := shape(t)
	schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
	schema["$id"] = id
	if props, ok := schema["properties"].(map[string]any); ok {
		if field, ok := props["schema"].(map[string]any); ok {
			field["const"] = id
		}
	}
	return Encode(schema)
}
