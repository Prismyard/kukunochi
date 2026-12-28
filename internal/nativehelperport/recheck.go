package nativehelperport

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
)

func decodeCapture(raw []byte) (object, error) {
	if len(raw) > byteLimit {
		return nil, configError("SOURCE_OVERSIZE", "retained capture exceeds its byte ceiling")
	}
	if !bytes.HasSuffix(raw, []byte{'\n'}) || bytes.Count(raw, []byte{'\n'}) != 1 {
		return nil, configError("CAPTURE_NOT_CANONICAL", "the retained capture is not one newline-terminated JSON object")
	}
	for _, c := range raw {
		if c >= 128 {
			return nil, configError("CAPTURE_INVALID", "the retained capture is not duplicate-free JSON")
		}
	}
	d := json.NewDecoder(bytes.NewReader(raw[:len(raw)-1]))
	d.UseNumber()
	// Retain insertion order separately: Python parses the complete object
	// (including its duplicate hook), checks schema, then traverses its shape.
	type node struct {
		v        any
		children []*node
	}
	var value func(int) (*node, error)
	value = func(depth int) (*node, error) {
		if depth > 512 {
			return nil, configError("CAPTURE_INVALID", "the retained capture is not duplicate-free JSON")
		}
		tok, err := d.Token()
		if err != nil {
			return nil, configError("CAPTURE_INVALID", "the retained capture is not duplicate-free JSON")
		}
		n := &node{v: tok}
		switch t := tok.(type) {
		case json.Delim:
			switch t {
			case '{':
				o := object{}
				duplicate := false
				for d.More() {
					k, err := d.Token()
					if err != nil {
						return nil, configError("CAPTURE_INVALID", "the retained capture is not duplicate-free JSON")
					}
					key, ok := k.(string)
					if !ok {
						return nil, configError("CAPTURE_INVALID", "the retained capture has a non-string key")
					}
					v, err := value(depth + 1)
					if err != nil {
						return nil, err
					}
					if _, ok := o[key]; ok {
						duplicate = true
					}
					o[key] = v.v
					n.children = append(n.children, v)
				}
				if _, err := d.Token(); err != nil {
					return nil, configError("CAPTURE_INVALID", "the retained capture is not duplicate-free JSON")
				}
				if duplicate {
					return nil, configError("CAPTURE_INVALID", "the retained capture has a duplicate JSON key")
				}
				n.v = o
			case '[':
				a := []any{}
				for d.More() {
					v, err := value(depth + 1)
					if err != nil {
						return nil, err
					}
					a = append(a, v.v)
					n.children = append(n.children, v)
				}
				if _, err := d.Token(); err != nil {
					return nil, configError("CAPTURE_INVALID", "the retained capture is not duplicate-free JSON")
				}
				n.v = a
			}
		case json.Number:
			if !strings.ContainsAny(string(t), ".eE") {
				if len(strings.TrimPrefix(string(t), "-")) > 4300 {
					return nil, configError("CAPTURE_INVALID", "the retained capture is not duplicate-free JSON")
				}
				if t == "-0" {
					n.v = json.Number("0")
				}
			}
		}
		return n, nil
	}
	v, err := value(0)
	if err != nil {
		return nil, err
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, configError("CAPTURE_INVALID", "the retained capture is not duplicate-free JSON")
	}
	o, ok := v.v.(object)
	if !ok || o["schema"] != captureSchema {
		return nil, configError("CAPTURE_INVALID", "the retained capture has the wrong schema")
	}
	nodes := 0
	var shape func(*node, int) error
	shape = func(n *node, depth int) error {
		nodes++
		if nodes > 16384 {
			return configError("CAPTURE_INVALID", "the retained capture exceeds its node ceiling")
		}
		if depth > 16 {
			return configError("CAPTURE_INVALID", "the retained capture exceeds its nesting ceiling")
		}
		for _, child := range n.children {
			if err := shape(child, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	if err := shape(v, 0); err != nil {
		return nil, err
	}
	var numbers func(*node) error
	numbers = func(n *node) error {
		if number, ok := n.v.(json.Number); ok && strings.ContainsAny(string(number), ".eE") {
			return configError("CAPTURE_INVALID", "floating-point retained capture equivalence is not proven")
		}
		for _, child := range n.children {
			if err := numbers(child); err != nil {
				return err
			}
		}
		return nil
	}
	if err := numbers(v); err != nil {
		return nil, err
	}
	encoded, err := canonical(o)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(append(encoded, '\n'), raw) {
		return nil, configError("CAPTURE_NOT_CANONICAL", "the retained capture is not canonical JSON")
	}
	return o, nil
}

// RecheckBytes retains no caller-owned slice. It decodes a complete canonical
// capture, then uses the scoped config-capture equality against a fresh capture.
func (c ConfigSource) RecheckBytes(workspace, profile string, raw []byte) ([]byte, error) {
	expected, err := decodeCapture(raw)
	if err != nil {
		return nil, err
	}
	p, err := profileID(profile)
	if err != nil {
		return nil, err
	}
	if expected["profile"] != p {
		return nil, configError("PROFILE_MISMATCH", "the retained capture is not bound to the selected profile")
	}
	current, err := c.stableCapture(workspace, profile)
	if err != nil {
		return nil, err
	}
	if !configCaptureEqual(expected, current) {
		return nil, sourceChanged("the current config-source capture differs from the retained capture", "recheck", expected, current)
	}
	return emit(captureResult("recheck", current))
}

// JJ may atomically rewrite an existing config ID with identical bytes when a
// config home first encounters it. Only these identity-source records permit
// an inode change. Keep the device, path, content and all resolved secure-entry
// captures strict, and keep the original stat identity in emitted evidence.
// The projection also accepts captures retained before this comparison rule.
func configCaptureEqual(a, b object) bool {
	return captureEqual(configCaptureProjection(a), configCaptureProjection(b))
}

func configCaptureProjection(v object) object {
	out := object{}
	for k, child := range v {
		out[k] = child
	}
	var rows []any
	switch values := v["identity_sources"].(type) {
	case []any:
		rows = values
	case []object:
		for _, row := range values {
			rows = append(rows, row)
		}
	default:
		return out
	}
	projected := make([]any, len(rows))
	for i, value := range rows {
		projected[i] = value
		row, ok := value.(object)
		if !ok || row["layer"] != "identity" || (row["role"] != "repo-config-id" && row["role"] != "workspace-config-id") {
			continue
		}
		identity, _ := row["identity"].([]any)
		if len(identity) != 2 {
			continue
		}
		copy := object{}
		for k, child := range row {
			copy[k] = child
		}
		copy["identity"] = []any{identity[0], nil}
		projected[i] = copy
	}
	out["identity_sources"] = projected
	return out
}

// Python compares parsed captures, where bool is an integer subtype. Preserve
// that predicate without rounding any inode or integer through float64.
func captureEqual(a, b any) bool {
	if x, ok := a.(object); ok {
		y, ok := b.(object)
		if !ok || len(x) != len(y) {
			return false
		}
		for k, child := range x {
			other, ok := y[k]
			if !ok || !captureEqual(child, other) {
				return false
			}
		}
		return true
	}
	if x, ok := a.([]any); ok {
		var y []any
		switch v := b.(type) {
		case []any:
			y = v
		case []object:
			for _, o := range v {
				y = append(y, o)
			}
		default:
			return false
		}
		if len(x) != len(y) {
			return false
		}
		for i := range x {
			if !captureEqual(x[i], y[i]) {
				return false
			}
		}
		return true
	}
	integer := func(v any) (string, bool) {
		if b, ok := v.(bool); ok {
			if b {
				return "1", true
			}
			return "0", true
		}
		switch v.(type) {
		case int, int64, uint32, uint64, json.Number:
			raw, err := canonical(v)
			return string(raw), err == nil
		}
		return "", false
	}
	if x, ok := integer(a); ok {
		y, ok := integer(b)
		return ok && x == y
	}
	x, errA := canonical(a)
	y, errB := canonical(b)
	return errA == nil && errB == nil && bytes.Equal(x, y)
}
func (c ConfigSource) Recheck(workspace, profile, path string) ([]byte, error) {
	if err := absolute(path, "capture"); err != nil {
		return nil, err
	}
	raw, _, err := readRegular(path, byteLimit, "retained capture", false)
	if err != nil {
		return nil, err
	}
	return c.RecheckBytes(workspace, profile, raw)
}
