package nativehelperport

import (
	"bytes"
	"encoding/json"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const sourceChangePrefix = "CONFIG_SOURCE_DIFF_V1: "
const houseSourceChangePrefixLen = len(sourceChangePrefix) + 8
const sourceChangeSchema = "bifrost.config-source-diff.v1"

func matchSourceChangePrefix(line []byte, extraPrefixes ...string) ([]byte, bool) {
	if bytes.HasPrefix(line, []byte(sourceChangePrefix)) {
		return line[len(sourceChangePrefix):], true
	}
	for _, prefix := range extraPrefixes {
		if bytes.HasPrefix(line, []byte(prefix)) {
			return line[len(prefix):], true
		}
	}
	return nil, false
}

const sourceChangeFields = 64
const sourceChangeBytes = 16 << 10

// Fields are alphabetic so Marshal produces the same canonical bytes as the
// Python helper. Neither values nor filenames enter this evidence envelope.
type sourceContext struct {
	PathSHA256 string `json:"path_sha256,omitempty"`
	Role       string `json:"role,omitempty"`
}
type sourceFieldChange struct {
	After        *sourceContext `json:"after,omitempty"`
	AfterSHA256  string         `json:"after_sha256,omitempty"`
	Before       *sourceContext `json:"before,omitempty"`
	BeforeSHA256 string         `json:"before_sha256,omitempty"`
	Field        string         `json:"field"`
}
type sourceChangeEvidence struct {
	AfterSHA256  string              `json:"after_sha256"`
	BeforeSHA256 string              `json:"before_sha256"`
	Changes      int                 `json:"changes"`
	Fields       []sourceFieldChange `json:"fields"`
	Phase        string              `json:"phase"`
	Schema       string              `json:"schema"`
	Truncated    bool                `json:"truncated"`
}

const sourceFieldNames = "schema|profile|claim|config_mode|workspace|path_sha256|identity|dot_jj_identity|working_copy_identity|repo_binding|workspace_config_state|store|repo_config_state|config_home_sha256|locations|sources|identity_sources|limits|config_bytes|directory_entries|toml_depth|toml_nodes|role|layer|state|mode|links|size|sha256|entries|membership_sha256|target_sha256"

var sourceFieldPath = regexp.MustCompile(`^(?:` + sourceFieldNames + `|key_sha256_[0-9a-f]{64})(?:\[[0-9]{1,5}\]|\.(?:` + sourceFieldNames + `|key_sha256_[0-9a-f]{64}))*$`)
var sourceRole = regexp.MustCompile(`^(?:(?:system-config|system-conf-d|user-jjconfig|user-config|user-conf-d|jj-config-(?:0|[1-9][0-9]?|1[01][0-9]|12[0-7]))(?::toml)?|workspace-repo-pointer|repo-config-id|workspace-config-id|secure-(?:repos|workspaces)-(?:directory|metadata|config)|legacy-(?:repo|workspace)-config)$`)

func sourceHex(value string) bool {
	return len(value) == 64 && strings.Trim(value, "0123456789abcdef") == ""
}
func sourceField(key string) string {
	for _, known := range strings.Split(sourceFieldNames, "|") {
		if key == known {
			return key
		}
	}
	return "key_sha256_" + digest([]byte(key))
}
func sourceRecord(value any) *sourceContext {
	record, ok := value.(object)
	if !ok {
		return nil
	}
	context := &sourceContext{}
	if path, ok := record["path_sha256"].(string); ok && sourceHex(path) {
		context.PathSHA256 = path
	}
	if role, ok := record["role"].(string); ok && sourceRole.MatchString(role) {
		context.Role = role
	}
	if *context == (sourceContext{}) {
		return nil
	}
	return context
}
func sourceArray(value any) ([]any, bool) {
	switch values := value.(type) {
	case []any:
		return values, true
	case []object:
		result := make([]any, len(values))
		for i, value := range values {
			result[i] = value
		}
		return result, true
	}
	return nil, false
}
func sourceValueDigest(value any) string {
	raw, _ := canonical(value)
	return digest(raw)
}

func sourceChanged(detail, phase string, before, after object) error {
	evidence := sourceChangeEvidence{AfterSHA256: sourceValueDigest(after), BeforeSHA256: sourceValueDigest(before), Fields: []sourceFieldChange{}, Phase: phase, Schema: sourceChangeSchema}
	var walk func(string, any, bool, any, bool, *sourceContext, *sourceContext)
	walk = func(path string, a any, hasA bool, b any, hasB bool, aContext, bContext *sourceContext) {
		if hasA && hasB && captureEqual(a, b) {
			return
		}
		if aMap, ok := a.(object); hasA && hasB && ok {
			if bMap, ok := b.(object); ok {
				keys := map[string]bool{}
				for key := range aMap {
					keys[key] = true
				}
				for key := range bMap {
					keys[key] = true
				}
				ordered := make([]string, 0, len(keys))
				for key := range keys {
					ordered = append(ordered, key)
				}
				sort.Slice(ordered, func(i, j int) bool { return sourceField(ordered[i]) < sourceField(ordered[j]) })
				for _, key := range ordered {
					field := sourceField(key)
					if path != "" {
						field = path + "." + field
					}
					left, leftOK := aMap[key]
					right, rightOK := bMap[key]
					walk(field, left, leftOK, right, rightOK, aContext, bContext)
				}
				return
			}
		}
		if aList, ok := sourceArray(a); hasA && hasB && ok {
			if bList, ok := sourceArray(b); ok {
				count := len(aList)
				if len(bList) > count {
					count = len(bList)
				}
				for i := 0; i < count; i++ {
					var left, right any
					hasLeft, hasRight := i < len(aList), i < len(bList)
					if hasLeft {
						left = aList[i]
					}
					if hasRight {
						right = bList[i]
					}
					beforeContext, afterContext := aContext, bContext
					if path == "sources" || path == "locations" || path == "identity_sources" {
						beforeContext, afterContext = sourceRecord(left), sourceRecord(right)
					}
					walk(path+"["+strconv.Itoa(i)+"]", left, hasLeft, right, hasRight, beforeContext, afterContext)
				}
				return
			}
		}
		evidence.Changes++
		if len(evidence.Fields) < sourceChangeFields {
			field := sourceFieldChange{After: bContext, Before: aContext, Field: path}
			if hasA {
				field.BeforeSHA256 = sourceValueDigest(a)
			}
			if hasB {
				field.AfterSHA256 = sourceValueDigest(b)
			}
			evidence.Fields = append(evidence.Fields, field)
		}
	}
	walk("", before, true, after, true, nil, nil)
	for {
		evidence.Truncated = len(evidence.Fields) < evidence.Changes
		raw, _ := json.Marshal(evidence)
		if houseSourceChangePrefixLen+len(raw)+1 <= sourceChangeBytes {
			line := append([]byte(sourceChangePrefix), raw...)
			line = append(line, '\n')
			return &Refusal{Family: "JJ_CONFIG_SOURCE_REFUSED", Code: "SOURCE_CHANGED", Detail: detail, Status: 1, sourceChange: line}
		}
		evidence.Fields = evidence.Fields[:len(evidence.Fields)-1]
	}
}

// SourceChangeDiagnostic admits only the closed metadata envelope, never raw
// helper stderr. It is safe to carry through flattened transaction failures.
func SourceChangeDiagnostic(raw []byte) []byte {
	return sourceChangeDiagnosticWithPrefixes(raw)
}

func sourceChangeDiagnosticWithPrefixes(raw []byte, extraPrefixes ...string) []byte {
	if len(raw) > byteLimit {
		return nil
	}
	var found []byte
	for _, line := range bytes.Split(raw, []byte{'\n'}) {
		body, ok := matchSourceChangePrefix(line, extraPrefixes...)
		if !ok {
			continue
		}
		if found != nil || len(line)+1 > sourceChangeBytes {
			return nil
		}
		var evidence sourceChangeEvidence
		decoder := json.NewDecoder(bytes.NewReader(body))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&evidence) != nil || decoder.Decode(new(any)) != io.EOF {
			return nil
		}
		encoded, err := json.Marshal(evidence)
		if err != nil || !bytes.Equal(encoded, body) || evidence.Schema != sourceChangeSchema || (evidence.Phase != "capture" && evidence.Phase != "recheck") || !sourceHex(evidence.BeforeSHA256) || !sourceHex(evidence.AfterSHA256) || evidence.Changes < 1 || evidence.Changes > 32768 || len(evidence.Fields) == 0 || len(evidence.Fields) > sourceChangeFields || evidence.Changes < len(evidence.Fields) || evidence.Truncated != (evidence.Changes > len(evidence.Fields)) {
			return nil
		}
		for _, field := range evidence.Fields {
			if len(field.Field) > 4096 || !sourceFieldPath.MatchString(field.Field) || (field.BeforeSHA256 == "" && field.AfterSHA256 == "") || (field.BeforeSHA256 != "" && !sourceHex(field.BeforeSHA256)) || (field.AfterSHA256 != "" && !sourceHex(field.AfterSHA256)) {
				return nil
			}
			for _, context := range []*sourceContext{field.Before, field.After} {
				if context != nil && ((context.PathSHA256 == "" && context.Role == "") || (context.PathSHA256 != "" && !sourceHex(context.PathSHA256)) || (context.Role != "" && !sourceRole.MatchString(context.Role))) {
					return nil
				}
			}
		}
		found = append(append([]byte{}, line...), '\n')
	}
	return found
}
