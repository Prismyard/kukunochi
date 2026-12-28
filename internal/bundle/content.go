package bundle

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	maxConfigurationBytes = 1 << 20
	contentProbeBytes     = 8192
	maxJSONInspectionRows = 1 << 20
)

// Content recognition is bounded and does not decrypt, decompress or establish
// the absence of arbitrary secrets. Every blob is scanned for these explicit
// private-key, provider-token and URL-password shapes. Complete small UTF-8
// JSON/JSONL sensitive fields and dotenv-shaped documents receive credential
// inspection; unrelated JSON prose mentioning assignments is not credential
// data. Typed MCP environment/argv checks are separate and remain mandatory.
var secretShapes = []struct {
	rule    string
	literal []byte
	pattern *regexp.Regexp
}{
	{"PEM_PRIVATE_KEY", []byte("-----BEGIN "), regexp.MustCompile(`-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----[\r\n]+(?:(?:Proc-Type|DEK-Info):[^\r\n]*[\r\n]+)*[A-Za-z0-9+/=\r\n]{32,}`)},
	{"URL_USERINFO", []byte("://"), regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://[^\s/:@"'<>]+:[^\s/@"'<>]+@`)},
}

var providerTokenShape = regexp.MustCompile(`(?:^|[^A-Za-z0-9_])(?:sk-(?:(?:proj|svcacct)-|ant-(?:api|oat)[0-9]+-)?[A-Za-z0-9_-]{20,}|(?:gh[pousr]_|github_pat_)[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|xox[baprs]-[0-9A-Za-z-]{20,})`)

var providerTokenLiterals = [][]byte{
	[]byte("sk-"), []byte("ghp_"), []byte("gho_"), []byte("ghu_"), []byte("ghs_"), []byte("ghr_"),
	[]byte("github_pat_"), []byte("AKIA"), []byte("AIza"), []byte("xox"),
}

var credentialAssignment = regexp.MustCompile(`(?i)(?:^|[^a-z0-9_])(?:["']?)([a-z0-9_.-]*(?:api[_.-]?key|access[_.-]?token|refresh[_.-]?token|client[_.-]?secret|secret[_.-]?key|secret[_.-]?access[_.-]?key|private[_.-]?key|signing[_.-]?key|password|authorization))(?:["']?)[ \t]*[:=][ \t]*("[^"\r\n]*"|'[^'\r\n]*'|[^\s,;}\]"']+)`)
var referenceName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]*$`)

func normalizeCredentialField(name string) string {
	var stack [64]byte
	var buf []byte
	if len(name) <= len(stack) {
		buf = stack[:len(name)]
	} else {
		buf = make([]byte, len(name))
	}
	changed := false
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
			changed = true
		} else if c == '-' || c == '.' {
			c = '_'
			changed = true
		} else if c >= 0x80 {
			return strings.ToLower(strings.NewReplacer("-", "_", ".", "_").Replace(name))
		}
		buf[i] = c
	}
	if !changed {
		return name
	}
	return string(buf)
}

func credentialField(name string) bool {
	name = normalizeCredentialField(name)
	for _, suffix := range []string{"api_key", "apikey", "access_token", "accesstoken", "refresh_token", "refreshtoken", "client_secret", "clientsecret", "secret_key", "secretkey", "secret_access_key", "private_key", "privatekey", "signing_key", "signingkey", "password", "authorization"} {
		if name == suffix || strings.HasSuffix(name, "_"+suffix) {
			return true
		}
	}
	return false
}

func jsonCredentialField(name, value string, headers bool) bool {
	normalized := normalizeCredentialField(name)
	if normalized == "authorization" || strings.HasSuffix(normalized, "_authorization") {

		if headers {
			return true
		}
		text := strings.TrimSpace(value)
		boundary := strings.IndexAny(text, " \t")
		if boundary < 0 || strings.TrimSpace(text[boundary:]) == "" {
			return false
		}
		switch strings.ToLower(text[:boundary]) {
		case "basic", "bearer", "digest", "negotiate", "oauth":
			return true
		}
		return false
	}
	return credentialField(normalized)
}

func credentialReference(value string) bool {
	if value == "" || value == "REDACTED" || value == "[REDACTED]" || value == "<REDACTED>" {
		return true
	}
	if strings.HasPrefix(value, "Bearer ") {
		value = strings.TrimPrefix(value, "Bearer ")
	}
	if strings.HasPrefix(value, "${") && strings.HasSuffix(value, "}") {
		inside := value[2 : len(value)-1]
		inside = strings.TrimPrefix(strings.TrimPrefix(inside, "env:"), "input:")
		return referenceName.MatchString(inside)
	}
	return strings.HasPrefix(value, "$") && referenceName.MatchString(value[1:])
}

func scanSecretBytes(raw []byte, previous *byte) error {
	for _, shape := range secretShapes {
		if bytes.Contains(raw, shape.literal) && shape.pattern.Match(raw) {
			return errors.New("SECRET_CONTENT:" + shape.rule)
		}
	}
	if previous != nil {

		prefixed := make([]byte, 0, len(raw)+2)
		prefixed = append(prefixed, 'x', *previous)
		raw = append(prefixed, raw...)
	}
	for _, literal := range providerTokenLiterals {
		if bytes.Contains(raw, literal) {
			if providerTokenShape.Match(raw) {
				return errors.New("SECRET_CONTENT:PROVIDER_TOKEN")
			}
			break
		}
	}
	return nil
}

func scanCredentialAssignments(raw []byte) error {
	for _, location := range credentialAssignment.FindAllSubmatchIndex(raw, -1) {
		key := string(raw[location[2]:location[3]])
		if !credentialField(key) {
			continue
		}
		valueEnd := location[5]
		value := string(raw[location[4]:valueEnd])
		if strings.HasPrefix(value, "${") && valueEnd < len(raw) && raw[valueEnd] == '}' {
			valueEnd++
			for valueEnd < len(raw) && !strings.ContainsRune(" \t\r\n,;}]\"'", rune(raw[valueEnd])) {
				valueEnd++
			}
			value = string(raw[location[4]:valueEnd])
		}
		if value == "true" || value == "false" || value == "null" {
			continue
		}
		if len(value) >= 2 && (value[0] == '"' && value[len(value)-1] == '"' || value[0] == '\'' && value[len(value)-1] == '\'') {
			var decoded string
			if value[0] == '"' && json.Unmarshal([]byte(value), &decoded) == nil {
				value = decoded
			} else {
				value = value[1 : len(value)-1]
			}
		}
		if !credentialReference(value) {
			return errors.New("INLINE_CREDENTIAL:ASSIGNMENT")
		}
	}
	return nil
}

func inspectDotenvCredentials(raw []byte) error {
	lines := bytes.Split(raw, []byte{'\n'})
	assignments := []string{}
	for _, line := range lines {
		text := strings.TrimSpace(string(line))
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		text = strings.TrimPrefix(text, "export ")
		key, _, ok := strings.Cut(text, "=")
		if !ok || !environmentName.MatchString(strings.TrimSpace(key)) {
			return nil
		}
		var quote byte
		for index := 0; index < len(text); index++ {
			ch := text[index]
			if quote == '"' && ch == '\\' {
				index++
				continue
			}
			if quote != 0 {
				if ch == quote {
					quote = 0
				}
			} else if ch == '"' || ch == '\'' {
				quote = ch
			} else if ch == '#' && index > 0 && (text[index-1] == ' ' || text[index-1] == '\t') {
				text = text[:index]
				break
			}
		}
		if quote != 0 {
			return nil
		}
		assignments = append(assignments, text)
	}
	if len(assignments) != 0 {
		if err := scanCredentialAssignments([]byte(strings.Join(assignments, "\n"))); err != nil {
			return errors.New("INLINE_CREDENTIAL:DOTENV_ASSIGNMENT")
		}
	}
	return nil
}

func inspectJSONCredentials(raw []byte) error {
	raw = bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf})
	trimmed := bytes.TrimLeft(raw, " \t\n\r")
	if len(trimmed) == 0 {
		return nil
	}
	switch trimmed[0] {
	case '{', '[', '"', '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 't', 'f', 'n':
	default:
		return nil
	}
	complete := json.NewDecoder(bytes.NewReader(trimmed))
	values := 0
	for {
		var value json.RawMessage
		if err := complete.Decode(&value); err == io.EOF {
			break
		} else if err != nil {
			return nil
		}
		values++
	}
	if values == 0 {
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	rows := 0
	var credentialErr error
	remember := func(err error) {
		if err != nil && credentialErr == nil {
			credentialErr = err
		}
	}
	var visit func(string, bool, int) error
	visit = func(key string, headers bool, depth int) error {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		rows++
		if depth > 10000 || rows > maxJSONInspectionRows {
			return errors.New("JSON_INSPECTION_LIMIT")
		}
		if text, ok := token.(string); ok {
			if jsonCredentialField(key, text, headers) && !credentialReference(text) {
				remember(errors.New("INLINE_CREDENTIAL:JSON_SENSITIVE_FIELD"))
			}
			remember(scanSecretBytes([]byte(text), nil))
			return nil
		}
		delimiter, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		switch delimiter {
		case '{':
			childHeaders := strings.EqualFold(key, "headers") || strings.EqualFold(key, "http_headers")
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return err
				}
				name, ok := keyToken.(string)
				if !ok {
					return errors.New("malformed JSON object")
				}
				if err := visit(name, childHeaders, depth+1); err != nil {
					return err
				}
			}
		case '[':
			for decoder.More() {
				if err := visit(key, headers, depth+1); err != nil {
					return err
				}
			}
		default:
			return errors.New("malformed JSON delimiter")
		}
		_, err = decoder.Token()
		return err
	}
	for {
		err := visit("", false, 0)
		if err == nil {
			continue
		}
		if err == io.EOF {
			return credentialErr
		}
		if err.Error() == "JSON_INSPECTION_LIMIT" {
			return err
		}

		break
	}

	return nil
}

// validateContent is shared by the Git-object publisher and VerifyTree, which
// Extract must pass before success. Errors contain only paths and rule names.
func validateContent(ctx context.Context, entry Entry, input io.Reader) (int64, error) {
	refuse := func(reason string) (int64, error) {
		return 0, fmt.Errorf("%w: content %q: %s", ErrBundle, entry.Path, reason)
	}
	configuration := selectedConfiguration(entry.Path)
	if configuration != "" && entry.Mode != "100644" {
		return refuse("CONFIG_NOT_REGULAR_NONEXECUTABLE")
	}
	var captured bytes.Buffer
	capture := true
	var count int64
	probe := []byte{}
	var probePrevious byte
	var previous *byte
	chunk := make([]byte, 32768)
	for {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		n, readErr := input.Read(chunk)
		if n > 0 {
			count += int64(n)
			if entry.Mode == "120000" && count > MaxPathBytes {
				return refuse("SYMLINK_BYTE_LIMIT")
			}
			if capture {
				if count > maxConfigurationBytes {
					if configuration != "" {
						return refuse("CONFIG_BYTE_LIMIT")
					}
					capture = false
					captured.Reset()
				} else {
					_, _ = captured.Write(chunk[:n])
				}
			}
			probe = append(probe, chunk[:n]...)
			if err := scanSecretBytes(probe, previous); err != nil {
				return refuse(err.Error())
			}
			if len(probe) > contentProbeBytes {
				start := len(probe) - contentProbeBytes
				probePrevious = probe[start-1]
				previous = &probePrevious
				copy(probe, probe[start:])
				probe = probe[:contentProbeBytes]
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return 0, readErr
		}
		if n == 0 {
			return refuse("CONTENT_READER_NO_PROGRESS")
		}
	}
	if err := scanSecretBytes(probe, previous); err != nil {
		return refuse(err.Error())
	}
	if entry.Mode == "120000" && !safeLink(entry.Path, string(probe)) {
		return refuse("UNSAFE_SYMLINK")
	}
	if capture && utf8.Valid(captured.Bytes()) {
		if err := inspectJSONCredentials(captured.Bytes()); err != nil {
			return refuse(err.Error())
		}
		if err := inspectDotenvCredentials(captured.Bytes()); err != nil {
			return refuse(err.Error())
		}
	}
	if configuration != "" {
		if err := validateConfiguration(configuration, captured.Bytes()); err != nil {
			return refuse(err.Error())
		}
	}
	return count, nil
}

// validateContentBytes is the zero-copy path for in-memory Git blobs in Build.
func validateContentBytes(ctx context.Context, entry Entry, raw []byte) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	refuse := func(reason string) (int64, error) {
		return 0, fmt.Errorf("%w: content %q: %s", ErrBundle, entry.Path, reason)
	}
	configuration := selectedConfiguration(entry.Path)
	if configuration != "" && entry.Mode != "100644" {
		return refuse("CONFIG_NOT_REGULAR_NONEXECUTABLE")
	}
	count := int64(len(raw))
	if entry.Mode == "120000" && count > MaxPathBytes {
		return refuse("SYMLINK_BYTE_LIMIT")
	}
	if configuration != "" && count > maxConfigurationBytes {
		return refuse("CONFIG_BYTE_LIMIT")
	}
	if err := scanSecretBytes(raw, nil); err != nil {
		return refuse(err.Error())
	}
	if entry.Mode == "120000" && !safeLink(entry.Path, string(raw)) {
		return refuse("UNSAFE_SYMLINK")
	}
	if count <= maxConfigurationBytes && utf8.Valid(raw) {
		if err := inspectJSONCredentials(raw); err != nil {
			return refuse(err.Error())
		}
		if err := inspectDotenvCredentials(raw); err != nil {
			return refuse(err.Error())
		}
	}
	if configuration != "" {
		if err := validateConfiguration(configuration, raw); err != nil {
			return refuse(err.Error())
		}
	}
	return count, ctx.Err()
}
