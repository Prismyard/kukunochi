// Package nativehelperport implements the guard's retained helper boundary.
// Exact-version callers select the admitted operations; Python and zsh remain
// differential oracles, never a retry after a selected native operation fails.
// Observations remain cooperative, same-UID and point-in-time, not exclusion.
package nativehelperport

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/profile"
)

type object = map[string]any

const byteLimit = 1 << 20
const captureSchema = "bifrost.jj-config-source-capture.v2"
const resultSchema = "bifrost.jj-config-source-result.v2"
const claim = "cooperative-same-uid-point-in-time"

func pythonSpace(r rune) bool        { return unicode.IsSpace(r) || r >= 0x1c && r <= 0x1f }
func pythonFields(s string) []string { return strings.FieldsFunc(s, pythonSpace) }

// Refusal preserves the helper family, status and diagnostic independently of
// the guard's outer, command-specific refusal. Unsupported equivalence refuses.
type Refusal struct {
	Family, Code, Detail string
	Status               int
	sourceChange         []byte
	verbatim             bool
	semanticProfile      bool
}

func (e *Refusal) Error() string { return e.Detail }
func (e *Refusal) IsProtectionEval() bool {
	return e != nil && (e.Family == "JJ_PROTECTION_EVAL_REFUSED" || strings.HasSuffix(e.Family, "_JJ_PROTECTION_EVAL_REFUSED"))
}
func (e *Refusal) Diagnostic() []byte {
	if e.verbatim {
		return []byte(e.Family + ": " + e.Detail + "\n")
	}
	line := e.Family + ": "
	if e.Code != "" {
		line += e.Code + ": "
	}
	if e.semanticProfile {
		line += e.Detail
	} else {
		line += strings.Join(pythonFields(e.Detail), " ")
	}
	var b strings.Builder
	for _, r := range line {
		if r < 128 {
			b.WriteRune(r)
		} else if r <= 255 {
			fmt.Fprintf(&b, `\x%02x`, r)
		} else if r <= 65535 {
			fmt.Fprintf(&b, `\u%04x`, r)
		} else {
			fmt.Fprintf(&b, `\U%08x`, r)
		}
	}
	raw := []byte(b.String())

	if len(raw) > 640 && !e.semanticProfile {
		raw = append(raw[:637], '.', '.', '.')
	}
	raw = append(raw, '\n')
	if (e.Family == "JJ_CONFIG_SOURCE_REFUSED" || strings.HasSuffix(e.Family, "_JJ_CONFIG_SOURCE_REFUSED")) && e.Code == "SOURCE_CHANGED" {
		raw = append(raw, e.sourceChange...)
	}
	return raw
}
func configError(code, detail string) error {
	return &Refusal{Family: "JJ_CONFIG_SOURCE_REFUSED", Code: code, Detail: detail, Status: 1}
}
func dynamicError(code, detail string) error {
	return &Refusal{Family: "JJ_PROTECTION_EVAL_REFUSED", Code: code, Detail: detail, Status: 1}
}
func digest(b []byte) string     { d := sha256.Sum256(b); return hex.EncodeToString(d[:]) }
func pathDigest(p string) string { return digest([]byte(normpath(p))) }

// normpath retains POSIX's exactly-two-leading-slashes spelling, as Python does.
func normpath(p string) string {
	double := strings.HasPrefix(p, "//") && !strings.HasPrefix(p, "///")
	parts := []string{}
	for _, s := range strings.Split(p, "/") {
		switch s {
		case "", ".":
		case "..":
			if len(parts) > 0 {
				parts = parts[:len(parts)-1]
			}
		default:
			parts = append(parts, s)
		}
	}
	v := "/" + strings.Join(parts, "/")
	if double {
		v = "/" + v
	}
	return v
}
func canonical(v any) ([]byte, error) {
	var out bytes.Buffer
	var enc func(any) error
	quote := func(s string) error {
		if !utf8.ValidString(s) {
			return configError("UNSUPPORTED_ENCODING", "non-UTF-8 filesystem names require surrogateescape equivalence")
		}
		out.WriteByte('"')
		for _, r := range s {
			switch r {
			case '"', '\\':
				out.WriteByte('\\')
				out.WriteRune(r)
			case '\b':
				out.WriteString(`\b`)
			case '\f':
				out.WriteString(`\f`)
			case '\n':
				out.WriteString(`\n`)
			case '\r':
				out.WriteString(`\r`)
			case '\t':
				out.WriteString(`\t`)
			default:
				if r < 32 || r >= 127 {
					if r > 65535 {
						a, b := utf16.EncodeRune(r)
						fmt.Fprintf(&out, `\u%04x\u%04x`, a, b)
					} else {
						fmt.Fprintf(&out, `\u%04x`, r)
					}
				} else {
					out.WriteRune(r)
				}
			}
		}
		out.WriteByte('"')
		return nil
	}
	enc = func(v any) error {
		switch x := v.(type) {
		case nil:
			out.WriteString("null")
		case jsonFloat15:
			out.WriteString("15.0")
		case string:
			return quote(x)
		case bool:
			out.WriteString(strconv.FormatBool(x))
		case int:
			out.WriteString(strconv.Itoa(x))
		case int64:
			out.WriteString(strconv.FormatInt(x, 10))
		case uint32:
			out.WriteString(strconv.FormatUint(uint64(x), 10))
		case uint64:
			out.WriteString(strconv.FormatUint(x, 10))
		case json.Number:
			out.WriteString(string(x))
		case []any:
			out.WriteByte('[')
			for i, c := range x {
				if i > 0 {
					out.WriteByte(',')
				}
				if err := enc(c); err != nil {
					return err
				}
			}
			out.WriteByte(']')
		case []object:
			a := make([]any, len(x))
			for i := range x {
				a[i] = x[i]
			}
			return enc(a)
		case object:
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			out.WriteByte('{')
			for i, k := range keys {
				if i > 0 {
					out.WriteByte(',')
				}
				if err := quote(k); err != nil {
					return err
				}
				out.WriteByte(':')
				if err := enc(x[k]); err != nil {
					return err
				}
			}
			out.WriteByte('}')
		default:
			return fmt.Errorf("unsupported canonical value %T", v)
		}
		return nil
	}
	if err := enc(v); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
func emit(v any) ([]byte, error) {
	raw, err := canonical(v)
	if err != nil {
		return nil, err
	}
	if len(raw)+1 > byteLimit {
		return nil, configError("OUTPUT_OVERSIZE", "machine output exceeds its byte ceiling")
	}
	return append(raw, '\n'), nil
}
func profileID(p string) (string, error) {
	switch p {
	case "strict", "configure-bootstrap":
		return "bifrost.jj-protection-profile." + p + ".v2", nil
	}
	if ref, ok := RegistrarProfileRef(p); ok {
		return "bifrost.jj-protection-profile.registrar.v1:" + ref, nil
	}
	if primary, prefix, ok := ProtectedProfileLines(p); ok {
		return "bifrost.jj-protection-profile.lines.v1:" + primary + "|" + prefix, nil
	}
	return "", configError("PROFILE_INVALID", "profile must be strict or configure-bootstrap")
}

// ProtectedProfile binds both naming axes into config captures. The separator
// is outside the reference grammar, so different policies cannot alias.
func ProtectedProfile(primary, prefix string) (string, error) {
	p := "lines:" + primary + "|" + prefix
	if _, _, ok := ProtectedProfileLines(p); !ok {
		return "", configError("PROFILE_INVALID", "invalid protected-line policy")
	}
	return p, nil
}

func ProtectedProfileLines(p string) (primary, prefix string, ok bool) {
	raw, has := strings.CutPrefix(p, "lines:")
	primary, prefix, sep := strings.Cut(raw, "|")
	if !has || !sep || !strings.HasSuffix(prefix, "/") || strings.Contains(prefix, "|") {
		return "", "", false
	}
	return primary, prefix, (profile.ProtectedLines{Primary: primary, BoughPrefix: prefix}).Validate() == nil
}

// RegistrarProfile binds the complete configured bookmark into retained captures.
// The reference grammar matches the closed settings registrar grammar.
func RegistrarProfile(ref string) (string, error) {
	p := "registrar:" + ref
	if _, ok := RegistrarProfileRef(p); !ok {
		return "", configError("PROFILE_INVALID", "invalid registrar protected reference")
	}
	return p, nil
}

func RegistrarProfileRef(p string) (string, bool) {
	ref, ok := strings.CutPrefix(p, "registrar:")
	if !ok || len(ref) == 0 || len(ref) > 128 || strings.Contains(ref, "..") || strings.Contains(ref, "//") || strings.HasSuffix(ref, "/") {
		return "", false
	}
	for i, c := range ref {
		alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if !alnum && (i == 0 || c != '.' && c != '_' && c != '-' && c != '/') {
			return "", false
		}
	}
	return ref, true
}
func absolute(p, label string) error {
	if p == "" || !strings.HasPrefix(p, "/") || strings.ContainsRune(p, 0) {
		return configError("PATH_INVALID", label+" must be a non-empty absolute path")
	}
	return nil
}
