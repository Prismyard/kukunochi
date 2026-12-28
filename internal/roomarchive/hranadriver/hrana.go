// Package hranadriver provides a stdlib-only Hrana v2/v3 over HTTPS
// database/sql driver for opt-in remote archive mirrors (libsql:// and https://).
//
// Remote endpoints are strictly after-commit mirrors/outboxes and are never
// local archive authority. Every SQL statement is checked against the closed
// room-archive SQL subset before any network request is issued.
package hranadriver

import (
	"database/sql/driver"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Sentinel errors returned by hranadriver.
var (
	ErrInvalidConfig    = errors.New("hranadriver: invalid configuration")
	ErrSQLNotAllowed    = errors.New("hranadriver: SQL statement outside archive subset")
	ErrAuthFailed       = errors.New("hranadriver: remote authentication failed")
	ErrResponseTooLarge = errors.New("hranadriver: remote response exceeded size cap")
	ErrProtocol         = errors.New("hranadriver: protocol error")
	ErrInvalidBaseURL   = errors.New("hranadriver: untrusted or mismatched server base_url")
)

const (
	// DefaultMaxResponseBytes caps any single HTTP pipeline response body (16 MiB).
	DefaultMaxResponseBytes int64 = 16 << 20
	// DefaultTimeout is the default per-request HTTP timeout.
	DefaultTimeout = 30 * time.Second
	// maxArchiveSQLLen bounds any single SQL statement sent over Hrana.
	maxArchiveSQLLen = 16 << 10
)

type pipelineRequest struct {
	Baton    string        `json:"baton,omitempty"`
	Requests []streamEntry `json:"requests"`
}

type streamEntry struct {
	Type string     `json:"type"`
	Stmt *hranaStmt `json:"stmt,omitempty"`
}

type hranaStmt struct {
	SQL       string          `json:"sql"`
	Args      []hranaValue    `json:"args,omitempty"`
	NamedArgs []hranaNamedArg `json:"named_args,omitempty"`
	WantRows  bool            `json:"want_rows"`
}

type hranaNamedArg struct {
	Name  string     `json:"name"`
	Value hranaValue `json:"value"`
}

type hranaValue struct {
	Type   string `json:"type"`
	Value  any    `json:"value,omitempty"`
	Base64 string `json:"base64,omitempty"`
}

type pipelineResponse struct {
	Baton   string         `json:"baton"`
	BaseURL string         `json:"base_url"`
	Results []streamResult `json:"results"`
}

type streamResult struct {
	Type     string          `json:"type"`
	Response *streamResponse `json:"response,omitempty"`
	Error    *hranaError     `json:"error,omitempty"`
}

type streamResponse struct {
	Type   string      `json:"type"`
	Result *stmtResult `json:"result,omitempty"`
}

type stmtResult struct {
	Cols             []hranaCol     `json:"cols"`
	Rows             [][]hranaValue `json:"rows"`
	AffectedRowCount int64          `json:"affected_row_count"`
	LastInsertRowID  any            `json:"last_insert_rowid"`
}

type hranaCol struct {
	Name     string `json:"name"`
	DeclType string `json:"decltype,omitempty"`
}

type hranaError struct {
	Message string `json:"message"`
	Code    string `json:"code,omitempty"`
}

// ValidateEndpoint validates raw, rejects credentials/query/fragment/unsafe
// schemes, maps libsql:// to https://, and returns the canonical HTTP base URL
// alongside its sanitized display form.
func ValidateEndpoint(raw string, allowLoopbackHTTP bool) (httpBase string, sanitized string, err error) {
	if raw == "" || len(raw) > 512 || !utf8.ValidString(raw) || strings.ContainsAny(raw, " \t\r\n\x00") {
		return "", "", fmt.Errorf("%w: invalid endpoint", ErrInvalidConfig)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Hostname() == "" {
		return "", "", fmt.Errorf("%w: endpoint requires scheme and host", ErrInvalidConfig)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", "", fmt.Errorf("%w: endpoint must not contain userinfo, query, or fragment", ErrInvalidConfig)
	}
	scheme := strings.ToLower(u.Scheme)
	httpScheme := scheme
	switch scheme {
	case "libsql":
		httpScheme = "https"
	case "https":
	case "http":
		if !allowLoopbackHTTP || !isLoopbackHost(u.Hostname()) {
			return "", "", fmt.Errorf("%w: plaintext http:// refused for non-loopback host", ErrInvalidConfig)
		}
	default:
		return "", "", fmt.Errorf("%w: unsupported endpoint scheme %q", ErrInvalidConfig, u.Scheme)
	}
	host := strings.ToLower(u.Host)
	cleanPath := strings.TrimRight(u.EscapedPath(), "/")
	return httpScheme + "://" + host + cleanPath, scheme + "://" + host + cleanPath, nil
}

func validateStickyBaseURL(originalBase, candidate string, allowLoopbackHTTP bool) (string, error) {
	if candidate == "" {
		return originalBase, nil
	}
	nextBase, _, err := ValidateEndpoint(candidate, allowLoopbackHTTP)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidBaseURL, err)
	}
	origURL, err := url.Parse(originalBase)
	if err != nil {
		return "", ErrInvalidBaseURL
	}
	nextURL, err := url.Parse(nextBase)
	if err != nil {
		return "", ErrInvalidBaseURL
	}
	if origURL.Scheme == "https" && nextURL.Scheme != "https" {
		return "", fmt.Errorf("%w: scheme downgrade from https to %s refused", ErrInvalidBaseURL, nextURL.Scheme)
	}
	if !strings.EqualFold(origURL.Host, nextURL.Host) {
		return "", fmt.Errorf("%w: host mismatch (%s != %s)", ErrInvalidBaseURL, nextURL.Host, origURL.Host)
	}
	return nextBase, nil
}

func isLoopbackHost(host string) bool {
	switch strings.ToLower(host) {
	case "127.0.0.1", "::1", "localhost":
		return true
	default:
		return false
	}
}

func encodeNamedValues(args []driver.NamedValue) ([]hranaValue, []hranaNamedArg, error) {
	var pos []hranaValue
	var named []hranaNamedArg
	for _, nv := range args {
		hv, err := encodeDriverValue(nv.Value)
		if err != nil {
			return nil, nil, err
		}
		if nv.Name != "" {
			named = append(named, hranaNamedArg{Name: nv.Name, Value: hv})
		} else {
			pos = append(pos, hv)
		}
	}
	return pos, named, nil
}

func encodeDriverValue(v driver.Value) (hranaValue, error) {
	switch x := v.(type) {
	case nil:
		return hranaValue{Type: "null"}, nil
	case int64:
		return hranaValue{Type: "integer", Value: strconv.FormatInt(x, 10)}, nil
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return hranaValue{}, fmt.Errorf("%w: non-finite float parameter", ErrProtocol)
		}
		return hranaValue{Type: "float", Value: x}, nil
	case bool:
		if x {
			return hranaValue{Type: "integer", Value: "1"}, nil
		}
		return hranaValue{Type: "integer", Value: "0"}, nil
	case string:
		if !utf8.ValidString(x) || strings.IndexByte(x, 0) >= 0 {
			return hranaValue{}, fmt.Errorf("%w: invalid UTF-8 or NUL in text parameter", ErrProtocol)
		}
		return hranaValue{Type: "text", Value: x}, nil
	case []byte:
		return hranaValue{Type: "blob", Base64: base64.StdEncoding.EncodeToString(x)}, nil
	case time.Time:
		return hranaValue{Type: "text", Value: x.UTC().Format(time.RFC3339Nano)}, nil
	default:
		return hranaValue{}, fmt.Errorf("%w: unsupported parameter type %T", ErrProtocol, v)
	}
}

func decodeHranaValue(hv hranaValue) (driver.Value, error) {
	switch hv.Type {
	case "null":
		return nil, nil
	case "integer":
		switch raw := hv.Value.(type) {
		case string:
			return strconv.ParseInt(raw, 10, 64)
		case json.Number:
			return raw.Int64()
		case float64:
			return int64(raw), nil
		default:
			return nil, fmt.Errorf("%w: invalid integer value %T", ErrProtocol, hv.Value)
		}
	case "float":
		switch raw := hv.Value.(type) {
		case float64:
			return raw, nil
		case json.Number:
			return raw.Float64()
		default:
			return nil, fmt.Errorf("%w: invalid float value %T", ErrProtocol, hv.Value)
		}
	case "text":
		s, ok := hv.Value.(string)
		if !ok {
			return nil, fmt.Errorf("%w: invalid text value %T", ErrProtocol, hv.Value)
		}
		return s, nil
	case "blob":
		b, err := base64.StdEncoding.DecodeString(hv.Base64)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid blob base64: %v", ErrProtocol, err)
		}
		return b, nil
	default:
		return nil, fmt.Errorf("%w: unknown hrana value type %q", ErrProtocol, hv.Type)
	}
}

func parseLastInsertRowID(v any) (int64, error) {
	switch raw := v.(type) {
	case nil:
		return 0, nil
	case string:
		if raw == "" {
			return 0, nil
		}
		return strconv.ParseInt(raw, 10, 64)
	case json.Number:
		return raw.Int64()
	case float64:
		return int64(raw), nil
	default:
		return 0, fmt.Errorf("%w: invalid last_insert_rowid %T", ErrProtocol, v)
	}
}

var allowedArchiveTables = map[string]bool{
	"archive_schema_migrations": true,
	"archive_records":           true,
	"archive_conflicts":         true,
	"archive_prune_log":         true,
	"archive_epochs":            true,
	"archive_remote_receipts":   true,
}

// validateArchiveSQL enforces that query belongs to the closed room-archive
// SQL subset and rejects multi-statement injection, comments, PRAGMAs, ATTACH,
// DROP, ALTER, or non-archive table targets.
func validateArchiveSQL(query string) error {
	if len(query) == 0 || len(query) > maxArchiveSQLLen || !utf8.ValidString(query) || strings.IndexByte(query, 0) >= 0 {
		return ErrSQLNotAllowed
	}
	stripped, ok := stripSingleQuotedLiterals(query)
	if !ok {
		return ErrSQLNotAllowed
	}
	if strings.Contains(stripped, ";") || strings.Contains(stripped, "--") || strings.Contains(stripped, "/*") || strings.Contains(stripped, "*/") {
		return ErrSQLNotAllowed
	}
	norm := strings.Join(strings.Fields(strings.TrimSpace(stripped)), " ")
	upper := strings.ToUpper(norm)
	if upper == "" {
		return ErrSQLNotAllowed
	}
	for _, banned := range []string{"PRAGMA", "ATTACH", "DETACH", "DROP ", "ALTER ", "VACUUM", "REINDEX", "TRIGGER", "REPLACE INTO"} {
		if strings.Contains(upper, banned) {
			return ErrSQLNotAllowed
		}
	}
	fields := strings.Fields(upper)
	switch {
	case upper == "BEGIN" || upper == "COMMIT" || upper == "ROLLBACK" || upper == "SELECT 1":
		return nil
	case strings.HasPrefix(upper, "CREATE TABLE IF NOT EXISTS ") && len(fields) >= 6:
		tbl := strings.ToLower(strings.TrimSuffix(fields[5], "("))
		if allowedArchiveTables[tbl] {
			return nil
		}
	case strings.HasPrefix(upper, "CREATE INDEX IF NOT EXISTS ") && len(fields) >= 8 && fields[6] == "ON":
		idx := strings.ToLower(fields[5])
		tbl := strings.ToLower(strings.TrimSuffix(fields[7], "("))
		if strings.HasPrefix(idx, "idx_archive_") && allowedArchiveTables[tbl] {
			return nil
		}
	case strings.HasPrefix(upper, "INSERT INTO ") && len(fields) >= 3:
		tbl := strings.ToLower(strings.TrimSuffix(fields[2], "("))
		if allowedArchiveTables[tbl] {
			return nil
		}
	case strings.HasPrefix(upper, "INSERT OR IGNORE INTO ") && len(fields) >= 5:
		tbl := strings.ToLower(strings.TrimSuffix(fields[4], "("))
		if allowedArchiveTables[tbl] {
			return nil
		}
	case strings.HasPrefix(upper, "UPDATE ARCHIVE_EPOCHS SET "):
		return nil
	case strings.HasPrefix(upper, "DELETE FROM ARCHIVE_RECORDS WHERE "):
		return nil
	case strings.HasPrefix(upper, "SELECT "):
		if selectTargetsOnlyArchiveTables(fields) {
			return nil
		}
	}
	return fmt.Errorf("%w: refused statement", ErrSQLNotAllowed)
}

func selectTargetsOnlyArchiveTables(upperFields []string) bool {
	sawFrom := false
	for i := 0; i < len(upperFields); i++ {
		if upperFields[i] == "FROM" || upperFields[i] == "JOIN" {
			if i+1 >= len(upperFields) {
				return false
			}
			rawTarget := upperFields[i+1]
			if strings.HasPrefix(rawTarget, "(") || strings.HasSuffix(rawTarget, ",") {
				return false
			}
			tbl := strings.ToLower(strings.TrimRight(rawTarget, ")"))
			if !allowedArchiveTables[tbl] {
				return false
			}
			if i+2 < len(upperFields) && strings.HasSuffix(upperFields[i+2], ",") {
				return false
			}
			sawFrom = true
		}
	}
	return sawFrom
}

// stripSingleQuotedLiterals replaces SQL single-quoted literals with ” while
// rejecting unclosed string literals.
func stripSingleQuotedLiterals(q string) (string, bool) {
	var out strings.Builder
	out.Grow(len(q))
	inStr := false
	for i := 0; i < len(q); i++ {
		c := q[i]
		if !inStr {
			if c == '\'' {
				inStr = true
				out.WriteString("''")
			} else {
				out.WriteByte(c)
			}
			continue
		}
		if c == '\'' {
			if i+1 < len(q) && q[i+1] == '\'' {
				i++
				continue
			}
			inStr = false
		}
	}
	if inStr {
		return "", false
	}
	return out.String(), true
}

func redactToken(msg, token string) string {
	if token == "" {
		return msg
	}
	return strings.ReplaceAll(msg, token, "[REDACTED]")
}
