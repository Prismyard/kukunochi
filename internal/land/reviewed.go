package land

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"unicode/utf8"
)

// VerifyReviewedDigests records a supplied candidate table, not a human approval.
// Omission preserves the ordinary landing path. Both preflight and the locked
// candidate verifier use this same comparison against candidate file hashes.
func VerifyReviewedDigests(ctx context.Context, reader ReadOnly, repository, operation string, prepared Prepared) (string, error) {
	path := prepared.Request.ReviewedDigests
	if path == "" {
		return "", nil
	}
	if err := validatePath("reviewed-digests", path, nil); err != nil {
		return "", err
	}
	fingerprint, err := reader.Fingerprint(ctx, repository, operation, prepared.Request.Candidate, path)
	if err != nil {
		return "", reviewedFailure(path, "record is not readable at the candidate")
	}
	raw, err := reader.Query(ctx, repository, operation, "file", "show", "-r", "commit_id("+prepared.Request.Candidate+")", "--", reviewedLiteral(path))
	if err != nil {
		return "", reviewedFailure(path, "record is not readable at the candidate")
	}
	digest := sha256.Sum256(raw)
	observed := hex.EncodeToString(digest[:])
	if observed != fingerprint.SHA256 {
		return "", reviewedFailure(path, "record bytes differ from their candidate fingerprint")
	}
	rows, err := parseReviewedDigests(raw)
	if err != nil {
		return "", reviewedFailure(path, err.Error())
	}
	for _, row := range prepared.SHA256Rows {
		if row.Path == path {
			continue
		}
		if rows[row.Path] != row.SHA256 {
			return "", reviewedFailure(path, "missing or mismatched candidate digest for "+row.Path)
		}
	}
	return observed, nil
}

func reviewedFailure(path, message string) error {
	return refusedFix("reviewed-digests: "+message, Fix{Kind: "reviewed-digests", Path: path,
		Command: "update the optional candidate digest table with SHA-256 and repository-path rows for changed files, or omit --reviewed-digests"})
}

func reviewedLiteral(path string) string {
	var literal strings.Builder
	literal.WriteString(`root-file:"`)
	for index := 0; index < len(path); index++ {
		value := path[index]
		switch {
		case value == '\\' || value == '"':
			literal.WriteByte('\\')
			literal.WriteByte(value)
		case value < 0x20 || value == 0x7f:
			fmt.Fprintf(&literal, `\x%02x`, value)
		default:
			literal.WriteByte(value)
		}
	}
	literal.WriteByte('"')
	return literal.String()
}

func parseReviewedDigests(raw []byte) (map[string]string, error) {
	if !utf8.Valid(raw) {
		return nil, fmt.Errorf("record is not valid UTF-8")
	}
	lines := strings.Split(string(raw), "\n")
	rows := map[string]string{}
	for index, line := range lines {
		if !strings.HasPrefix(line, "|") {
			continue
		}
		cells := reviewedCells(line)
		if reviewedSeparator(cells) || index+1 < len(lines) && strings.HasPrefix(lines[index+1], "|") && reviewedSeparator(reviewedCells(lines[index+1])) {
			continue
		}
		if len(cells) < 2 {
			return nil, fmt.Errorf("table row %d needs digest and repository path", index+1)
		}
		digest, path := cells[0], cells[1]
		if len(digest) != 64 || !lowerHex(digest) {
			return nil, fmt.Errorf("table row %d digest must be 64 lowercase hexadecimal characters", index+1)
		}
		if err := validatePath("reviewed-digests row", path, nil); err != nil {
			return nil, err
		}
		if _, duplicate := rows[path]; duplicate {
			return nil, fmt.Errorf("duplicate digest row for %s", path)
		}
		rows[path] = digest
	}
	return rows, nil
}

func reviewedCells(line string) []string {
	line = strings.TrimSuffix(strings.TrimSpace(line), "|")
	cells := strings.Split(strings.TrimPrefix(line, "|"), "|")
	for index, cell := range cells {
		cell = strings.TrimSpace(cell)
		if len(cell) >= 2 && cell[0] == '`' && cell[len(cell)-1] == '`' {
			cell = cell[1 : len(cell)-1]
		}
		cells[index] = cell
	}
	return cells
}

func reviewedSeparator(cells []string) bool {
	if len(cells) < 2 {
		return false
	}
	for _, cell := range cells {
		if !strings.Contains(cell, "-") || strings.Trim(cell, "-:") != "" {
			return false
		}
	}
	return true
}
