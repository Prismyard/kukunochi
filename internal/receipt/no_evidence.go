// Package receipt owns read-only receipt-root observations.
package receipt

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
)

const NoLocalEvidence = "NO_LOCAL_EVIDENCE"

var ErrUnsupportedEvidence = errors.New("receipt state requires validators outside the no-local-evidence slice")

var ErrTerminalProjection = errors.New("validated terminal receipt cannot be projected")

// TerminalProjection is the read-only subset of one validator-accepted
// trunk-generation pair needed by downstream observers. It carries no
// authority and makes no statement about the current repository.
type TerminalProjection struct {
	SchemaVersion      int                   `json:"schema_version"`
	State              string                `json:"state"`
	TransactionID      string                `json:"transaction_id"`
	Candidate          string                `json:"candidate"`
	CandidateBookmarks []string              `json:"candidate_bookmarks"`
	QualifiedOperation string                `json:"qualified_operation"`
	FinalOperation     string                `json:"final_operation"`
	Expected           TerminalExpected      `json:"expected"`
	DefaultTarget      TerminalDefaultTarget `json:"default_target"`
	Intent             TerminalIntent        `json:"intent"`
}

type TerminalExpected struct {
	CallerTarget  string `json:"caller_target"`
	DefaultTarget string `json:"default_target"`
}

type TerminalDefaultTarget struct {
	Before string `json:"before"`
	After  string `json:"after"`
}

type TerminalIntent struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type projectionObject map[string]json.RawMessage

// ProjectTerminal extracts typed fields from a trunk-generation receipt pair
// that the guard validator has already accepted. The checks here only make
// projection fail closed when its required JSON shape is unavailable; they do
// not replace receipt validation, authenticate the intent digest, or decide
// whether a terminal state is admissible.
func ProjectTerminal(intentBytes, terminalBytes []byte) (TerminalProjection, error) {
	intent, err := decodeProjectionObject(intentBytes, "intent JSON shape")
	if err != nil {
		return TerminalProjection{}, err
	}
	terminal, err := decodeProjectionObject(terminalBytes, "terminal JSON shape")
	if err != nil {
		return TerminalProjection{}, err
	}
	intentSchema, err := projectionString(intent, "schema", "intent.schema")
	if err != nil {
		return TerminalProjection{}, err
	}
	terminalSchema, err := projectionString(terminal, "schema", "terminal.schema")
	if err != nil {
		return TerminalProjection{}, err
	}
	version, ok := terminalSchemaVersion(intentSchema, terminalSchema)
	if !ok {
		return TerminalProjection{}, projectionError("schema pair", nil)
	}
	projection := TerminalProjection{SchemaVersion: version}
	if projection.State, err = projectionString(terminal, "state", "terminal.state"); err != nil {
		return TerminalProjection{}, err
	}
	if projection.TransactionID, err = projectionString(terminal, "transaction_id", "terminal.transaction_id"); err != nil {
		return TerminalProjection{}, err
	}
	if projection.Candidate, err = projectionString(terminal, "candidate", "terminal.candidate"); err != nil {
		return TerminalProjection{}, err
	}
	if projection.CandidateBookmarks, err = projectionStrings(terminal, "candidate_bookmarks", "terminal.candidate_bookmarks"); err != nil {
		return TerminalProjection{}, err
	}
	if projection.QualifiedOperation, err = projectionString(terminal, "qualified_operation", "terminal.qualified_operation"); err != nil {
		return TerminalProjection{}, err
	}
	if projection.FinalOperation, err = projectionString(terminal, "final_operation", "terminal.final_operation"); err != nil {
		return TerminalProjection{}, err
	}
	expected, err := projectionNestedObject(terminal, "expected", "terminal.expected")
	if err != nil {
		return TerminalProjection{}, err
	}
	if projection.Expected.CallerTarget, err = projectionString(expected, "caller_target", "terminal.expected.caller_target"); err != nil {
		return TerminalProjection{}, err
	}
	if projection.Expected.DefaultTarget, err = projectionString(expected, "default_target", "terminal.expected.default_target"); err != nil {
		return TerminalProjection{}, err
	}
	defaultTarget, err := projectionNestedObject(terminal, "default_target", "terminal.default_target")
	if err != nil {
		return TerminalProjection{}, err
	}
	if projection.DefaultTarget.Before, err = projectionString(defaultTarget, "before", "terminal.default_target.before"); err != nil {
		return TerminalProjection{}, err
	}
	if projection.DefaultTarget.After, err = projectionString(defaultTarget, "after", "terminal.default_target.after"); err != nil {
		return TerminalProjection{}, err
	}
	intentBinding, err := projectionNestedObject(terminal, "intent", "terminal.intent")
	if err != nil {
		return TerminalProjection{}, err
	}
	if projection.Intent.Path, err = projectionString(intentBinding, "path", "terminal.intent.path"); err != nil {
		return TerminalProjection{}, err
	}
	if projection.Intent.SHA256, err = projectionString(intentBinding, "sha256", "terminal.intent.sha256"); err != nil {
		return TerminalProjection{}, err
	}
	return projection, nil
}

func decodeProjectionObject(raw []byte, field string) (projectionObject, error) {
	var object projectionObject
	if err := json.Unmarshal(raw, &object); err != nil {
		return nil, projectionError(field, err)
	}
	if object == nil {
		return nil, projectionError(field, nil)
	}
	return object, nil
}

func projectionNestedObject(object projectionObject, key, field string) (projectionObject, error) {
	raw, ok := object[key]
	trimmed := bytes.TrimSpace(raw)
	if !ok || len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, projectionError(field, nil)
	}
	return decodeProjectionObject(trimmed, field)
}

func projectionString(object projectionObject, key, field string) (string, error) {
	raw, ok := object[key]
	trimmed := bytes.TrimSpace(raw)
	if !ok || len(trimmed) == 0 || trimmed[0] != '"' {
		return "", projectionError(field, nil)
	}
	var value string
	if err := json.Unmarshal(trimmed, &value); err != nil || value == "" {
		return "", projectionError(field, err)
	}
	return value, nil
}

func projectionStrings(object projectionObject, key, field string) ([]string, error) {
	raw, ok := object[key]
	trimmed := bytes.TrimSpace(raw)
	if !ok || len(trimmed) == 0 || trimmed[0] != '[' {
		return nil, projectionError(field, nil)
	}
	elements := []json.RawMessage{}
	if err := json.Unmarshal(trimmed, &elements); err != nil {
		return nil, projectionError(field, err)
	}
	values := make([]string, len(elements))
	for index, element := range elements {
		element = bytes.TrimSpace(element)
		if len(element) == 0 || element[0] != '"' {
			return nil, projectionError(fmt.Sprintf("%s[%d]", field, index), nil)
		}
		if err := json.Unmarshal(element, &values[index]); err != nil {
			return nil, projectionError(fmt.Sprintf("%s[%d]", field, index), err)
		}
	}
	return values, nil
}

func terminalSchemaVersion(intentSchema, terminalSchema string) (int, bool) {
	switch {
	case intentSchema == "bifrost.trunk-generation-intent.v2" && terminalSchema == "bifrost.trunk-generation-receipt.v2":
		return 2, true
	case intentSchema == "bifrost.trunk-generation-intent.v3" && terminalSchema == "bifrost.trunk-generation-receipt.v3":
		return 3, true
	case intentSchema == "bifrost.trunk-generation-intent.v4" && terminalSchema == "bifrost.trunk-generation-receipt.v4":
		return 4, true
	default:
		return 0, false
	}
}

func projectionError(field string, cause error) error {
	if cause != nil {
		return fmt.Errorf("%w: %s: %v", ErrTerminalProjection, field, cause)
	}
	return fmt.Errorf("%w: %s", ErrTerminalProjection, field)
}

// ScanNoLocalEvidence implements only the closed absence branch. Unrelated
// files (including .generation.lock) are ignored exactly as G's two qualified
// globs ignore them. Any intent/terminal file, an invalid root, or an unreadable
// listing fails closed for the caller before audit stdout is emitted.
func ScanNoLocalEvidence(root string) (string, error) {
	return scanNoLocalEvidence(root, nil)
}

// scanNoLocalEvidence's hook is a deterministic test seam at the only
// pathname-to-descriptor transition. Production always passes nil.
func scanNoLocalEvidence(root string, beforeOpen func()) (string, error) {
	info, err := os.Lstat(root)
	if errors.Is(err, os.ErrNotExist) {
		return NoLocalEvidence, nil
	}
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return "", ErrUnsupportedEvidence
	}
	if beforeOpen != nil {
		beforeOpen()
	}
	descriptor, err := syscall.Open(root, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return "", ErrUnsupportedEvidence
	}
	directory := os.NewFile(uintptr(descriptor), root)
	opened, statErr := directory.Stat()
	if statErr != nil || !opened.IsDir() || !os.SameFile(info, opened) {
		_ = directory.Close()
		return "", ErrUnsupportedEvidence
	}
	names, readErr := directory.Readdirnames(-1)
	closeErr := directory.Close()
	if readErr != nil || closeErr != nil {
		return "", ErrUnsupportedEvidence
	}
	for _, name := range names {
		if strings.HasSuffix(name, ".intent.json") || strings.HasSuffix(name, ".terminal.json") {
			return "", ErrUnsupportedEvidence
		}
	}
	return NoLocalEvidence, nil
}
