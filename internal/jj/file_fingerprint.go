package jj

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/helpers"
)

const (
	FingerprintLiteralStage = "literal"
	FingerprintReadStage    = "read"
)

var errFingerprintOverflow = errors.New("file fingerprint byte count overflow")

// FileFingerprint describes only bytes read at the declared repository
// operation. It is not review evidence or a claim about a materialized file.
type FileFingerprint struct {
	SHA256      string
	Bytes       uint64
	ContainsNUL bool
}

// FingerprintError separates exact-literal refusal from a subsequent file-read
// failure and retains the actual child exit and diagnostic bytes.
type FingerprintError struct {
	Stage  string
	Exit   int
	Stderr []byte
	Err    error
}

func (e *FingerprintError) Error() string {
	return fmt.Sprintf("pinned file fingerprint %s failed: %v", e.Stage, e.Err)
}

func (e *FingerprintError) Unwrap() error { return e.Err }

type fileFingerprintWriter struct {
	digest      hash.Hash
	bytes       uint64
	containsNUL bool
}

func (w *fileFingerprintWriter) Write(raw []byte) (int, error) {
	if uint64(len(raw)) > ^uint64(0)-w.bytes {
		return 0, errFingerprintOverflow
	}
	n, err := w.digest.Write(raw)
	if n > 0 {
		w.bytes += uint64(n)
		w.containsNUL = w.containsNUL || bytes.IndexByte(raw[:n], 0) >= 0
	}
	return n, err
}

func fingerprintLiteral(repoPath string) (string, error) {
	if repoPath == "" || !utf8.ValidString(repoPath) || strings.IndexByte(repoPath, 0) >= 0 || strings.HasPrefix(repoPath, "/") {
		return "", errors.New("repository path is not a nonempty UTF-8 relative file path")
	}
	for _, component := range strings.Split(repoPath, "/") {
		if component == "" || component == "." || component == ".." {
			return "", errors.New("repository path contains an empty or dot component")
		}
	}
	const hexadecimal = "0123456789abcdef"
	var literal strings.Builder
	literal.WriteString(`root-file:"`)
	for index := 0; index < len(repoPath); index++ {
		value := repoPath[index]
		switch {
		case value == '\\' || value == '"':
			literal.WriteByte('\\')
			literal.WriteByte(value)
		case value < 0x20 || value == 0x7f:
			literal.WriteString(`\x`)
			literal.WriteByte(hexadecimal[value>>4])
			literal.WriteByte(hexadecimal[value&15])
		default:
			literal.WriteByte(value)
		}
	}
	literal.WriteByte('"')
	return literal.String(), nil
}

func fingerprintFailure(stage string, result helpers.ProcessResult, err error) error {
	if err == nil {
		err = errors.New("Jujutsu file read was not clean")
	}
	return &FingerprintError{
		Stage: stage, Exit: result.Exit,
		Stderr: append([]byte(nil), result.Stderr...),
		Err:    errors.Join(err, result.Err),
	}
}

func (r Reader) fingerprintSpec(root, operation string, args ...string) helpers.ProcessSpec {
	argv := append([]string{"-R", root, "--at-operation", operation, "--ignore-working-copy"}, args...)
	return helpers.ProcessSpec{Path: r.Executable, Args: argv, Dir: r.Dir, Env: append([]string(nil), r.Env...)}
}

// Fingerprint proves the exact root-file literal through a JSON path listing,
// then streams file show using that same candidate, literal and operation.
// Neither the file's total size nor its stdout is buffered in memory.
func (r Reader) Fingerprint(ctx context.Context, root, operation, candidate, repoPath string) (FileFingerprint, error) {
	if !filepath.IsAbs(root) || !scopeHex(operation, 128) || !scopeHex(candidate, 40) {
		return FileFingerprint{}, fingerprintFailure(FingerprintLiteralStage, helpers.ProcessResult{}, errors.New("file fingerprint requires an absolute repository and exact operation/commit IDs"))
	}
	literal, err := fingerprintLiteral(repoPath)
	if err != nil {
		return FileFingerprint{}, fingerprintFailure(FingerprintLiteralStage, helpers.ProcessResult{}, err)
	}
	revision := "commit_id(" + candidate + ")"
	listed := helpers.RunProcess(ctx, r.fingerprintSpec(root, operation, "file", "list", "-r", revision, "-T", `json(path) ++ "\n"`, "--", literal))
	if listed.Err != nil || listed.Exit != 0 || len(listed.Stderr) != 0 || ctx.Err() != nil {
		return FileFingerprint{}, fingerprintFailure(FingerprintLiteralStage, listed, ctx.Err())
	}

	row := bytes.TrimRight(listed.Stdout, "\n")
	var selected string
	if len(row) == 0 || bytes.IndexByte(row, '\n') >= 0 || !utf8.Valid(row) || json.Unmarshal(row, &selected) != nil || selected != repoPath {
		return FileFingerprint{}, fingerprintFailure(FingerprintLiteralStage, listed, errors.New("root-file literal did not list exactly the declared path"))
	}
	writer := &fileFingerprintWriter{digest: sha256.New()}
	shown := helpers.RunProcessTo(ctx, r.fingerprintSpec(root, operation, "file", "show", "-r", revision, "--", literal), writer)
	if shown.Err != nil || shown.Exit != 0 || len(shown.Stderr) != 0 || ctx.Err() != nil {
		return FileFingerprint{}, fingerprintFailure(FingerprintReadStage, shown, ctx.Err())
	}
	return FileFingerprint{SHA256: hex.EncodeToString(writer.digest.Sum(nil)), Bytes: writer.bytes, ContainsNUL: writer.containsNUL}, nil
}
