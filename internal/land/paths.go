package land

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/helpers"
	"github.com/prismyard/kukunochi/internal/jj"
	"github.com/prismyard/kukunochi/internal/zshcompat"
)

type rawChange struct {
	Status     string          `json:"status"`
	Path       json.RawMessage `json:"path"`
	Source     json.RawMessage `json:"source"`
	TargetType string          `json:"target_type"`
}

// A physical-line stream avoids the process helper's buffered stdout ceiling.
// It preserves jj row order, which is land's refusal order (not manifest's
// sorted order), and drains the child before exposing a parsing error.
type diffStream struct {
	line []byte
	rows []rawChange
	err  error
}

func (s *diffStream) Write(raw []byte) (int, error) {
	remaining := raw
	for len(remaining) != 0 {
		end := bytes.IndexByte(remaining, '\n')
		if end < 0 {
			s.line = append(s.line, remaining...)
			break
		}
		s.line = append(s.line, remaining[:end]...)
		s.accept()
		remaining = remaining[end+1:]
	}
	return len(raw), nil
}

func (s *diffStream) accept() {
	if s.err == nil && len(bytes.TrimSpace(s.line)) != 0 {
		var row rawChange
		if !utf8.Valid(s.line) || json.Unmarshal(s.line, &row) != nil {
			s.err = refused("native land diff row is malformed or not valid UTF-8")
		} else {
			s.rows = append(s.rows, row)
		}
	}
	s.line = s.line[:0]
}

func (e *engine) diff(from, to string) ([]rawChange, error) {
	op, err := e.operation()
	if err != nil {
		return nil, err
	}
	var stream diffStream
	if err := e.o.Reader.ManifestDiffTo(e.ctx, e.o.Repository, op, from, to, &stream); err != nil {
		return nil, exposed(err)
	}
	if len(stream.line) != 0 {
		stream.accept()
	}
	if stream.err != nil {
		return nil, stream.err
	}
	return stream.rows, nil
}

func rowPath(subject string, raw json.RawMessage) (string, error) {
	var value string
	if json.Unmarshal(raw, &value) != nil || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) || strings.ContainsAny(value, "\n\r\t") {
		shown := "null"
		if len(raw) != 0 {
			var compact bytes.Buffer
			if json.Compact(&compact, raw) == nil {
				shown = compact.String()
			} else {
				shown = "(unreadable row)"
			}
		}
		return "", refused(subject + " contains a line feed, carriage return, or tab and is refused before path extraction: " + shown)
	}
	return value, nil
}

func boardPath(path string) bool { return path == "_BOARDS" || strings.HasPrefix(path, "_BOARDS/") }

func (e *engine) literalOp() (string, error) {
	if e.literalOperation == "" {
		op, err := e.operation()
		if err != nil {
			return "", err
		}
		e.literalOperation = op
	}
	return e.literalOperation, nil
}

func diagnosticQuote(value string) string {
	var out strings.Builder
	out.WriteString("$'")
	for _, b := range []byte(value) {
		switch b {
		case '\\':
			out.WriteString(`\\`)
		case '\'':
			out.WriteString(`\'`)
		case '\n':
			out.WriteString(`\n`)
		case '\r':
			out.WriteString(`\r`)
		case '\t':
			out.WriteString(`\t`)
		default:
			if b < 0x20 || b == 0x7f {
				fmt.Fprintf(&out, `\%03o`, b)
			} else {
				out.WriteByte(b)
			}
		}
	}
	out.WriteByte('\'')
	return out.String()
}

func literalFileset(path string) string {
	var out strings.Builder
	out.WriteString(`root-file:"`)
	for _, b := range []byte(path) {
		if b == '\\' || b == '"' {
			out.WriteByte('\\')
			out.WriteByte(b)
		} else if b < 0x20 || b == 0x7f {
			fmt.Fprintf(&out, `\x%02x`, b)
		} else {
			out.WriteByte(b)
		}
	}
	out.WriteByte('"')
	return out.String()
}

func literalFailure(subject, revision, operation, path string, cause error) error {
	return diagnostics(cause, subject+": the literal fileset does not name exactly this one path at revision="+revision+" operation="+operation+": "+diagnosticQuote(path))
}

func (e *engine) fingerprint(subject, revision, path, operation string) (jj.FileFingerprint, error) {
	value, err := e.o.Reader.Fingerprint(e.ctx, e.o.Repository, operation, revision, path)
	if err != nil {
		var failure *jj.FingerprintError
		if errors.As(err, &failure) && failure.Stage == jj.FingerprintLiteralStage {
			return jj.FileFingerprint{}, literalFailure(subject, revision, operation, path, err)
		}
		return jj.FileFingerprint{}, err
	}
	return value, nil
}

// requireLiteral proves only the listing, including stderr cleanliness. Query
// intentionally exposes stderr only on failure, so the concrete retained
// Reader's tiny listing uses the same process primitive as Fingerprint.
func (e *engine) requireLiteral(subject, revision, path, operation string) error {
	args := []string{"file", "list", "-r", "commit_id(" + revision + ")", "-T", `json(path) ++ "\n"`, "--", literalFileset(path)}
	raw, err := e.literalQuery(operation, args...)
	if err != nil {
		return literalFailure(subject, revision, operation, path, err)
	}
	row := bytes.TrimRight(raw, "\n")
	var selected string
	if len(row) == 0 || bytes.IndexByte(row, '\n') >= 0 || !utf8.Valid(row) || json.Unmarshal(row, &selected) != nil || selected != path {
		return literalFailure(subject, revision, operation, path, nil)
	}
	return nil
}

func (e *engine) literalQuery(operation string, args ...string) ([]byte, error) {
	var reader jj.Reader
	switch value := e.o.Reader.(type) {
	case jj.Reader:
		reader = value
	case *jj.Reader:
		reader = *value
	default:
		return e.o.Reader.Query(e.ctx, e.o.Repository, operation, args...)
	}
	argv := append([]string{"-R", e.o.Repository, "--at-operation", operation, "--ignore-working-copy"}, args...)
	result := helpers.RunProcess(e.ctx, helpers.ProcessSpec{Path: reader.Executable, Args: argv, Dir: reader.Dir, Env: append([]string(nil), reader.Env...)})
	if result.Err != nil || result.Exit != 0 || len(result.Stderr) != 0 || e.ctx.Err() != nil {
		return nil, &jj.QueryFailure{Exit: result.Exit, Stderr: append([]byte(nil), result.Stderr...), Err: errors.Join(result.Err, e.ctx.Err())}
	}
	return result.Stdout, nil
}

func (e *engine) legacyFixPath(path string) (string, error) {
	quote := e.o.QuoteWord
	if quote == nil {
		quote = func(value string) (string, error) {
			return zshcompat.QuoteWord(e.ctx, e.o.InvokingRoot, value, e.o.Env)
		}
	}
	value, err := quote(path)
	if err != nil {
		return "", refused("could not preserve the landing remedy's path quoting")
	}
	return value, nil
}

func (e *engine) changedPaths() error {
	r := e.p.Request
	rows, err := e.diff(r.ExpectedTrunk, r.Candidate)
	if err != nil {
		return err
	}
	if len(rows) == 0 {
		return refused("candidate introduces no canonical tree change")
	}
	e.changes = rows
	maximum := e.o.MaxFileBytes
	if maximum == "" {
		maximum = "4194304"
	}
	limit, ok := new(big.Int).SetString(maximum, 10)
	if !ok || limit.Sign() < 0 {
		return refused("maximum file byte limit must be a nonnegative integer")
	}
	for _, row := range rows {
		path, err := rowPath("changed-path", row.Path)
		if err != nil {
			return err
		}
		if err := validatePath("changed-path", path, e.o.TextLength); err != nil {
			return err
		}
		if !inScopes(path, r.Scopes) {
			quoted, err := e.legacyFixPath(path)
			if err != nil {
				return err
			}
			return refusedFix("changed path is outside declared scopes: "+path, Fix{Kind: "scope", Reason: GuidanceScope, Path: path, QuotedPath: quoted, Candidate: r.Candidate, Command: "add --scope " + quoted + " to the explicit landing declarations, or retry kuku land with the pinned --profile, exact --expected tip and candidate " + r.Candidate})
		}
		if !e.plan && e.o.DirectRouteRestricted != nil && e.o.DirectRouteRestricted(path) {
			return refusedFix("direct route is restricted by path-class policy: "+path, Fix{Kind: "observation", Command: e.o.directRouteRemedy()})
		}
		if boardPath(path) && !e.plan {
			return refused("generic trunk landing refuses Board paths; use a Board-specific validator: " + path)
		}
		e.p.ChangedPaths = append(e.p.ChangedPaths, path)
		e.p.Changes = append(e.p.Changes, ChangeRow{Status: row.Status, Path: path, TargetType: row.TargetType})
		if row.Status == "removed" {
			e.p.ActualDeletes = append(e.p.ActualDeletes, path)
			if !contains(r.Deletes, path) {
				quoted, err := e.legacyFixPath(path)
				if err != nil {
					return err
				}
				return refusedFix("undeclared deletion: "+path, Fix{Kind: "deletion", Path: path, Command: "if the removal is intended, add --delete " + quoted + "; otherwise restore the file in the candidate"})
			}
			continue
		}
		if row.TargetType == "file" {
			e.p.HashablePaths = append(e.p.HashablePaths, path)
		}

		if boardPath(path) && e.plan && row.TargetType == "file" {
			continue
		}
		if contains(r.Artifacts, path) {
			continue
		}
		if row.TargetType != "file" {
			return refused("changed non-file needs --artifact: " + path + " (" + row.TargetType + ")")
		}
		op, err := e.literalOp()
		if err != nil {
			return err
		}
		value, err := e.fingerprint("candidate size read", r.Candidate, path, op)
		if err != nil {
			var failure *Failure
			if errors.As(err, &failure) {
				return err
			}
			return diagnostics(err, "could not read candidate bytes for NUL classification: "+path)
		}
		if new(big.Int).SetUint64(value.Bytes).Cmp(limit) > 0 {
			return refused(fmt.Sprintf("changed file exceeds %s bytes and needs --artifact: %s (%d bytes)", maximum, path, value.Bytes))
		}
		if value.ContainsNUL {
			return refused("NUL-containing changed file needs --artifact: " + path)
		}
	}

	for index, row := range rows {
		if row.Status != "renamed" {
			continue
		}
		target, err := rowPath("changed-path", row.Path)
		if err != nil {
			return err
		}
		source, err := rowPath("rename source of "+target, row.Source)
		if err != nil {
			return err
		}
		if err := validatePath("rename-source", source, e.o.TextLength); err != nil {
			return err
		}
		if !inScopes(source, r.Scopes) {
			return refused("rename source is outside declared scopes: " + source + " -> " + target)
		}
		if !e.plan && e.o.DirectRouteRestricted != nil && e.o.DirectRouteRestricted(source) {
			return refusedFix("direct route is restricted by path-class policy: "+source+" (rename source of "+target+")", Fix{Kind: "observation", Command: e.o.directRouteRemedy()})
		}
		if boardPath(source) && !e.plan {
			return refused("generic trunk landing refuses Board paths; use a Board-specific validator: " + source + " (rename source of " + target + ")")
		}
		e.p.Changes[index].Source = source
		e.p.ChangedPaths = append(e.p.ChangedPaths, source)
		e.p.ActualDeletes = append(e.p.ActualDeletes, source)
		if !contains(r.Deletes, source) {
			return refused("undeclared deletion: " + source + " (rename source of " + target + ")")
		}
		op, err := e.literalOp()
		if err != nil {
			return err
		}
		if err := e.requireLiteral("rename source", r.ExpectedTrunk, source, op); err != nil {
			return err
		}
		raw, err := e.o.Reader.Query(e.ctx, e.o.Repository, op, "file", "list", "-r", "commit_id("+r.Candidate+")", "-T", `json(path) ++ "\n"`, "--", literalFileset(source))
		if err != nil || substitution(raw) != "" {
			return refused("rename source remains in candidate")
		}
	}

	for index, row := range rows {
		if row.Status == "copied" {
			_ = json.Unmarshal(row.Source, &e.p.Changes[index].Source)
		}
	}
	for _, path := range r.Deletes {
		if !contains(e.p.ActualDeletes, path) {
			quoted, err := e.legacyFixPath(path)
			if err != nil {
				return err
			}
			return refusedFix("declared deletion did not occur: "+path, Fix{Kind: "deletion", Path: path, Command: "drop --delete " + quoted + ": land's diff lists no removal at that path"})
		}
	}
	for _, path := range r.Artifacts {
		if !contains(e.p.ChangedPaths, path) {
			return refused("artifact exception is not a changed path: " + path)
		}
	}
	fix := Fix{Kind: "hash-vector", Reason: GuidanceHashVector, Candidate: r.Candidate, Command: "derive one SHA-256 row for each changed regular file's reviewed bytes and set --sha256-count to that complete set, or retry kuku land with the pinned --profile, exact --expected tip and candidate " + r.Candidate}
	if r.SHA256Count != len(e.p.HashablePaths) {
		return refusedFix(fmt.Sprintf("SHA-256 vector count does not cover every changed regular file: declared=%d required=%d", r.SHA256Count, len(e.p.HashablePaths)), fix)
	}
	for _, row := range r.SHA256Rows {
		if !contains(e.p.HashablePaths, row.Path) {
			fix.Path = row.Path
			return refusedFix("SHA-256 vector contains an extra or non-regular candidate path: "+row.Path, fix)
		}
	}
	for _, path := range e.p.HashablePaths {
		found := false
		for _, row := range r.SHA256Rows {
			found = found || row.Path == path
		}
		if !found {
			fix.Path = path
			return refusedFix("SHA-256 vector leaves a changed regular file unchecked: "+path, fix)
		}
	}
	e.p.SHA256Rows = append([]HashRow(nil), r.SHA256Rows...)
	sort.Slice(e.p.SHA256Rows, func(i, j int) bool { return e.p.SHA256Rows[i].Path < e.p.SHA256Rows[j].Path })
	return nil
}

type laneRename struct {
	head, fork, target string
	source             json.RawMessage
}

func (e *engine) preserveAdmissions() error {
	r := e.p.Request
	var renames []laneRename
	for _, head := range r.Admits {
		fork, err := e.resolve("fork_point(commit_id(" + r.ExpectedTrunk + ")|commit_id(" + head + "))")
		if err != nil {
			return err
		}
		rows, err := e.diff(fork, head)
		if err != nil {
			return err
		}
		for _, row := range rows {
			path, err := rowPath("admitted-head lane path (head="+head+")", row.Path)
			if err != nil {
				return err
			}
			revision := head
			if row.Status == "removed" {
				revision = fork
			}
			mismatch, err := e.laneMismatch(head, revision, path)
			if err != nil {
				return err
			}
			if mismatch {
				if !contains(r.Resolutions, path) {
					return refused("candidate changes admitted-head content without --resolve: head=" + head + " path=" + path)
				}
				e.p.UsedResolutions = append(e.p.UsedResolutions, path)
			}
			if row.Status == "renamed" {
				renames = append(renames, laneRename{head, fork, path, row.Source})
			}
		}
	}
	for _, rename := range renames {
		path, err := rowPath("admitted-head lane rename source of "+rename.target+" (head="+rename.head+")", rename.source)
		if err != nil {
			return err
		}
		mismatch, err := e.laneMismatch(rename.head, rename.fork, path)
		if err != nil {
			return err
		}
		if mismatch {
			if !contains(r.Resolutions, path) {
				return refused("candidate changes admitted-head content without --resolve: head=" + rename.head + " path=" + path + " (rename source of " + rename.target + " in the admitted head)")
			}
			e.p.UsedResolutions = append(e.p.UsedResolutions, path)
		}
	}
	for _, path := range r.Resolutions {
		if !contains(e.p.UsedResolutions, path) {
			return refused("declared resolution was not needed: " + path)
		}
	}
	return nil
}

func (e *engine) laneMismatch(head, revision, path string) (bool, error) {
	op, err := e.literalOp()
	if err != nil {
		return false, err
	}
	if err := e.requireLiteral("admitted-head preservation (head="+head+")", revision, path, op); err != nil {
		return false, err
	}
	args := []string{"diff", "--from", "commit_id(" + head + ")", "--to", "commit_id(" + e.p.Request.Candidate + ")", "--name-only", "--", literalFileset(path)}
	var raw []byte
	if reader, ok := e.o.Reader.(interface {
		QueryWithDiagnostics(context.Context, string, string, ...string) ([]byte, []byte, error)
	}); ok {
		var diagnostic []byte
		raw, diagnostic, err = reader.QueryWithDiagnostics(e.ctx, e.o.Repository, op, args...)
		if err == nil {
			e.stderr.Write(diagnostic)
		}
	} else {
		raw, err = e.o.Reader.Query(e.ctx, e.o.Repository, op, args...)
	}
	if err != nil {
		return false, exposed(err)
	}
	return substitution(raw) != "", nil
}

var _ io.Writer = (*diffStream)(nil)
