package land

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/prismyard/kukunochi/internal/jj"
	"github.com/prismyard/kukunochi/internal/zshcompat"
)

func (e *engine) live() error {
	r := e.p.Request
	physicalBase := r.ExpectedTrunk
	if e.plan && e.o.PhysicalBase != "" {
		physicalBase = e.o.PhysicalBase
		if err := validateID("physical-base", physicalBase); err != nil {
			return err
		}
		yes, err := e.ancestor(physicalBase, r.ExpectedTrunk)
		if err != nil {
			return err
		}
		if !yes {
			return refused("stack composition base does not descend from observed physical trunk")
		}
	}
	op, err := e.operation()
	if err != nil {
		return err
	}
	e.p.Observation.Operation = op
	if e.o.Hooks.CallerClean == nil {
		return refused("native land requires retained caller tree check")
	}
	if err := e.o.Hooks.CallerClean(e.ctx, e.p.Observation); err != nil {
		return err
	}

	raw, err := e.query(e.p.Observation.CallerRoot, "log", "--no-graph", "-r", "@", "-T", recordTemplate)
	if err != nil {
		return exposed(err)
	}
	caller, err := parseRecord(raw)
	if err != nil {
		return err
	}
	if caller.target != e.p.Observation.CallerTarget || caller.parents != r.Candidate || caller.state != "empty" || caller.conflict != "clean" || caller.bookmarks != "" {
		return refused("stepped-off caller repository tree changed during qualification")
	}
	raw, err = e.o.Reader.Query(e.ctx, e.o.Repository, op, "diff", "--from", "commit_id("+r.Candidate+")", "--to", "commit_id("+caller.target+")", "--summary")
	if err != nil {
		return exposed(err)
	}
	if len(raw) != 0 {
		return refused("stepped-off caller repository tree does not match candidate")
	}
	if e.o.Hooks.DefaultClean == nil {
		return refused("native land requires retained default filesystem check")
	}
	if err := e.o.Hooks.DefaultClean(e.ctx, op, physicalBase); err != nil {
		return err
	}
	raw, err = e.log("default@", recordTemplate)
	if err != nil {
		return exposed(err)
	}
	def, err := parseRecord(raw)
	if err != nil {
		return err
	}
	e.p.Observation.DefaultTarget = def.target
	if def.state != "empty" || def.conflict != "clean" || def.bookmarks != "" || def.parents != physicalBase {
		return refused("default workspace is not a clean empty child of expected base=" + r.ExpectedDefault)
	}
	if err := e.empty("default working-copy target has descendants and cannot be projected safely", "descendants(commit_id("+def.target+")) ~ commit_id("+def.target+")", "commit_id"); err != nil {
		return err
	}
	names, err := jj.WorkspaceNamesAt(e.ctx, e.o.Reader, e.o.Repository, op, def.target)
	if err != nil {
		return exposed(err)
	}
	if len(names) != 1 || names[0] != "default" {
		return refused("default working-copy target is shared by another workspace and cannot be projected safely")
	}
	trunk, err := e.resolve(e.o.PrimaryReference)
	if err != nil {
		return err
	}
	git, err := e.resolve(e.o.PrimaryReference + "@git")
	if err != nil {
		return err
	}
	alias, err := e.resolve("trunk()")
	if err != nil {
		return err
	}
	if e.o.Hooks.ConfiguredTrunk == nil {
		return refused("native land requires retained trunk configuration check")
	}
	configured, err := e.o.Hooks.ConfiguredTrunk(e.ctx, op)
	if err != nil {
		return err
	}
	if e.o.Hooks.NoNetworkTracking == nil {
		return refused("native land requires retained network tracking check")
	}
	if err := e.o.Hooks.NoNetworkTracking(e.ctx, op); err != nil {
		return err
	}
	if trunk != physicalBase {
		return refused("local trunk moved during qualification: " + trunk)
	}
	if git != physicalBase {
		return refused("Git trunk moved during qualification: " + git)
	}
	if alias != physicalBase || configured != e.o.PrimaryAliasConfig {
		return refused("trunk() is not configured to resolve to the exact selected protected line; restore the configured alias before retrying")
	}
	if e.o.SkipHistoricalMain {
		e.p.Observation.Main, e.p.Observation.MainGit = "none", "none"
		return nil
	}
	main, err := e.optional("main")
	if err != nil {
		return err
	}
	mainGit, err := e.optional("main@git")
	if err != nil {
		return err
	}
	e.p.Observation.Main, e.p.Observation.MainGit = main, mainGit
	if main == "conflict" || mainGit == "conflict" {
		return refused("historical main or its Git projection is conflicted before trunk generation")
	}
	if e.o.Hooks.HistoricalMainMarker == nil {
		return refused("native land requires retained historical main check")
	}
	return e.o.Hooks.HistoricalMainMarker(e.ctx, op, main)
}

func (e *engine) optional(revision string) (string, error) {
	raw, err := e.log("present("+revision+")", commitTemplate)
	if err != nil {
		return "", refused("could not resolve optional revision: " + revision)
	}
	value := substitution(raw)
	if value == "" {
		return "none", nil
	}
	if strings.Contains(value, "\n") {
		return "conflict", nil
	}
	return value, nil
}

func (e *engine) hashes() error {
	op, err := e.operation()
	if err != nil {
		return err
	}
	e.p.Observation.Operation = op
	for index, row := range e.p.SHA256Rows {
		fmt.Fprintf(&e.stdout, "SHA256[%d]=%s\n", index+1, row.Path)
		value, err := e.fingerprint("candidate SHA-256 read", e.p.Request.Candidate, row.Path, op)
		if err != nil {
			var refusal *Failure
			if errors.As(err, &refusal) {
				return err
			}
			var fingerprint *jj.FingerprintError
			if errors.As(err, &fingerprint) {
				if fingerprint.Exit != 0 {
					return diagnostics(err, fmt.Sprintf("candidate SHA-256 read failed with exit %d: %s", fingerprint.Exit, row.Path))
				}
				return diagnostics(err, "candidate SHA-256 read emitted diagnostics: "+row.Path)
			}
			return diagnostics(err, "candidate SHA-256 read failed with exit 1: "+row.Path)
		}
		if value.SHA256 != row.SHA256 {
			actual := value.SHA256
			if len(actual) != 64 || !lowerHex(actual) {
				actual = "INVALID"
			}
			quoted := zshcompat.PasteWord(row.Path)
			return refusedFix("candidate SHA-256 mismatch: path="+row.Path+" expected="+row.SHA256+" actual="+actual, Fix{Kind: "hash-mismatch", Reason: GuidanceReviewedHash, Path: row.Path, QuotedPath: quoted, Candidate: e.p.Request.Candidate, Command: "confirm that " + quoted + " at " + e.p.Request.Candidate + " holds the bytes you reviewed, then declare the SHA-256 of those reviewed bytes; a digest derived from the candidate's own bytes does not prove review"})
		}
	}
	reviewed, err := VerifyReviewedDigests(e.ctx, e.o.Reader, e.o.Repository, op, e.p)
	if err != nil {
		return err
	}
	e.p.ReviewedDigestsSHA256 = reviewed
	e.p.SHA256VectorJSON = vectorJSON(e.p.Request.Candidate, e.p.Request.SHA256Count, e.p.SHA256Rows)
	digest := sha256.Sum256(e.p.SHA256VectorJSON)
	e.p.SHA256VectorDigest = fmt.Sprintf("%x", digest)
	return nil
}

// jq -cS uses literal UTF-8 (including U+2028/U+2029), unlike encoding/json's
// JavaScript-safe string spelling. The vector bytes must be identical, not
// merely equivalent JSON. Keys below are in jq's recursive sorted-key order.
func vectorJSON(candidate string, count int, rows []HashRow) []byte {
	var out bytes.Buffer
	out.WriteString(`{"algorithm":"sha256","candidate":`)
	out.WriteString(jsonString(candidate))
	out.WriteString(`,"expected_count":`)
	out.WriteString(strconv.Itoa(count))
	out.WriteString(`,"rows":[`)
	for index, row := range rows {
		if index != 0 {
			out.WriteByte(',')
		}
		out.WriteString(`{"path":`)
		out.WriteString(jsonString(row.Path))
		out.WriteString(`,"sha256":`)
		out.WriteString(jsonString(row.SHA256))
		out.WriteByte('}')
	}
	out.WriteString("]}")
	return out.Bytes()
}

func jsonString(value string) string {
	var out strings.Builder
	out.WriteByte('"')
	for _, b := range []byte(value) {
		switch b {
		case '"', '\\':
			out.WriteByte('\\')
			out.WriteByte(b)
		case '\b':
			out.WriteString(`\b`)
		case '\t':
			out.WriteString(`\t`)
		case '\n':
			out.WriteString(`\n`)
		case '\f':
			out.WriteString(`\f`)
		case '\r':
			out.WriteString(`\r`)
		default:
			if b < 0x20 {
				fmt.Fprintf(&out, `\u%04x`, b)
			} else {
				out.WriteByte(b)
			}
		}
	}
	out.WriteByte('"')
	return out.String()
}
