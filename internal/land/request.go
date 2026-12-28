// Package land separates read-only qualification from the explicit native
// transaction boundary. Observer itself never locks, publishes, or mutates.
package land

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

type HashRow struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type Request struct {
	Candidate       string
	Actor           string
	ExpectedTrunk   string
	ExpectedGit     string
	ExpectedDefault string
	Scopes          []string
	Checks          []string
	Deletes         []string
	Artifacts       []string
	Admits          []string
	AdmitMerges     []string
	Resolutions     []string
	SHA256Count     int
	SHA256Rows      []HashRow
	ReviewedDigests string
	Preflight       bool
}

// GuidanceReason identifies a refusal site without interpreting rendered prose.
type GuidanceReason string

const (
	GuidanceHashCount               GuidanceReason = "hash-count"
	GuidanceScope                   GuidanceReason = "scope"
	GuidanceHashVector              GuidanceReason = "hash-vector"
	GuidanceReviewedHash            GuidanceReason = "reviewed-hash"
	GuidanceCallerNotWorkspace      GuidanceReason = "caller-not-workspace"
	GuidanceCallerDefault           GuidanceReason = "caller-default"
	GuidanceCallerForeignRepository GuidanceReason = "caller-foreign-repository"
	GuidanceCallerPosture           GuidanceReason = "caller-posture"
)

// Fix is structured refusal context, independent of terminal rendering.
type Fix struct {
	Kind       string
	Reason     GuidanceReason `json:"-"`
	Command    string
	Path       string
	QuotedPath string `json:"-"`
	Repository string `json:"-"`
	Candidate  string
	Workspace  string
	Operation  string
}

// Failure keeps the oracle's first refusal line and the one lawful remedy.
// Diagnostic is child stderr which legacy callers may expose before Stderr.
type Failure struct {
	Usage                 bool
	Message               string
	Path                  string
	Stderr                []byte
	Diagnostic            []byte
	Fix                   Fix
	observationDiagnostic failureDiagnostic
}

func (f *Failure) Error() string {
	if f.Usage {
		return "land usage"
	}
	return strings.TrimSuffix(string(f.Stderr), "\n")
}

func refused(message string) error {
	fix := Fix{Kind: "observation", Command: "inspect the selected profile's repository, correct the named condition, and retry kuku land"}
	switch {
	case strings.HasPrefix(message, "unknown land option:"), strings.HasPrefix(message, "duplicate "):
		fix = Fix{Kind: "arguments", Command: "remove the named unknown or duplicate argument and rerun the command"}
	case strings.Contains(message, "must be non-empty"), strings.Contains(message, "must be canonical"), strings.Contains(message, "safety bound"), strings.Contains(message, "must be a 64-character"):
		fix = Fix{Kind: "arguments", Command: "correct the named argument to the required format and rerun the command"}
	case strings.Contains(message, "normalized repository-relative"), strings.Contains(message, "valid UTF-8"), strings.Contains(message, "before path extraction"):
		fix = Fix{Kind: "path", Command: "rename the named path in the candidate to a single-line normalized UTF-8 repository path, then retry kuku land with the reviewed candidate"}
	case strings.Contains(message, "expected pointer"), strings.Contains(message, "equal expected"), strings.Contains(message, "moved during qualification"), strings.Contains(message, "canonically configured"), strings.Contains(message, "configured to resolve"):
		fix = Fix{Kind: "pointers", Command: "inspect the protected line and its Git projection, reconcile the named discrepancy, and retry kuku land with the exact current --expected tip"}
	case strings.Contains(message, "at least one --scope"), strings.Contains(message, "SHA-256 vector"):
		fix = Fix{Kind: "manifest", Command: "derive complete changed-path scopes and SHA-256 rows from the reviewed candidate, or retry kuku land with the pinned --profile and exact --expected tip"}
	case strings.Contains(message, "at least one --check"):
		fix = Fix{Kind: "checks", Command: "declare the applicable repository qualification command with --check, then rerun land"}
	case strings.Contains(message, "conflict"):
		fix = Fix{Kind: "conflicts", Command: "resolve the named conflicts in the candidate workspace and prepare a new clean candidate"}
	case strings.Contains(message, "Board paths"):
		fix = Fix{Kind: "board", Command: "keep Board changes out of generic trunk admission and submit them through a Board-specific validator"}
	case strings.Contains(message, "--artifact"):
		fix = Fix{Kind: "artifact", Command: "inspect the named file's bytes and type; restore a bounded text file or submit its binary or large-file change through the explicit artifact review flow"}
	case strings.Contains(message, "merge"), strings.Contains(message, "admitted-head"), strings.Contains(message, "resolution"):
		fix = Fix{Kind: "topology", Command: "inspect the candidate's parent graph and prepare a candidate that preserves the intended content using a supported landing topology"}
	case strings.Contains(message, "caller"), strings.Contains(message, "workspace still points"):
		fix = Fix{Kind: "caller", Command: "prepare the invoking workspace as a clean empty unbookmarked child of the reviewed candidate, then retry kuku land"}
	case strings.Contains(message, "default workspace"), strings.Contains(message, "default working-copy"):
		fix = Fix{Kind: "default", Command: "inspect and reconcile the named default-workspace discrepancy without snapshotting or discarding its bytes, then retry kuku land"}
	case strings.Contains(message, "rename source"):
		fix = Fix{Kind: "rename", Command: "inspect both names in the candidate and restore a consistent rename before retrying kuku land"}
	case strings.Contains(message, "candidate introduces no canonical tree change"), strings.Contains(message, "already the expected trunk"):
		fix = Fix{Kind: "empty-candidate", Command: "select the full commit ID of an unlanded candidate with an intended tree change"}
	}
	return refusedFix(message, fix)
}

func refusedFix(message string, fix Fix) error {
	return &Failure{Message: message, Path: fix.Path, Fix: fix, Stderr: []byte("TRUNK_GATE_REFUSED: " + message + "\nfix: " + fix.Command + "\n")}
}

func Parse(args []string) (Request, error) { return ParseWithLength(args, nil) }

// ParseWithLength preserves the zsh option grammar, including its empty-value
// duplicate behavior. Admission-dependent exact commit checks happen in Observe.
func ParseWithLength(args []string, length func(string) (int, error)) (Request, error) {
	if len(args) == 0 {
		return Request{}, &Failure{Usage: true}
	}
	r := Request{Candidate: args[0]}
	count := ""
	for index := 1; index < len(args); {
		option := args[index]
		if option == "--preflight" {
			if r.Preflight {
				return Request{}, refused("duplicate --preflight")
			}
			r.Preflight = true
			index++
			continue
		}
		if option == "--sha256" {
			if index+2 >= len(args) {
				return Request{}, &Failure{Usage: true}
			}
			r.SHA256Rows = append(r.SHA256Rows, HashRow{Path: args[index+2], SHA256: args[index+1]})
			index += 3
			continue
		}
		switch option {
		case "--actor", "--expected-trunk", "--expected-git", "--expected-default", "--scope", "--check", "--delete", "--artifact", "--admit", "--admit-merge", "--resolve", "--sha256-count", "--reviewed-digests":
			if index+1 >= len(args) {
				return Request{}, &Failure{Usage: true}
			}
			value := args[index+1]
			var singleton *string
			switch option {
			case "--actor":
				singleton = &r.Actor
			case "--expected-trunk":
				singleton = &r.ExpectedTrunk
			case "--expected-git":
				singleton = &r.ExpectedGit
			case "--expected-default":
				singleton = &r.ExpectedDefault
			case "--sha256-count":
				singleton = &count
			case "--reviewed-digests":
				singleton = &r.ReviewedDigests
				if value == "" {
					return Request{}, refused("--reviewed-digests requires a repository path")
				}
			case "--scope":
				r.Scopes = append(r.Scopes, strings.TrimSuffix(value, "/"))
			case "--check":
				r.Checks = append(r.Checks, value)
			case "--delete":
				r.Deletes = append(r.Deletes, value)
			case "--artifact":
				r.Artifacts = append(r.Artifacts, value)
			case "--admit":
				r.Admits = append(r.Admits, value)
			case "--admit-merge":
				r.AdmitMerges = append(r.AdmitMerges, value)
			case "--resolve":
				r.Resolutions = append(r.Resolutions, value)
			}
			if singleton != nil {
				if *singleton != "" {
					return Request{}, refused("duplicate " + option)
				}
				*singleton = value
			}
			index += 2
		default:
			return Request{}, refused("unknown land option: " + option)
		}
	}
	if err := validateText("actor", r.Actor, 128, length); err != nil {
		return Request{}, err
	}
	if r.ExpectedTrunk == "" || r.ExpectedGit == "" || r.ExpectedDefault == "" {
		return Request{}, refused("all three expected pointer commits are required")
	}
	if len(r.Scopes) == 0 {
		return Request{}, refused("at least one --scope is required")
	}
	if len(r.Checks) == 0 {
		return Request{}, refused("at least one --check is required")
	}
	if count != "0" && (count == "" || len(count) > 7 || count[0] == '0' || !decimal(count)) {
		return Request{}, refused("--sha256-count must be canonical non-negative decimal")
	}
	r.SHA256Count, _ = strconv.Atoi(count)
	if r.SHA256Count > 1000000 {
		return Request{}, refused("--sha256-count exceeds the 1000000-row safety bound")
	}
	if r.SHA256Count != len(r.SHA256Rows) {
		return Request{}, refusedFix(fmt.Sprintf("--sha256-count does not match supplied --sha256 rows: expected=%d observed=%d", r.SHA256Count, len(r.SHA256Rows)), Fix{Kind: "hash-count", Reason: GuidanceHashCount, Command: "set --sha256-count to the number of supplied --sha256 rows, or retry kuku land with the pinned --profile, exact --expected tip and reviewed candidate"})
	}
	if err := validateDeclarations(r, length); err != nil {
		return Request{}, err
	}
	return r, nil
}

func validateDeclarations(r Request, length func(string) (int, error)) error {
	if r.ReviewedDigests != "" {
		if err := validatePath("reviewed-digests", r.ReviewedDigests, length); err != nil {
			return err
		}
	}
	for _, group := range []struct {
		label  string
		values []string
	}{{"scope", r.Scopes}, {"delete", r.Deletes}, {"artifact", r.Artifacts}, {"resolve", r.Resolutions}} {
		for _, value := range group.values {
			if err := validatePath(group.label, value, length); err != nil {
				return err
			}
			if group.label == "resolve" && !inScopes(value, r.Scopes) {
				return refused("resolved path is outside declared scopes: " + value)
			}
		}
	}
	for _, check := range r.Checks {
		if err := validateText("check", check, 4096, length); err != nil {
			return err
		}
	}
	for index, row := range r.SHA256Rows {
		if len(row.SHA256) != 64 || !lowerHex(row.SHA256) {
			return refused(fmt.Sprintf("sha256 row %d must be a 64-character lowercase hexadecimal SHA-256 digest", index+1))
		}
		if err := validatePath(fmt.Sprintf("sha256 path %d", index+1), row.Path, length); err != nil {
			return err
		}
	}
	return nil
}

func validateText(label, value string, maximum int, length func(string) (int, error)) error {
	count := len(value)
	if count > maximum && !ascii(value) {
		if length == nil {
			count = utf8.RuneCountInString(value)
		} else {
			var err error
			count, err = length(value)
			if err != nil || count <= 0 || count > len(value) {
				return refused("native land text length could not be established: " + label)
			}
		}
	}
	if value == "" || count > maximum || strings.ContainsAny(value, "\n\r\t") {
		return refused(fmt.Sprintf("%s must be non-empty, single-line, and at most %d characters", label, maximum))
	}
	return nil
}

func validatePath(label, value string, length func(string) (int, error)) error {
	if err := validateText(label, value, 1024, length); err != nil {
		return err
	}
	if strings.HasPrefix(value, "/") || value == "." || value == ".." || strings.HasPrefix(value, "../") || strings.Contains(value, "/../") || strings.HasSuffix(value, "/..") || strings.HasPrefix(value, "./") || strings.Contains(value, "/./") || strings.HasSuffix(value, "/.") {
		return refused(label + " must be a normalized repository-relative path: " + value)
	}
	if !utf8.ValidString(value) {
		return refused(label + " must be valid UTF-8; non-UTF-8 path bytes are refused before any jq extraction: " + diagnosticQuote(value))
	}
	return nil
}

func validateID(label, value string) error {
	if len(value) < 40 || len(value) > 128 || !lowerHex(value) {
		return refusedFix(label+" must be a full lowercase hexadecimal commit ID: "+value, Fix{Kind: "exact-id", Command: "pass the full 40-character commit ID; print it with: jj log --no-graph -r <revision> -T commit_id"})
	}
	return nil
}

func decimal(value string) bool {
	for _, b := range []byte(value) {
		if b < '0' || b > '9' {
			return false
		}
	}
	return value != ""
}

func lowerHex(value string) bool {
	for _, b := range []byte(value) {
		if !(b >= '0' && b <= '9' || b >= 'a' && b <= 'f') {
			return false
		}
	}
	return value != ""
}

func ascii(value string) bool {
	for _, b := range []byte(value) {
		if b >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

func contains(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

func inScopes(path string, scopes []string) bool {
	for _, scope := range scopes {
		scope = strings.TrimSuffix(scope, "/")
		if path == scope || strings.HasPrefix(path, scope+"/") {
			return true
		}
	}
	return false
}

func unique(label string, values []string) error {
	seen := make(map[string]bool, len(values))
	for _, value := range values {
		if seen[value] {
			return refused("duplicate " + label + " declaration: " + value)
		}
		seen[value] = true
	}
	return nil
}
