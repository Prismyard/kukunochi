// Package kukucheck evaluates immutable Git trees as local advice. It never
// writes repository refs, guard records, qualification receipts, or settings.
package kukucheck

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/bundle"
	"github.com/prismyard/kukunochi/internal/checkuser"
	"github.com/prismyard/kukunochi/internal/gitobject"
	"github.com/prismyard/kukunochi/internal/kukupolicy"
	"github.com/prismyard/kukunochi/internal/plan"
	"github.com/prismyard/kukunochi/internal/qualification"
	"github.com/prismyard/kukunochi/internal/state"
)

const PolicyPath = ".kuku/policy.json"

type Request struct {
	GitDir    string
	Commit    string
	Base      string
	Policy    string
	PATH      string
	WorkRoot  string
	Isolation *kukupolicy.CheckIsolationPolicy
	// Only an inferred or explicitly supplied immutable profile provides pins
	// or fallback checks. Explicit Git inputs alone have no authority to select
	// local settings.
	Pins          map[string]ToolPin
	ProfileGitDir string
	ProfilePolicy *ProfilePolicy
	Compare       string
	Refusal       *kukupolicy.Error
}

// ProfileCheck describes one consented check from an immutable local profile.
// Argv[0] must be a clean absolute executable path pinned in Request.Pins.
type ProfileCheck struct {
	ID      string
	Argv    []string
	Env     map[string]string
	ToolSHA string
}

// ProfilePolicy carries the advice-only check policy derived from a trusted
// immutable local profile. It is consulted only when the base tree has no
// committed .kuku/policy.json and Request.Policy is empty.
type ProfilePolicy struct {
	Line             string
	ProfileSHA256    string
	ProfileReference string
	Checks           []ProfileCheck
	OutputBytes      int64
	TimeoutSeconds   int
	Isolation        *kukupolicy.CheckIsolationPolicy
	CheckUser        *kukupolicy.CheckUserPolicy
}

type ToolPin struct {
	SHA256            string
	InterpreterPath   string
	InterpreterSHA256 string
}

type Issue struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Fix     string `json:"fix"`
}

type CheckResult struct {
	Message           string   `json:"message,omitempty"`
	OutputDigestScope string   `json:"output_digest_scope,omitempty"`
	ID                string   `json:"id"`
	PolicySHA256      string   `json:"policy_sha256"`
	ProfileSHA256     string   `json:"profile_sha256,omitempty"`
	Argv              []string `json:"argv"`
	ExecutedArgv      []string `json:"executed_argv,omitempty"`
	Env               []string `json:"env"`
	Dir               string   `json:"dir"`
	ToolSHA256        string   `json:"tool_sha256,omitempty"`
	InterpreterPath   string   `json:"interpreter_path,omitempty"`
	InterpreterSHA256 string   `json:"interpreter_sha256,omitempty"`
	RC                int      `json:"rc"`
	Code              string   `json:"code"`
	Output            string   `json:"output"`
	OutputBase64      string   `json:"output_base64,omitempty"`
	OutputSHA256      string   `json:"output_sha256,omitempty"`
	OutputBytes       int64    `json:"output_bytes"`
	Truncated         bool     `json:"truncated"`
	DurationMillis    int64    `json:"duration_ms"`
}

type Report struct {
	Schema           string        `json:"schema"`
	Authority        bool          `json:"authority"`
	Release          bool          `json:"release"`
	AdviceOnly       bool          `json:"advice_only"`
	Outcome          string        `json:"outcome"`
	Code             string        `json:"code"`
	Message          string        `json:"message"`
	Fix              string        `json:"fix"`
	Note             string        `json:"note,omitempty"`
	Line             string        `json:"line,omitempty"`
	Commit           string        `json:"commit,omitempty"`
	Base             string        `json:"base,omitempty"`
	Tree             string        `json:"tree,omitempty"`
	BaseTree         string        `json:"base_tree,omitempty"`
	TreeSHA256       string        `json:"tree_sha256,omitempty"`
	PolicySHA256     string        `json:"policy_sha256,omitempty"`
	PolicySource     string        `json:"policy_source,omitempty"`
	ProfileReference string        `json:"profile_reference,omitempty"`
	Isolation        string        `json:"isolation"`
	Cleanup          string        `json:"cleanup"`
	ToolClaim        string        `json:"tool_claim"`
	Issues           []Issue       `json:"issues"`
	Checks           []CheckResult `json:"checks"`
	DurationMillis   int64         `json:"duration_ms"`
}

// Narrow filesystem failure seam; production always removes through
// qualification.RemoveScratch.
var removeScratch = qualification.RemoveScratch

func NewReport() Report {
	return Report{Schema: "kuku.check-report.v1", AdviceOnly: true, Outcome: "UNAVAILABLE", Code: "CHECK_UNAVAILABLE",
		Isolation: "none (same uid)", Cleanup: "process groups; detached sessions are not contained",
		ToolClaim: "measured executable and direct interpreter bytes; runtime libraries and dynamically loaded code are not pinned",
		Issues:    []Issue{}, Checks: []CheckResult{}}
}

func (r Report) ExitCode() int {
	if r.Outcome == "GREEN" {
		return 0
	}
	if r.Outcome == "RED" {
		return 1
	}
	return 4
}

func unavailable(r Report, code, message, fix string) Report {
	r.Outcome, r.Code, r.Message, r.Fix = "UNAVAILABLE", code, message, fix
	r.Issues = append(r.Issues, Issue{code, message, fix})
	return r
}

func policyError(r Report, err error) Report {
	var p *kukupolicy.Error
	if errors.As(err, &p) {
		return unavailable(r, p.Code, p.Message, p.Fix)
	}
	return unavailable(r, "POLICY_INVALID", err.Error(), "commit a supported .kuku/policy.json")
}

func fullID(s string) bool { return len(s) == 40 && strings.Trim(s, "0123456789abcdef") == "" }

func hash(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }

// ConcreteTool rejects the rustup dispatcher before launch. In a clean HOME
// it can select or download a different compiler behind an unchanged pin.
// Account for both symlink aliases and rustup's sibling hard links.
func ConcreteTool(path string) error {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	proxy := filepath.Join(filepath.Dir(resolved), "rustup")
	if resolved != proxy && filepath.Base(path) != "rustup" {
		info, err := os.Stat(resolved)
		if err != nil {
			return err
		}
		other, err := os.Stat(proxy)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err != nil || !os.SameFile(info, other) {
			return nil
		}
	}
	return errors.New("rustup is a toolchain dispatcher and can download a compiler in a private HOME. Select the concrete installed toolchain binary")
}

const StorageFix = "check TMPDIR permissions, free space, inodes, quota and the file size limit (ulimit -f) on this machine, then retry the same input"

// StorageHint is diagnostic only. Child output and shell status can be
// imitated by a failing test and never turn a red into a different verdict.
func StorageHint(rc int, output string) bool {
	s := strings.ToLower(output)
	return rc == 128+int(syscall.SIGXFSZ) || strings.Contains(s, "no space left on device") ||
		strings.Contains(s, "disk quota exceeded") || strings.Contains(s, "file too large")
}

// Command is the measured part of a check, independent of its result,
// settings generation, host name, and private scratch directory.
type Command struct {
	Argv              []string
	Env               []string
	Dir               string
	ToolSHA256        string
	InterpreterPath   string
	InterpreterSHA256 string
	Isolation         kukupolicy.CheckIsolationPolicy
}

// Identity is a comparison aid only. It is neither a receipt nor a reuse
// key. Keep the full PATH and all literal arguments. Only staging-owned
// values are omitted, never substrings resembling scratch paths in user data.
func Identity(tree string, checks []Command) string {
	if !fullID(tree) || len(checks) == 0 {
		return ""
	}
	normalized := make([]Command, len(checks))
	for i, check := range checks {
		if len(check.Argv) == 0 || len(check.Env) == 0 || !validSHA(check.ToolSHA256) ||
			(check.InterpreterPath != "" && !validSHA(check.InterpreterSHA256)) {
			return ""
		}
		normalized[i] = check
		normalized[i].Env = nil
		for _, row := range check.Env {
			key, _, _ := strings.Cut(row, "=")
			switch key {
			case "HOME", "TMPDIR", "TMP", "TEMP", "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME":
				continue
			}
			normalized[i].Env = append(normalized[i].Env, row)
		}
		sort.Strings(normalized[i].Env)
	}
	raw, err := json.Marshal([]any{"kuku.check-inputs.v1", tree, runtime.GOOS, runtime.GOARCH, normalized})
	if err != nil {
		return ""
	}
	return tree + "@" + hash(raw)
}

func validSHA(value string) bool {
	return len(value) == 64 && strings.Trim(value, "0123456789abcdef") == ""
}

func ValidIdentity(value string) bool {
	tree, digest, ok := strings.Cut(value, "@")
	return ok && fullID(tree) && validSHA(digest)
}

func Comparison(identity, previous string) string {
	if !ValidIdentity(identity) {
		return "CHECK_IDENTITY_UNAVAILABLE"
	}
	result := "CHECK_IDENTITY " + identity
	if previous == "" {
		return result
	}
	if !ValidIdentity(previous) || identity[:40] != previous[:40] {
		return result + " DIFFERENT_TREE (not comparable)"
	}
	if identity != previous {
		return result + " CHECK_INPUT_DRIFT (same tree, different check inputs)"
	}
	return result + " CHECK_INPUT_MATCH (same tree, no authority or reuse)"
}

// Run reads policy from the exact base tree. An explicit digest-bound policy is
// accepted only for a base without one; candidate changes cannot override it.
func Run(ctx context.Context, req Request) (report Report) {
	started := time.Now()
	report = NewReport()
	report.Commit, report.Base = req.Commit, req.Base
	defer func() { report.DurationMillis = time.Since(started).Milliseconds() }()
	if req.Refusal != nil {
		return unavailable(report, req.Refusal.Code, req.Refusal.Message, req.Refusal.Fix)
	}
	if !fullID(req.Commit) || !fullID(req.Base) {
		return unavailable(report, "REVISION_INVALID", "commit and base must be full lowercase SHA-1 commit IDs", "pass --commit and --base from git rev-parse; symbolic revisions are not accepted")
	}
	gitDir, err := filepath.Abs(req.GitDir)
	if err != nil {
		return unavailable(report, "REPOSITORY_INVALID", err.Error(), "pass --git-dir pointing to a local Git object store")
	}
	gitDir, err = filepath.EvalSymlinks(gitDir)
	if err != nil {
		return unavailable(report, "REPOSITORY_INVALID", err.Error(), "pass --git-dir pointing to an existing local Git object store")
	}
	if req.ProfileGitDir != "" && gitDir != req.ProfileGitDir {
		return unavailable(report, "REPOSITORY_INVALID", "the selected profile belongs to a different Git object store", "use the matching profile or supply all three Git inputs without a profile")
	}

	base, err := bundle.BuildPortable(ctx, gitDir, req.Base, kukupolicy.MaxWorkBytes)
	if err != nil {
		return unavailable(report, "BASE_UNAVAILABLE", err.Error(), "fetch the complete SHA-1 base locally; shallow stores, alternates and submodules are not yet supported")
	}
	report.BaseTree = base.Tree()
	raw, err := base.ReadFile(PolicyPath, kukupolicy.MaxPolicyBytes)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return unavailable(report, "POLICY_UNAVAILABLE", err.Error(), "commit a regular readable .kuku/policy.json on the base")
	}
	var p kukupolicy.Policy
	var directTools map[string]string
	if errors.Is(err, os.ErrNotExist) {
		switch {
		case req.Policy != "":
			raw, err = explicitPolicy(req.Policy)
			if err != nil {
				return unavailable(report, "POLICY_INVALID", err.Error(), "pass a regular policy file followed by @ and its exact SHA-256")
			}
			report.PolicySource = "explicit-bootstrap"
			p, err = kukupolicy.Decode(raw)
			if err != nil {
				return policyError(report, err)
			}
		case req.ProfilePolicy != nil:
			if req.ProfileGitDir == "" || len(req.Pins) == 0 {
				return unavailable(report, "POLICY_UNAVAILABLE", "local profile checks require a repository-bound profile with concrete tool pins", "run kuku init for this repository and rerun kuku check")
			}
			p, directTools, err = profilePolicyToKukuPolicy(*req.ProfilePolicy, req.Pins)
			if err != nil {
				return policyError(report, err)
			}
			report.PolicySource = "local-profile"
			report.ProfileReference = req.ProfilePolicy.ProfileReference
		default:
			return unavailable(report, "POLICY_ON_LINE", "the base has no committed policy", "commit .kuku/policy.json on the base, or pass --policy FILE@SHA256 for this advice-only bootstrap")
		}
	} else {
		if req.Policy != "" {
			return unavailable(report, "POLICY_ON_LINE", "an explicit policy cannot override the committed base policy", "omit --policy; change policy through a reviewed repository change")
		}
		report.PolicySource = "base"
		p, err = kukupolicy.Decode(raw)
		if err != nil {
			return policyError(report, err)
		}
	}
	report.Line, report.PolicySHA256 = p.Line.Bookmark, p.Digest()
	candidate, err := bundle.BuildPortable(ctx, gitDir, req.Commit, kukupolicy.MaxWorkBytes)
	if err != nil {
		return unavailable(report, "CANDIDATE_UNAVAILABLE", err.Error(), "fetch the complete SHA-1 candidate locally and resolve unsupported paths or links")
	}
	report.Tree, report.TreeSHA256 = candidate.Tree(), candidate.Digest()
	conflicted, confErr := candidateHasJJConflict(ctx, gitDir, req.Commit, candidate)
	if confErr != nil {
		return unavailable(report, "CANDIDATE_UNAVAILABLE", confErr.Error(), "fetch the complete SHA-1 candidate locally and resolve unsupported paths or links")
	}
	if conflicted {
		report.Outcome = "RED"
		report.Code = "CANDIDATE_CONFLICTED"
		report.Message = "candidate commit has unresolved Jujutsu conflicts"
		report.Fix = "resolve the conflicts in Jujutsu (jj resolve or edit the conflicted files), then run jj describe and jj new before checking again"
		report.Issues = append(report.Issues, Issue{report.Code, report.Message, report.Fix})
		return report
	}
	policies := []kukupolicy.Policy{p}
	candidatePolicyValid := false
	var candidatePolicy kukupolicy.Policy
	candidateRaw, candidateErr := candidate.ReadFile(PolicyPath, kukupolicy.MaxPolicyBytes)
	if candidateErr != nil {
		if report.PolicySource == "base" || !errors.Is(candidateErr, os.ErrNotExist) {
			report.Issues = append(report.Issues, Issue{"POLICY_INVALID_IN_CANDIDATE", "candidate policy is missing or unreadable", "restore a supported regular .kuku/policy.json in the candidate"})
		}
	} else {
		cp, e := kukupolicy.Decode(candidateRaw)
		if e != nil {
			var versionError *kukupolicy.Error
			if errors.As(e, &versionError) && (versionError.Code == kukupolicy.KukuTooOld || versionError.Code == kukupolicy.PolicyVersionStale) {
				return policyError(report, e)
			}
			report.Issues = append(report.Issues, Issue{"POLICY_INVALID_IN_CANDIDATE", e.Error(), "repair the candidate policy; the base policy still governs this run"})
		} else {
			candidatePolicyValid = true
			candidatePolicy = cp
			if cp.Line.Bookmark != p.Line.Bookmark {
				report.Issues = append(report.Issues, Issue{"POLICY_LINE_CHANGED", "candidate changes the protected line name", "keep the line unchanged in this policy change"})
			}
			changed := changedChecks(p, cp)
			if len(changed) > 0 {
				report.Issues = append(report.Issues, Issue{"POLICY_AMENDMENT_REQUIRED", "candidate removes or changes checks: " + strings.Join(changed, ", "), "review the policy amendment explicitly; this advice cannot authorize it"})
			}
			if cp.Digest() != p.Digest() && !sameSelected(p, cp) {
				policies = append(policies, cp)
			}
		}
	}
	created, err := os.MkdirTemp(req.WorkRoot, "kuku-check-")
	if err != nil {
		return unavailable(report, "WORK_ROOT_UNAVAILABLE", err.Error(), "provide writable temporary storage for a private clean copy")
	}

	work, err := filepath.EvalSymlinks(created)
	if err != nil {
		_ = os.RemoveAll(created)
		return unavailable(report, "WORK_ROOT_UNAVAILABLE", err.Error(), "provide writable temporary storage for a private clean copy")
	}
	defer removeScratch(work)

	leftovers := []Issue{}
	pathValue, err := executionPath(req.PATH)
	if err != nil {
		return unavailable(report, "TOOL_PATH_INVALID", err.Error(), "use PATH containing only absolute existing tool directories")
	}
	if req.ProfileGitDir != "" {

		pathValue = req.PATH
	}
	if req.Isolation != nil {
		if err := req.Isolation.Validate(false); err != nil {
			return unavailable(report, "CHECK_ISOLATION_INVALID", err.Error(), "pass a supported check isolation policy (off, env, unshare, or bwrap)")
		}
	}
	effectiveIsolation, isoErr := resolveCheckIsolation(p.Isolation, req.Isolation)
	if isoErr != nil {
		return unavailable(report, "CHECK_ISOLATION_REFUSED", isoErr.Error(), "keep or strengthen the base policy's isolation boundary; weakening via CLI is not permitted")
	}
	report.Isolation = effectiveIsolation.Describe()
	var localCheckUser *kukupolicy.CheckUserPolicy
	if req.ProfilePolicy != nil {
		localCheckUser = req.ProfilePolicy.CheckUser.Clone()
	}
	if report.PolicySource == "local-profile" && candidatePolicyValid {
		defaults := kukupolicy.ExecutionEnvironment(kukupolicy.LocalLandEnvDefaults(), pathValue, "", "")
		configured := make([]Command, 0, len(p.SelectedIDs()))
		for _, id := range p.SelectedIDs() {
			check := p.Checks[id]
			argv := append([]string{directTools[id]}, check.Args...)
			env := kukupolicy.ExecutionEnvironment(check.Env, pathValue, "", "")
			configured = append(configured, Command{Argv: argv, Env: env, Isolation: effectiveIsolation})
		}
		if _, covErr := ResolveCommittedListWithCheckUser(base, candidate, p.Line.Bookmark, pathValue, defaults, configured, localCheckUser); covErr != nil {
			var pErr *kukupolicy.Error
			if errors.As(covErr, &pErr) {
				report.Issues = append(report.Issues, Issue{pErr.Code, pErr.Message, pErr.Fix})
			} else {
				report.Issues = append(report.Issues, Issue{"COMMITTED_CHECKS_DIFFER", covErr.Error(), "align the committed .kuku/policy.json with the local profile checks before landing"})
			}
		}
	}
	var committedBaseCU *kukupolicy.CheckUserPolicy
	if report.PolicySource != "local-profile" {
		committedBaseCU = p.CheckUser
	}
	effCheckUser, cuErr := checkuser.ReconcileCheckUser(committedBaseCU, localCheckUser)
	if cuErr != nil {
		report.Isolation = "none (same uid)"
		var pErr *kukupolicy.Error
		if errors.As(cuErr, &pErr) {
			return unavailable(report, pErr.Code, pErr.Message, pErr.Fix)
		}
		return unavailable(report, "CHECK_USER_UNAVAILABLE", cuErr.Error(), "configure check_user in the selected profile")
	}
	if candidatePolicyValid && candidatePolicy.CheckUser != nil {
		if _, cuErr := checkuser.ReconcileCheckUser(candidatePolicy.CheckUser, localCheckUser); cuErr != nil {
			report.Isolation = "none (same uid)"
			var pErr *kukupolicy.Error
			if errors.As(cuErr, &pErr) {
				return unavailable(report, pErr.Code, pErr.Message, pErr.Fix)
			}
			return unavailable(report, "CHECK_USER_UNAVAILABLE", cuErr.Error(), "configure check_user in the selected profile")
		}
	}
	var inputs []Command
	for policyIndex, policy := range policies {
		if ctx.Err() != nil {
			return unavailable(report, "CHECK_CANCELLED", ctx.Err().Error(), "rerun the same check when ready")
		}
		if candidate.ByteCount() > policy.Limits.WorkBytes {
			return unavailable(report, "WORK_ROOT_FULL", "candidate tree exceeds policy limits.work_bytes", "raise the reviewed input-tree limit or reduce the candidate tree")
		}
		var policyCommittedCU *kukupolicy.CheckUserPolicy
		if report.PolicySource != "local-profile" || policyIndex > 0 {
			policyCommittedCU = policy.CheckUser
		}
		policyCheckUser, cuErr := checkuser.ReconcileCheckUser(policyCommittedCU, localCheckUser)
		if cuErr != nil {
			report.Isolation = "none (same uid)"
			var pErr *kukupolicy.Error
			if errors.As(cuErr, &pErr) {
				return unavailable(report, pErr.Code, pErr.Message, pErr.Fix)
			}
			return unavailable(report, "CHECK_USER_UNAVAILABLE", cuErr.Error(), "configure check_user in the selected profile")
		}
		if policyCheckUser == nil {
			policyCheckUser = effCheckUser
		}
		policyIso, err := resolveCheckIsolation(policy.Isolation, req.Isolation)
		if err != nil {
			return unavailable(report, "CHECK_ISOLATION_REFUSED", err.Error(), "keep or strengthen the policy's isolation boundary")
		}
		if policyCheckUser != nil {
			report.Isolation = policyCheckUser.Describe()
		} else {
			report.Isolation = policyIso.Describe()
		}
		var policyTools map[string]string
		if policyIndex == 0 {
			policyTools = directTools
		}
		for _, id := range policy.SelectedIDs() {
			var result CheckResult
			var cleanupErr error
			if policyCheckUser != nil {
				var executedIso string
				result, executedIso = runCheckViaCheckUser(ctx, candidate, policy, id, pathValue, policyIso, policyCheckUser, req.Pins, policyTools[id])
				if executedIso != "" {
					report.Isolation = policyCheckUser.Describe() + "; " + executedIso
				}
			} else {
				result, cleanupErr = runCheck(ctx, candidate, policy, id, work, pathValue, policyIso, req.Pins, policyTools[id])
			}
			report.Checks = append(report.Checks, result)
			check := policy.Checks[id]
			argv := result.Argv
			if check.Tool.Tree != "" {
				argv = append([]string{check.Tool.Tree}, check.Args...)
			}
			inputs = append(inputs, Command{
				Argv: argv, Env: result.Env, Dir: filepath.Clean(check.Params.Dir),
				ToolSHA256: result.ToolSHA256, InterpreterPath: result.InterpreterPath,
				InterpreterSHA256: result.InterpreterSHA256, Isolation: policyIso,
			})
			if cleanupErr != nil {
				leftovers = append(leftovers, Issue{"WORK_CLEANUP_FAILED", "check " + id + " finished, but its private copy could not be removed: " + cleanupErr.Error(), "remove the named private check directory once none of its processes is still running; the check result itself is unaffected"})
			}
		}
	}
	if req.Pins == nil {
		report.ToolClaim += ". No previous tool pins compared"
	}
	report.ToolClaim += ". " + Comparison(Identity(report.Tree, inputs), req.Compare)
	report.Outcome, report.Code, report.Message = "GREEN", "CHECKS_PASSED", "all selected checks passed in private clean copies; advice only"
	var unavailableCheck, storage Issue
	for _, check := range report.Checks {
		if check.RC != 0 || check.Code != "" && check.Code != "CHECK_PASSED" {
			report.Outcome, report.Code, report.Message, report.Fix = "RED", "CHECK_FAILED", "one or more selected checks failed", "fix the named check and rerun the same candidate"
			message := "check " + check.ID + " did not pass"
			if check.Message != "" {
				message += ": " + check.Message
			}
			isLocalProfileCheck := report.PolicySource == "local-profile" && check.PolicySHA256 == p.Digest()
			issue := Issue{check.Code, message, checkFix(check.Code, isLocalProfileCheck, p.Limits.OutputBytes)}
			if check.Code != "CHECK_FAILED" && unavailableCheck.Code == "" {
				unavailableCheck = issue
			}
			if check.Code == "CHECK_FAILED" && StorageHint(check.RC, check.Output) {
				issue.Message += " (possible machine storage failure)"
				issue.Fix = StorageFix
				storage = issue
			}
			report.Issues = append(report.Issues, issue)
		}
	}
	if unavailableCheck.Code != "" {
		report.Outcome = "UNAVAILABLE"
		report.Code, report.Message, report.Fix = unavailableCheck.Code, unavailableCheck.Message, unavailableCheck.Fix
	} else if storage.Code != "" {
		report.Message, report.Fix = storage.Message, storage.Fix
	}
	if len(report.Issues) > 0 {
		if report.Outcome == "GREEN" {
			report.Outcome = "RED"
		}
		if report.Code == "CHECKS_PASSED" {
			report.Code, report.Message, report.Fix = report.Issues[0].Code, report.Issues[0].Message, report.Issues[0].Fix
		}
	}
	if len(report.Checks) == 0 {
		return unavailable(report, "NO_CHECKS_RAN", "no selected check could run", "resolve the named policy, tool or execution issue")
	}
	report.Issues = append(report.Issues, leftovers...)
	if req.Commit == req.Base {
		report.Note = "candidate equals base (no committed changes above base); if your changes are still in @, run jj describe -m \"...\" && jj new first"
	}
	return report
}

// candidateHasJJConflict reports whether a commit carries unresolved Jujutsu
// conflicts in its Git commit headers (jj:trees / jj:conflict-labels) or in
// Jujutsu's Git conflict tree encoding (JJ-CONFLICT-README with .jjconflict-*).
func candidateHasJJConflict(ctx context.Context, gitDir, commitID string, candidate *bundle.PortableTree) (bool, error) {
	store, err := gitobject.Open(gitDir)
	if err != nil {
		return false, err
	}
	defer store.Close()
	obj, err := store.Read(ctx, commitID)
	if err != nil {
		return false, err
	}
	if obj.Kind == "commit" {
		headers := obj.Data
		if idx := bytes.Index(headers, []byte("\n\n")); idx >= 0 {
			headers = headers[:idx]
		}
		for _, line := range bytes.Split(headers, []byte("\n")) {
			if bytes.HasPrefix(line, []byte("jj:trees ")) || bytes.HasPrefix(line, []byte("jj:conflict-labels ")) {
				return true, nil
			}
		}
	}
	if candidate != nil {
		if _, rerr := candidate.ReadFile("JJ-CONFLICT-README", 64); rerr == nil &&
			bytes.Contains(candidate.CanonicalManifest(), []byte(".jjconflict-")) {
			return true, nil
		}
	}
	return false, nil
}

func isolationRank(mode string) int {
	switch mode {
	case kukupolicy.IsolationEnv:
		return 1
	case kukupolicy.IsolationUnshare:
		return 2
	case kukupolicy.IsolationBwrap:
		return 3
	default:
		return 0
	}
}

func resolveCheckIsolation(policyIso, reqIso *kukupolicy.CheckIsolationPolicy) (kukupolicy.CheckIsolationPolicy, error) {
	if policyIso == nil && reqIso == nil {
		return (&kukupolicy.CheckIsolationPolicy{}).Effective(), nil
	}
	if policyIso == nil {
		return reqIso.Effective(), nil
	}
	base := policyIso.Effective()
	if reqIso == nil {
		return base, nil
	}
	over := reqIso.Effective()
	if isolationRank(over.Mode) < isolationRank(base.Mode) {
		return kukupolicy.CheckIsolationPolicy{}, errors.New("requested isolation mode weakens base policy isolation")
	}
	if base.ROTree && !over.ROTree {
		over.ROTree = true
	}
	if base.Network != kukupolicy.NetworkInherit && over.Network == kukupolicy.NetworkInherit {
		return kukupolicy.CheckIsolationPolicy{}, errors.New("requested network=inherit weakens base policy network isolation")
	}
	return over, nil
}

// Each check starts from the immutable candidate, not a previous check's writes.
// Build outputs may be untracked; changing a tracked input cannot produce green.
func runCheck(ctx context.Context, candidate *bundle.PortableTree, policy kukupolicy.Policy, id, work, pathValue string, isolation kukupolicy.CheckIsolationPolicy, pins map[string]ToolPin, directTool string) (result CheckResult, cleanupErr error) {
	check := policy.Checks[id]
	toolName := check.Tool.Host
	if directTool != "" {
		toolName = directTool
	} else if toolName == "" {
		toolName = check.Tool.Tree
	}
	result = CheckResult{ID: id, PolicySHA256: policy.Digest(), Argv: append([]string{toolName}, check.Args...), Env: []string{}, RC: 255}
	fail := func(code string, err error) (CheckResult, error) {
		result.Code = code
		result.Message = err.Error()
		return result, nil
	}
	world, err := os.MkdirTemp(work, "check-")
	if err != nil {
		return fail("WORK_ROOT_UNAVAILABLE", err)
	}
	defer func() { cleanupErr = removeScratch(world) }()
	tree := filepath.Join(world, "tree")
	if err = candidate.Stage(ctx, tree); err != nil {
		return fail("TREE_STAGE_FAILED", err)
	}
	home, tmp := filepath.Join(world, "home"), filepath.Join(world, "tmp")
	for _, dir := range []string{home, tmp} {
		if err = os.Mkdir(dir, 0700); err != nil {
			return fail("WORK_ROOT_UNAVAILABLE", err)
		}
	}
	var executable string
	if directTool != "" {
		if !filepath.IsAbs(directTool) || filepath.Clean(directTool) != directTool {
			return fail("TOOL_UNAVAILABLE", errors.New("profile check executable must be a clean absolute path"))
		}
		executable, err = filepath.EvalSymlinks(directTool)
	} else {
		executable, err = resolveTool(check.Tool, tree, pathValue)
	}
	if err != nil {
		return fail("TOOL_UNAVAILABLE", err)
	}
	result.Argv = append([]string{executable}, check.Args...)
	if err := ConcreteTool(executable); err != nil {
		return fail("TOOL_UNAVAILABLE", err)
	}
	dir, err := filepath.EvalSymlinks(filepath.Join(tree, filepath.FromSlash(check.Params.Dir)))
	if err != nil || !within(tree, dir) {
		return fail("CHECK_DIRECTORY_INVALID", errors.New("working directory must exist inside the clean tree"))
	}
	result.Dir = dir
	pin, err := qualification.ExecutableDigest(executable)
	if err != nil {
		return fail("TOOL_UNAVAILABLE", err)
	}
	envList := kukupolicy.ExecutionEnvironment(check.Env, pathValue, home, tmp)
	binding, hasBinding := pins[executable]
	if !hasBinding && directTool != "" {
		binding, hasBinding = pins[directTool]
	}
	if directTool != "" && (!hasBinding || binding.SHA256 != pin) {
		result.ToolSHA256 = pin
		return fail("TOOL_PIN_MISMATCH", errors.New("the selected profile does not pin this concrete executable with its current bytes"))
	}
	if pins != nil && check.Tool.Host != "" && binding.SHA256 != pin {
		result.ToolSHA256 = pin
		return fail("TOOL_PIN_MISMATCH", errors.New("the selected profile does not pin this concrete executable with its current bytes"))
	}
	_, interpreter, code := qualification.AdviceCommand(result.Argv)
	if binding.InterpreterPath != "" && (code != "" || binding.InterpreterPath != interpreter) {
		return fail("TOOL_PIN_MISMATCH", errors.New("the selected profile's interpreter path changed"))
	}
	if code == "" && interpreter != "" {
		if err := ConcreteTool(interpreter); err != nil {
			return fail("INTERPRETER_UNAVAILABLE", err)
		}
		if binding.InterpreterPath != "" {
			actual, err := qualification.ExecutableDigest(interpreter)
			if err != nil || actual != binding.InterpreterSHA256 {
				return fail("TOOL_PIN_MISMATCH", errors.New("the selected profile's interpreter bytes changed"))
			}
		}
	}

	profileID := "kuku-" + hash([]byte(id))
	profile := plan.Profile{FullCheckSet: "full", CheckSets: []plan.CheckSet{{Name: "full", Execution: "local-static", Checks: []plan.Check{{ID: profileID, Argv: result.Argv, SHA256: pin}}}}, Classes: []plan.PathClass{}}
	profileSHA, err := plan.ProfileDigest(profile)
	if err != nil {
		return fail("CHECK_PROFILE_INVALID", err)
	}
	checks := []qualification.AdviceCheck{{ID: id, Argv: result.Argv, Env: envList, Dir: dir, SHA256: pin}}
	runCtx := ctx
	if isolation.Mode != kukupolicy.IsolationOff {
		runCtx = qualification.WithCheckIsolation(ctx, isolation)
	}
	results, err := qualification.RunAdvice(runCtx, checks, qualification.AdviceLimits{OutputBytes: policy.Limits.OutputBytes, Timeout: time.Duration(policy.Limits.TimeoutSeconds) * time.Second})
	if err != nil {
		if errors.Is(err, qualification.ErrCheckIsolationUnavailable) {
			return fail("CHECK_ISOLATION_UNAVAILABLE", err)
		}
		return fail("CHECK_RUNNER_FAILED", err)
	}
	if len(results) != 1 {
		return fail("CHECK_RUNNER_FAILED", errors.New("runner did not return exactly one selected check"))
	}
	r := results[0]
	if binding.InterpreterPath != "" && r.Code == "GREEN" && (r.InterpreterPath != binding.InterpreterPath || r.InterpreterSHA256 != binding.InterpreterSHA256) {
		return fail("TOOL_PIN_MISMATCH", errors.New("the runner measured a different interpreter from the selected profile"))
	}
	if r.Code == "GREEN" {
		r.Code = "CHECK_PASSED"
	}
	result = CheckResult{ID: r.ID, PolicySHA256: policy.Digest(), ProfileSHA256: profileSHA, Argv: r.Argv, ExecutedArgv: r.ExecutedArgv, Env: r.Env, Dir: r.Dir, ToolSHA256: r.SHA256, InterpreterPath: r.InterpreterPath, InterpreterSHA256: r.InterpreterSHA256, RC: r.RC, Code: r.Code, Output: string(r.Output), OutputSHA256: r.OutputSHA256, OutputDigestScope: "retained-output", OutputBytes: r.OutputBytes, Truncated: r.Truncated, DurationMillis: r.DurationMillis}
	if !utf8.Valid(r.Output) {
		result.Output = ""
		result.OutputBase64 = base64.StdEncoding.EncodeToString(r.Output)
	}
	if ctx.Err() == nil {
		if err = candidate.VerifyTracked(ctx, tree); err != nil {
			result.Code = "TREE_CHANGED_DURING_CHECK"
			result.Message = err.Error()
		}
	}
	return result, nil
}

func runCheckViaCheckUser(ctx context.Context, candidate *bundle.PortableTree, policy kukupolicy.Policy, id, pathValue string, isolation kukupolicy.CheckIsolationPolicy, checkUser *kukupolicy.CheckUserPolicy, pins map[string]ToolPin, directTool string) (CheckResult, string) {
	check := policy.Checks[id]
	toolName := check.Tool.Host
	if directTool != "" {
		toolName = directTool
	} else if toolName == "" {
		toolName = check.Tool.Tree
	}
	result := CheckResult{ID: id, PolicySHA256: policy.Digest(), Argv: append([]string{toolName}, check.Args...), Env: []string{}, RC: 255}
	fail := func(code string, err error) (CheckResult, string) {
		result.Code = code
		result.Message = err.Error()
		return result, ""
	}

	var executable, pin, treeTool string
	var binding ToolPin
	var hasBinding bool
	if check.Tool.Tree != "" && directTool == "" {
		treeTool = check.Tool.Tree
		rawBlob, err := candidate.ReadFile(treeTool, policy.Limits.WorkBytes)
		if err != nil {
			return fail("TOOL_UNAVAILABLE", err)
		}
		pin = hash(rawBlob)
		result.Argv = append([]string{treeTool}, check.Args...)
	} else {
		var err error
		if directTool != "" {
			if !filepath.IsAbs(directTool) || filepath.Clean(directTool) != directTool {
				return fail("TOOL_UNAVAILABLE", errors.New("profile check executable must be a clean absolute path"))
			}
			executable, err = filepath.EvalSymlinks(directTool)
		} else {
			executable, err = resolveTool(check.Tool, "", pathValue)
		}
		if err != nil {
			return fail("TOOL_UNAVAILABLE", err)
		}
		result.Argv = append([]string{executable}, check.Args...)
		if err := ConcreteTool(executable); err != nil {
			return fail("TOOL_UNAVAILABLE", err)
		}
		pin, err = qualification.ExecutableDigest(executable)
		if err != nil {
			return fail("TOOL_UNAVAILABLE", err)
		}
		binding, hasBinding = pins[executable]
		if !hasBinding && directTool != "" {
			binding, hasBinding = pins[directTool]
		}
		if directTool != "" && (!hasBinding || binding.SHA256 != pin) {
			result.ToolSHA256 = pin
			return fail("TOOL_PIN_MISMATCH", errors.New("the selected profile does not pin this concrete executable with its current bytes"))
		}
		if pins != nil && check.Tool.Host != "" && binding.SHA256 != pin {
			result.ToolSHA256 = pin
			return fail("TOOL_PIN_MISMATCH", errors.New("the selected profile does not pin this concrete executable with its current bytes"))
		}
		_, interpreter, code := qualification.AdviceCommand(result.Argv)
		if binding.InterpreterPath != "" && (code != "" || binding.InterpreterPath != interpreter) {
			return fail("TOOL_PIN_MISMATCH", errors.New("the selected profile's interpreter path changed"))
		}
		if code == "" && interpreter != "" {
			if err := ConcreteTool(interpreter); err != nil {
				return fail("INTERPRETER_UNAVAILABLE", err)
			}
			if binding.InterpreterPath != "" {
				actual, err := qualification.ExecutableDigest(interpreter)
				if err != nil || actual != binding.InterpreterSHA256 {
					return fail("TOOL_PIN_MISMATCH", errors.New("the selected profile's interpreter bytes changed"))
				}
			}
		}
	}

	var archiveBuf bytes.Buffer
	if err := candidate.WriteArchive(ctx, &archiveBuf); err != nil {
		return fail("TREE_STAGE_FAILED", err)
	}
	manifest := candidate.CanonicalManifest()
	profileID := "kuku-" + hash([]byte(id))
	profile := plan.Profile{FullCheckSet: "full", CheckSets: []plan.CheckSet{{Name: "full", Execution: "local-static", Checks: []plan.Check{{ID: profileID, Argv: result.Argv, SHA256: pin}}}}, Classes: []plan.PathClass{}}
	profileSHA, err := plan.ProfileDigest(profile)
	if err != nil {
		return fail("CHECK_PROFILE_INVALID", err)
	}
	var isoCopy *kukupolicy.CheckIsolationPolicy
	if isolation.Mode != "" && isolation.Mode != kukupolicy.IsolationOff {
		cp := isolation
		isoCopy = &cp
	}
	expectedProfile := checkuser.PinnedCheckProfile{
		ID:                id,
		Mode:              "advice",
		Argv:              append([]string(nil), result.Argv...),
		TreeTool:          treeTool,
		EnvOverrides:      check.Env,
		PathValue:         pathValue,
		Dir:               check.Params.Dir,
		ToolSHA256:        pin,
		InterpreterPath:   binding.InterpreterPath,
		InterpreterSHA256: binding.InterpreterSHA256,
		OutputBytes:       policy.Limits.OutputBytes,
		TimeoutSeconds:    policy.Limits.TimeoutSeconds,
		Isolation:         isoCopy,
		Setuid:            checkUser.AllowsSetuidCheck(id),
	}
	expectedProfileSHA, err := expectedProfile.BindingDigest()
	if err != nil {
		return fail("CHECK_PROFILE_INVALID", err)
	}
	pubReq := checkuser.PublicCheckRequest{
		Schema:                checkuser.PublicRequestSchema,
		Mode:                  "advice",
		CheckID:               id,
		ManifestSHA256:        state.Digest(manifest),
		ExpectedProfileSHA256: expectedProfileSHA,
	}
	r, err := checkuser.RunPublicCheck(ctx, checkUser, pubReq, manifest, archiveBuf.Bytes())
	if err != nil {
		var pErr *kukupolicy.Error
		if errors.As(err, &pErr) {
			return fail(pErr.Code, errors.New(pErr.Message))
		}
		return fail("CHECK_USER_UNAVAILABLE", err)
	}
	if r.ExecutedProfileSHA256 != expectedProfileSHA {
		return fail("CHECK_USER_PROFILE_MISMATCH", fmt.Errorf("worker executed profile %s != expected committed profile %s", r.ExecutedProfileSHA256, expectedProfileSHA))
	}
	if r.SHA256 != pin {
		return fail("TOOL_PIN_MISMATCH", errors.New("the worker executed a different tool digest than the selected profile pin"))
	}
	if binding.InterpreterPath != "" && r.Code == "GREEN" && (r.InterpreterPath != binding.InterpreterPath || r.InterpreterSHA256 != binding.InterpreterSHA256) {
		return fail("TOOL_PIN_MISMATCH", errors.New("the worker measured a different interpreter from the selected profile"))
	}
	code := r.Code
	if code == "GREEN" {
		code = "CHECK_PASSED"
	}
	result = CheckResult{
		ID: r.ID, PolicySHA256: policy.Digest(), ProfileSHA256: profileSHA,
		Argv: r.Argv, ExecutedArgv: r.ExecutedArgv, Env: r.Env, Dir: r.Dir,
		ToolSHA256: r.SHA256, InterpreterPath: r.InterpreterPath, InterpreterSHA256: r.InterpreterSHA256,
		RC: r.RC, Code: code, Output: string(r.Output), OutputSHA256: r.OutputSHA256,
		OutputDigestScope: "retained-output", OutputBytes: r.OutputBytes, Truncated: r.Truncated, DurationMillis: r.DurationMillis,
	}
	if !utf8.Valid(r.Output) {
		result.Output = ""
		result.OutputBase64 = base64.StdEncoding.EncodeToString(r.Output)
	}
	if r.TreeChanged {
		result.Code = "TREE_CHANGED_DURING_CHECK"
		result.Message = r.TreeChangedError
	}
	return result, r.ExecutedIsolation
}

func profilePolicyToKukuPolicy(pp ProfilePolicy, pins map[string]ToolPin) (kukupolicy.Policy, map[string]string, error) {
	if len(pp.Checks) == 0 {
		return kukupolicy.Policy{}, nil, &kukupolicy.Error{Code: "POLICY_UNAVAILABLE", Message: "local profile has no configured checks", Fix: "run kuku init with --check to configure a check command"}
	}
	checks := make(map[string]kukupolicy.Check, len(pp.Checks))
	selected := make([]string, 0, len(pp.Checks))
	directTools := make(map[string]string, len(pp.Checks))
	execBindings := make(map[string]kukupolicy.ExecutableBinding, len(pp.Checks))
	for _, pc := range pp.Checks {
		if len(pc.Argv) == 0 || !filepath.IsAbs(pc.Argv[0]) || filepath.Clean(pc.Argv[0]) != pc.Argv[0] {
			return kukupolicy.Policy{}, nil, &kukupolicy.Error{Code: "POLICY_UNAVAILABLE", Message: "local profile check " + pc.ID + " requires a clean absolute executable", Fix: "run kuku init again to rebind the check executable"}
		}
		if !validSHA(pc.ToolSHA) {
			return kukupolicy.Policy{}, nil, &kukupolicy.Error{Code: "TOOL_PIN_MISMATCH", Message: "local profile check " + pc.ID + " has no valid tool SHA-256 pin", Fix: "run kuku init again to rebind the check executable"}
		}
		pin, ok := pins[pc.Argv[0]]
		if !ok || pin.SHA256 != pc.ToolSHA {
			return kukupolicy.Policy{}, nil, &kukupolicy.Error{Code: "TOOL_PIN_MISMATCH", Message: "local profile check " + pc.ID + " does not match its concrete tool pin", Fix: "run kuku init again to rebind the check executable"}
		}
		var env map[string]string
		if len(pc.Env) > 0 {
			env = make(map[string]string, len(pc.Env))
			for k, v := range pc.Env {
				env[k] = v
			}
		}
		checks[pc.ID] = kukupolicy.Check{
			Tool:   kukupolicy.Tool{Host: filepath.Base(pc.Argv[0])},
			Args:   append([]string(nil), pc.Argv[1:]...),
			Env:    env,
			Params: kukupolicy.Params{Dir: "."},
		}
		selected = append(selected, pc.ID)
		directTools[pc.ID] = pc.Argv[0]
		execBindings[pc.ID] = kukupolicy.ExecutableBinding{Path: pc.Argv[0], SHA256: pc.ToolSHA}
	}
	limits := kukupolicy.Limits{
		OutputBytes:    pp.OutputBytes,
		TimeoutSeconds: pp.TimeoutSeconds,
		WorkBytes:      kukupolicy.DefaultWorkBytes,
	}
	p, err := kukupolicy.FromLocalProfile(pp.Line, checks, selected, limits, pp.Isolation, pp.CheckUser, kukupolicy.LocalProfileBinding{
		ProfileSHA256: pp.ProfileSHA256,
		Executables:   execBindings,
	})
	if err != nil {
		return kukupolicy.Policy{}, nil, err
	}
	return p, directTools, nil
}

func explicitPolicy(spec string) ([]byte, error) {
	file, digest, ok := strings.Cut(spec, "@")
	if !ok || file == "" || len(digest) != 64 || strings.Trim(digest, "0123456789abcdef") != "" {
		return nil, errors.New("expected FILE@SHA256")
	}
	f, err := os.OpenFile(file, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > kukupolicy.MaxPolicyBytes {
		return nil, errors.New("policy must be a bounded regular file")
	}
	raw, err := io.ReadAll(io.LimitReader(f, kukupolicy.MaxPolicyBytes+1))
	if err != nil || len(raw) > kukupolicy.MaxPolicyBytes || hash(raw) != digest {
		return nil, errors.New("explicit policy bytes do not match their digest")
	}
	return raw, nil
}

func changedChecks(base, candidate kukupolicy.Policy) []string {
	changed := []string{}
	for id, c := range base.Checks {
		n, ok := candidate.Checks[id]
		if !ok || !sameCheck(c, n) {
			changed = append(changed, id)
		}
	}
	position := 0
	for _, id := range candidate.SelectedIDs() {
		if position < len(base.SelectedIDs()) && id == base.SelectedIDs()[position] {
			position++
		}
	}
	if position != len(base.SelectedIDs()) {
		changed = append(changed, "profile:"+base.Line.Checks)
	}
	sort.Strings(changed)
	return changed
}

func sameSelected(a, b kukupolicy.Policy) bool {
	if a.Limits != b.Limits {
		return false
	}
	ids := a.SelectedIDs()
	if !reflect.DeepEqual(ids, b.SelectedIDs()) {
		return false
	}
	for _, id := range ids {
		if !sameCheck(a.Checks[id], b.Checks[id]) {
			return false
		}
	}
	return true
}

// CommittedResolution records the governing committed .kuku/policy.json digest
// and the matched committed check IDs (indexed by position in configured) when
// a committed policy governs the local check list.
type CommittedResolution struct {
	Governed      bool
	PolicySHA256  string
	CheckIDs      map[int]string
	UnselectedIDs []string
}

// RefuseCommittedCheckUser fails closed if any supplied tree carries a
// committed .kuku/policy.json that configures check_user without a compatible
// local profile.
func RefuseCommittedCheckUser(trees ...*bundle.PortableTree) error {
	_, err := ReconcileCommittedCheckUser(nil, trees...)
	return err
}

// ReconcileCommittedCheckUser verifies that any committed .kuku/policy.json
// check_user setting in trees is compatible with local (which must bind local
// socket paths), failing closed with CHECK_USER_UNAVAILABLE otherwise.
func ReconcileCommittedCheckUser(local *kukupolicy.CheckUserPolicy, trees ...*bundle.PortableTree) (*kukupolicy.CheckUserPolicy, error) {
	var priorDigest string
	effective, err := checkuser.ReconcileCheckUser(nil, local)
	if err != nil {
		return nil, err
	}
	for _, tree := range trees {
		if tree == nil {
			continue
		}
		raw, err := tree.ReadFile(PolicyPath, kukupolicy.MaxPolicyBytes)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, &kukupolicy.Error{
				Code:    "COMMITTED_POLICY_UNREADABLE",
				Message: "committed check policy is unreadable: " + err.Error(),
				Fix:     "restore a supported regular .kuku/policy.json before landing",
			}
		}
		digest := hash(raw)
		if priorDigest != "" && digest == priorDigest {
			continue
		}
		priorDigest = digest
		p, err := kukupolicy.Decode(raw)
		if err != nil {
			return nil, err
		}
		if p.CheckUser != nil {
			reconciled, err := checkuser.ReconcileCheckUser(p.CheckUser, local)
			if err != nil {
				return nil, err
			}
			effective = reconciled
		}
	}
	return effective, nil
}

// RequireCommittedList compares the configured selection, before ad-hoc
// extras, with the exact committed check list. A policy may require a check
// but cannot authorize running any new tool. Only locally consented, pinned
// commands can satisfy it. Projects with no committed policy retain the
// existing local contract.
func RequireCommittedList(base, candidate *bundle.PortableTree, line, path string, defaults []string, configured []Command) error {
	_, err := ResolveCommittedList(base, candidate, line, path, defaults, configured)
	return err
}

// ResolveCommittedList enforces RequireCommittedList without a local check_user
// socket profile (failing closed if committed policy requires check_user).
func ResolveCommittedList(base, candidate *bundle.PortableTree, line, path string, defaults []string, configured []Command) (CommittedResolution, error) {
	return ResolveCommittedListWithCheckUser(base, candidate, line, path, defaults, configured, nil)
}

// ResolveCommittedListWithCheckUser enforces RequireCommittedList and reconciles
// any committed .kuku/policy.json check_user setting against localCheckUser.
func ResolveCommittedListWithCheckUser(base, candidate *bundle.PortableTree, line, path string, defaults []string, configured []Command, localCheckUser *kukupolicy.CheckUserPolicy) (CommittedResolution, error) {
	refuse := func(message string) (CommittedResolution, error) {
		return CommittedResolution{}, &kukupolicy.Error{Code: "COMMITTED_CHECKS_DIFFER", Message: message,
			Fix: "compare the selected checks with the committed .kuku/policy.json and bind the required concrete tools. A local replacement or an extra shell check cannot waive them"}
	}
	var prior *kukupolicy.Policy
	var resolved CommittedResolution
	for _, tree := range []*bundle.PortableTree{base, candidate} {
		raw, err := tree.ReadFile(PolicyPath, kukupolicy.MaxPolicyBytes)
		if errors.Is(err, os.ErrNotExist) && prior == nil {
			continue
		}
		if err != nil {
			return refuse("committed check policy is missing or unreadable: " + err.Error())
		}
		if prior != nil && hash(raw) == prior.Digest() {
			continue
		}
		p, err := kukupolicy.Decode(raw)
		if err != nil {
			return CommittedResolution{}, err
		}
		if p.CheckUser != nil {
			if _, err := checkuser.ReconcileCheckUser(p.CheckUser, localCheckUser); err != nil {
				return CommittedResolution{}, err
			}
		}
		if p.Line.Bookmark != line {
			return refuse("the committed policy names a different protected line")
		}
		if prior != nil && len(changedChecks(*prior, p)) != 0 {
			return CommittedResolution{}, &kukupolicy.Error{Code: "POLICY_AMENDMENT_REQUIRED", Message: "candidate removes or changes committed checks", Fix: "review the policy amendment explicitly. Local profile changes cannot authorize it"}
		}
		prior = &p
		position := 0
		matchedIDs := make(map[int]string, len(p.SelectedIDs()))
		for _, id := range p.SelectedIDs() {
			required := p.Checks[id]
			if required.Tool.Tree != "" || filepath.Clean(required.Params.Dir) != "." {
				return refuse("check " + id + " needs a tree executable or working directory that local profiles cannot bind")
			}
			tool, err := resolveTool(required.Tool, "", path)
			if err != nil {
				return refuse("check " + id + " is unavailable on the frozen PATH: " + err.Error())
			}
			expected := environmentMap(defaults)
			for key, value := range required.Env {
				expected[key] = value
			}
			matched := false
			for position < len(configured) {
				idx := position
				c := configured[position]
				position++
				if !reflect.DeepEqual(c.Argv, append([]string{tool}, required.Args...)) || len(c.Env) != len(expected) {
					continue
				}
				if !reflect.DeepEqual(environmentMap(c.Env), expected) {
					continue
				}
				want, actual := p.Isolation.Effective(), c.Isolation.Effective()
				if _, err = resolveCheckIsolation(p.Isolation, &actual); err != nil ||
					want.ROTree && !actual.ROTree || want.Network == kukupolicy.NetworkStrict && actual.Network != want.Network ||
					want.EffectiveLauncherVerification() == kukupolicy.LauncherVerifyPinned && actual.EffectiveLauncherVerification() != kukupolicy.LauncherVerifyPinned {
					return refuse("check " + id + " requires stronger isolation than the local profile")
				}
				matchedIDs[idx] = id
				matched = true
				break
			}
			if !matched {
				return refuse("configured checks do not cover committed check " + id + " in order with the required command and environment")
			}
		}
		resolved = CommittedResolution{
			Governed:      true,
			PolicySHA256:  p.Digest(),
			CheckIDs:      matchedIDs,
			UnselectedIDs: p.UnselectedIDs(),
		}
	}
	return resolved, nil
}

// RequireCommittedReview enforces any review.required_for rule present in the
// base or candidate committed .kuku/policy.json. Either tree requiring review
// for actor or classes blocks landing unless approval is non-empty.
func RequireCommittedReview(base, candidate *bundle.PortableTree, actor string, classes []string, approval string) error {
	var priorDigest string
	for _, tree := range []*bundle.PortableTree{base, candidate} {
		if tree == nil {
			continue
		}
		raw, err := tree.ReadFile(PolicyPath, kukupolicy.MaxPolicyBytes)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return &kukupolicy.Error{
				Code:    "COMMITTED_POLICY_UNREADABLE",
				Message: "committed review policy is unreadable: " + err.Error(),
				Fix:     "restore a supported regular .kuku/policy.json before landing",
			}
		}
		digest := hash(raw)
		if priorDigest != "" && digest == priorDigest {
			continue
		}
		priorDigest = digest
		p, err := kukupolicy.Decode(raw)
		if err != nil {
			return err
		}
		if rule, required := p.Review.Match(actor, classes); required && strings.TrimSpace(approval) == "" {
			return &kukupolicy.Error{
				Code:    "HUMAN_REVIEW_REQUIRED",
				Message: fmt.Sprintf("human review is required by review.required_for rule %q", rule),
				Fix:     fmt.Sprintf("obtain human approval and rerun with --review-approval <reviewer>:<ref> (recorded, not verified; or remove %q from review.required_for)", rule),
			}
		}
	}
	return nil
}

func environmentMap(env []string) map[string]string {
	values := make(map[string]string, len(env))
	for _, row := range env {
		key, value, _ := strings.Cut(row, "=")
		values[key] = value
	}
	return values
}

func sameCheck(a, b kukupolicy.Check) bool {
	if a.Params.Dir == "" {
		a.Params.Dir = "."
	}
	if b.Params.Dir == "" {
		b.Params.Dir = "."
	}
	x, err := json.Marshal(a)
	if err != nil {
		return false
	}
	y, err := json.Marshal(b)
	return err == nil && string(x) == string(y)
}

func executionPath(value string) (string, error) {
	if value == "" {
		value = plan.LegacyExecutionPath
	}
	dirs := strings.Split(value, string(os.PathListSeparator))
	seen := map[string]bool{}
	out := []string{}
	for _, dir := range dirs {
		if !filepath.IsAbs(dir) || strings.ContainsAny(dir, "\x00\r\n") {
			return "", errors.New("PATH contains a relative, empty or invalid entry")
		}
		resolved, err := filepath.EvalSymlinks(dir)
		if err != nil {
			continue
		}
		info, err := os.Stat(resolved)
		if err != nil || !info.IsDir() {
			continue
		}
		if !seen[resolved] {
			seen[resolved] = true
			out = append(out, resolved)
		}
	}
	if len(out) == 0 {
		return "", errors.New("PATH contains no available absolute tool directory")
	}
	return strings.Join(out, string(os.PathListSeparator)), nil
}

func resolveTool(tool kukupolicy.Tool, root, pathValue string) (string, error) {
	if tool.Tree != "" {
		p, err := filepath.EvalSymlinks(filepath.Join(root, filepath.FromSlash(tool.Tree)))
		if err != nil {
			return "", err
		}
		if !within(root, p) {
			return "", errors.New("tree tool escapes clean root")
		}
		return p, nil
	}
	for _, dir := range filepath.SplitList(pathValue) {
		p := filepath.Join(dir, tool.Host)
		info, err := os.Stat(p)
		if err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0 {
			return filepath.EvalSymlinks(p)
		}
	}
	return "", fmt.Errorf("tool %q is not on the execution PATH", tool.Host)
}

func within(root, p string) bool {
	rel, err := filepath.Rel(root, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

func checkFix(code string, localProfile bool, outputCap int64) string {
	switch code {
	case "TREE_CHANGED_DURING_CHECK":
		return "keep tracked check inputs unchanged; write generated files or test mutations to temporary copies"
	case "TOOL_UNAVAILABLE", "TOOL_PIN_MISMATCH", "TOOL_CHANGED":
		return "install the intended concrete tool and verify its bytes. After an intended upgrade run kuku init again and use the new profile, then rerun the same candidate"
	case "WORK_ROOT_UNAVAILABLE", "TREE_STAGE_FAILED":
		return StorageFix
	case "INTERPRETER_UNPINNED", "INTERPRETER_INVALID":
		return "use a direct interpreter shebang or name the interpreter as the policy tool"
	case "INTERPRETER_UNAVAILABLE":
		return "install the shebang's named interpreter or select an existing direct interpreter as the policy tool"
	case "EXEC_START":
		return "use a tool built for this machine, or give the executable script a valid direct interpreter shebang"
	case "CHECK_DIRECTORY_INVALID", "DIRECTORY_INVALID", "DIRECTORY_CHANGED":
		return "set params.dir to an existing stable directory inside the checked tree"
	case "OUTPUT_LIMIT":
		if localProfile {
			return "the check wrote more than the profile's " + strconv.FormatInt(outputCap, 10) + " byte output cap; make it quieter, for example by sending verbose logs to a file under TMPDIR"
		}
		return "reduce check output or raise the reviewed limits.output_bytes and rerun"
	case "CHECK_TIMEOUT":
		if localProfile {
			return "the check ran past its time limit; fix the slow or hanging step"
		}
		return "fix the slow check or adjust the reviewed limits.timeout_seconds and rerun"
	case "CHECK_CANCELLED":
		return "rerun the same candidate when ready"
	case "WORK_CLEANUP_FAILED":
		return "remove the named private test directory after stopping its processes, then rerun"
	default:
		return "fix the named check or local execution failure and rerun the same candidate"
	}
}
