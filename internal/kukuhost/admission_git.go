package kukuhost

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/bundle"
	"github.com/prismyard/kukunochi/internal/helpers"
	"github.com/prismyard/kukunochi/internal/kukucheck"
	"github.com/prismyard/kukunochi/internal/qualification"
	"github.com/prismyard/kukunochi/internal/state"
	"github.com/prismyard/kukunochi/internal/sysport"
)

const (
	defaultCheckOutputLimit = 1 << 20
	maxCheckOutputLimit     = 8 << 20
	maxHostExecutableBytes  = 256 << 20
)

// checkRefusal records a completed check with a policy result. Failures to
// start, time, capture, or verify a check have no durable policy disposition.
type checkRefusal struct {
	id     string
	reason string
}

func (e *checkRefusal) Error() string {
	return fmt.Sprintf("host check %q %s", e.id, e.reason)
}

// HostCheck is trusted host configuration. No wire request can add a command,
// argument, environment variable, working directory, or output destination.
type HostCheck struct {
	ID          string
	Argv        []string
	Timeout     time.Duration
	OutputLimit int
}

// GitAdmission imports a submitted object closure and checks its exact tree.
// It has no protected-reference mutation method; Service owns the only CAS.
type GitAdmission struct {
	Repository     GitRepository
	RepositoryName string
	Line           string
	StageRoot      string
	MaxTreeBytes   int64
	Checks         []HostCheck
}

func (a GitAdmission) Validate() error {
	if err := a.Repository.valid(); err != nil {
		return err
	}
	if !portableToken(a.RepositoryName, 128) || !validLine(a.Line) || a.Repository.Reference != "refs/heads/"+a.Line {
		return errors.New("invalid Git admission repository binding")
	}
	if !physicalAbsolutePath(a.StageRoot) || a.StageRoot == string(filepath.Separator) {
		return errors.New("invalid Git admission stage root")
	}
	if err := checkHostDirectory(a.StageRoot, true); err != nil {
		return fmt.Errorf("Git admission stage root must be an existing private physical directory: %w", err)
	}
	if a.MaxTreeBytes <= 0 || a.MaxTreeBytes > bundle.DefaultPortableMaxBytes {
		return errors.New("invalid Git admission tree bound")
	}
	if len(a.Checks) == 0 || len(a.Checks) > 64 {
		return errors.New("Git admission requires one to 64 host checks")
	}
	seen := make(map[string]bool, len(a.Checks))
	for _, check := range a.Checks {
		if !portableToken(check.ID, 128) || seen[check.ID] || len(check.Argv) == 0 || len(check.Argv) > 128 || check.Timeout <= 0 || check.Timeout > 24*time.Hour || check.OutputLimit < 0 || check.OutputLimit > maxCheckOutputLimit {
			return errors.New("invalid Git admission check")
		}
		seen[check.ID] = true
		for i, argument := range check.Argv {
			if argument == "" || len(argument) > 4096 || !utf8.ValidString(argument) || strings.ContainsAny(argument, "\x00\r\n") || i == 0 && (!filepath.IsAbs(argument) || filepath.Clean(argument) != argument) {
				return errors.New("invalid Git admission check argument")
			}
		}
	}
	return nil
}

func (a GitAdmission) Admission() Admission {
	return a.Admit
}

type hostCheckDigest struct {
	ID                string   `json:"id"`
	Argv              []string `json:"argv"`
	ExecutableSHA256  string   `json:"executable_sha256"`
	InterpreterPath   string   `json:"interpreter_path,omitempty"`
	InterpreterSHA256 string   `json:"interpreter_sha256,omitempty"`
	TimeoutNanos      int64    `json:"timeout_nanos"`
	OutputLimit       int      `json:"output_limit"`
}

type hostPolicySnapshot struct {
	Version      int               `json:"version"`
	Repository   string            `json:"repository"`
	Line         string            `json:"line"`
	GitPath      string            `json:"git_path"`
	GitSHA256    string            `json:"git_sha256"`
	GitDir       string            `json:"git_dir"`
	StageRoot    string            `json:"stage_root"`
	MaxTreeBytes int64             `json:"max_tree_bytes"`
	Environment  []string          `json:"environment"`
	Checks       []hostCheckDigest `json:"checks"`
}

// PolicyIdentity computes the canonical digest and ordered check IDs over the
// configured admission policy and the current on-disk Git and check binaries.
func (a GitAdmission) PolicyIdentity() (string, []string, error) {
	digest, ids, _, err := a.policyIdentity()
	return digest, ids, err
}

const hostCheckPath = "/usr/bin:/bin"

func hostCheckEnvironment(home, temporary string) []string {
	return []string{
		"HOME=" + home, "TMPDIR=" + temporary, "PATH=" + hostCheckPath,
		"LC_ALL=C", "LANG=C", "GOTOOLCHAIN=local", "RUSTUP_AUTO_INSTALL=0",
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0", "GIT_NO_REPLACE_OBJECTS=1",
	}
}

func measureHostCheck(check HostCheck) (hostCheckDigest, error) {
	sha, err := hashHostExecutable(check.Argv[0])
	if err != nil {
		return hostCheckDigest{}, err
	}
	executable, err := filepath.EvalSymlinks(check.Argv[0])
	if err != nil {
		return hostCheckDigest{}, err
	}
	if err := kukucheck.ConcreteTool(check.Argv[0]); err != nil {
		return hostCheckDigest{}, err
	}
	if filepath.Base(executable) == "env" {
		return hostCheckDigest{}, errors.New("host check requires a concrete executable instead of an env dispatcher")
	}
	_, interpreter, code := qualification.AdviceCommand([]string{executable})
	if code != "" {
		return hostCheckDigest{}, fmt.Errorf("host check %q requires a concrete executable or direct interpreter: %s", check.ID, code)
	}
	binding := hostCheckDigest{
		ID: check.ID, Argv: append([]string(nil), check.Argv...),
		ExecutableSHA256: sha, TimeoutNanos: int64(check.Timeout), OutputLimit: check.OutputLimit,
		InterpreterPath: interpreter,
	}
	if interpreter != "" {
		if err := kukucheck.ConcreteTool(interpreter); err != nil {
			return hostCheckDigest{}, err
		}
		if binding.InterpreterSHA256, err = hashHostExecutable(interpreter); err != nil {
			return hostCheckDigest{}, err
		}
	}
	return binding, nil
}

// This is a private digest input. The wire and journal carry the existing
// opaque policy digest, never a machine path or the private environment.
func (a GitAdmission) policyIdentity() (string, []string, []hostCheckDigest, error) {
	if err := a.Validate(); err != nil {
		return "", nil, nil, err
	}
	gitSHA, err := hashHostExecutable(a.Repository.Executable)
	if err != nil {
		return "", nil, nil, err
	}
	checks := make([]hostCheckDigest, len(a.Checks))
	checkIDs := make([]string, len(a.Checks))
	for i, check := range a.Checks {
		binding, err := measureHostCheck(check)
		if err != nil {
			return "", nil, nil, err
		}
		checks[i] = binding
		checkIDs[i] = check.ID
	}
	raw, err := json.Marshal(hostPolicySnapshot{
		Version:      WireVersion,
		Repository:   a.RepositoryName,
		Line:         a.Line,
		GitPath:      a.Repository.Executable,
		GitSHA256:    gitSHA,
		GitDir:       a.Repository.GitDir,
		StageRoot:    a.StageRoot,
		MaxTreeBytes: a.MaxTreeBytes,
		Environment:  hostCheckEnvironment("<private-home>", "<private-tmp>"),
		Checks:       checks,
	})
	if err != nil {
		return "", nil, nil, err
	}
	return state.Digest(raw), checkIDs, checks, nil
}

func hashHostExecutable(path string) (string, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", fmt.Errorf("host executable path must be clean and absolute: %s", path)
	}
	before, err := os.Stat(path)
	if err != nil || !before.Mode().IsRegular() || !ownedInfo(before, true) ||
		before.Mode().Perm()&0o022 != 0 || before.Mode().Perm()&0o111 == 0 ||
		before.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 || before.Size() > maxHostExecutableBytes {
		return "", errors.Join(fmt.Errorf("host executable is not a bounded safe regular executable: %s", path), err)
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !sameExecutableStat(before, opened) {
		return "", errors.Join(fmt.Errorf("host executable changed on open: %s", path), err)
	}
	hasher := sha256.New()
	n, err := io.Copy(hasher, io.LimitReader(f, maxHostExecutableBytes+1))
	if err != nil || n != opened.Size() || n > maxHostExecutableBytes {
		return "", errors.Join(fmt.Errorf("read host executable bytes failed: %s", path), err)
	}
	after, err := os.Stat(path)
	if err != nil || !sameExecutableStat(opened, after) {
		return "", errors.Join(fmt.Errorf("host executable changed while hashing: %s", path), err)
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

func sameExecutableStat(a, b os.FileInfo) bool {
	if a == nil || b == nil || !os.SameFile(a, b) || a.Mode() != b.Mode() || a.Size() != b.Size() {
		return false
	}
	x, xOK := a.Sys().(*syscall.Stat_t)
	y, yOK := b.Sys().(*syscall.Stat_t)
	return xOK && yOK && x.Uid == y.Uid && x.Gid == y.Gid && sysport.Mtim(x) == sysport.Mtim(y)
}

// Admit may leave unreachable candidate objects in the host object store.
// Those objects grant no landing authority and make an identical retry cheap.
func (a GitAdmission) Admit(ctx context.Context, submission Submission, pack []byte) (resultErr error) {
	if err := a.Validate(); err != nil {
		return err
	}
	if err := submission.Validate(); err != nil {
		return err
	}
	if submission.Repository != a.RepositoryName || submission.Line != a.Line {
		return errors.New("submission differs from the configured Git destination")
	}
	if err := a.Repository.verifyObjectFormat(ctx); err != nil {
		return err
	}
	if err := a.Repository.verifyStandaloneStore(ctx); err != nil {
		return err
	}
	if int64(len(pack)) != submission.BundleSize {
		return errors.New("submitted pack length differs")
	}
	digest := sha256.Sum256(pack)
	if hex.EncodeToString(digest[:]) != submission.BundleSHA256 {
		return errors.New("submitted pack digest differs")
	}
	beforePolicy, checkIDs, bindings, err := a.policyIdentity()
	if err != nil {
		return err
	}
	head, err := a.Repository.Head(ctx)
	if err != nil {
		return err
	}
	if head != submission.Expected {
		return errors.New("protected line differs from the submitted expected tip")
	}
	if err := a.Repository.ImportPack(ctx, pack); err != nil {
		return err
	}
	if err := a.Repository.verifyLinearDescendant(ctx, submission.Expected, submission.Candidate); err != nil {
		return err
	}
	portable, err := bundle.BuildPortable(ctx, a.Repository.GitDir, submission.Candidate, a.MaxTreeBytes)
	if err != nil {
		return err
	}
	base, err := bundle.BuildPortable(ctx, a.Repository.GitDir, submission.Expected, a.MaxTreeBytes)
	if err != nil {
		return fmt.Errorf("cannot inspect committed host check policy: %w", err)
	}
	defaults := hostCheckEnvironment("<private-home>", "<private-tmp>")
	var selected []kukucheck.Command
	for _, binding := range bindings {
		tool, err := filepath.EvalSymlinks(binding.Argv[0])
		if err != nil {
			return err
		}
		selected = append(selected, kukucheck.Command{Argv: append([]string{tool}, binding.Argv[1:]...), Env: defaults, Dir: "."})
	}
	if err := kukucheck.RequireCommittedList(base, portable, a.Line, hostCheckPath, defaults, selected); err != nil {
		return fmt.Errorf("host check list does not cover committed policy: %w", err)
	}
	stageFingerprint := state.Digest([]byte(submission.Fingerprint() + ":" + beforePolicy))
	attempt, err := newAdmissionStaging(ctx, a.StageRoot, stageFingerprint)
	if err != nil {
		return err
	}
	defer func() {
		if err := attempt.close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("clean admission staging: %w", err))
		}
	}()
	parent := filepath.Join(a.StageRoot, attempt.name)
	stage := filepath.Join(parent, "tree")
	if err := portable.Stage(ctx, stage); err != nil {
		return err
	}
	home, temporary := filepath.Join(parent, "home"), filepath.Join(parent, "tmp")
	if err := os.Mkdir(home, 0o700); err != nil {
		return err
	}
	if err := os.Mkdir(temporary, 0o700); err != nil {
		return err
	}
	environment := hostCheckEnvironment(home, temporary)
	verifyUnchangedPolicy := func() error {
		afterPolicy, _, policyErr := a.PolicyIdentity()
		if policyErr != nil {
			return policyErr
		}
		if afterPolicy != beforePolicy {
			return errors.New("host check policy or executable changed during admission")
		}
		return nil
	}
	for i, check := range a.Checks {

		binding, err := measureHostCheck(check)
		if err != nil || !reflect.DeepEqual(binding, bindings[i]) {
			return errors.Join(errors.New("host check policy or executable changed during admission"), err)
		}
		limit := check.OutputLimit
		if limit == 0 {
			limit = defaultCheckOutputLimit
		}
		bound, cancel := context.WithTimeout(ctx, check.Timeout)
		result := helpers.RunProcess(bound, helpers.ProcessSpec{
			Path: check.Argv[0], Args: append([]string(nil), check.Argv[1:]...),
			Dir: stage, Env: environment, OutputLimit: limit,
			ExtraFiles: []*os.File{attempt.lease}, ContainDescendants: true,
		})
		cancel()
		if result.Err != nil {
			return fmt.Errorf("host check %q custody: %w", check.ID, result.Err)
		}
		if result.Exit < 0 {
			return fmt.Errorf("host check %q terminated by signal", check.ID)
		}
		if result.Exit > 0 {
			if err := verifyUnchangedPolicy(); err != nil {
				return err
			}
			recordAdmissionEvidence(ctx, beforePolicy, checkIDs)
			reason := fmt.Sprintf("exited %d", result.Exit)
			if kukucheck.StorageHint(result.Exit, string(result.Stderr)) || kukucheck.StorageHint(result.Exit, string(result.Stdout)) {
				reason += " with a possible host storage failure. Inspect staging space, quota and file size limits"
			}
			return &checkRefusal{id: check.ID, reason: reason}
		}
		if err := portable.VerifyTracked(ctx, stage); err != nil {
			if errors.Is(err, bundle.ErrTrackedSourceChanged) {
				if pErr := verifyUnchangedPolicy(); pErr != nil {
					return pErr
				}
				recordAdmissionEvidence(ctx, beforePolicy, checkIDs)
				return &checkRefusal{id: check.ID, reason: "changed committed source"}
			}
			return fmt.Errorf("verify source after host check %q: %w", check.ID, err)
		}
	}
	if err := verifyUnchangedPolicy(); err != nil {
		return err
	}
	recordAdmissionEvidence(ctx, beforePolicy, checkIDs)
	return nil
}
