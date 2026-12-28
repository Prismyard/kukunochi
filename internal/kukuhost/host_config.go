package kukuhost

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/bundle"
)

// HostConfig is local operator policy for exactly one repository and line.
// Neither its path nor any of its execution settings occur in a wire request.
type HostConfig struct {
	Version           int               `json:"version"`
	GitPath           string            `json:"git_path"`
	GitDir            string            `json:"git_dir"`
	JournalPath       string            `json:"journal_path"`
	StageRoot         string            `json:"stage_root"`
	Repository        string            `json:"repository"`
	Line              string            `json:"line"`
	GitTimeoutSeconds int               `json:"git_timeout_seconds"`
	MaxTreeBytes      int64             `json:"max_tree_bytes"`
	Checks            []HostCheckConfig `json:"checks"`
	Authorizations    []Authorization   `json:"authorizations"`
}

type HostCheckConfig struct {
	ID             string   `json:"id"`
	Argv           []string `json:"argv"`
	TimeoutSeconds int      `json:"timeout_seconds"`
	OutputLimit    int      `json:"output_limit"`
}

// DefaultHostConfigPath takes the account database's home, never a wire value
// or the SSH client's HOME environment. Receive has no config-path argument.
func DefaultHostConfigPath(accountHome string) (string, error) {
	if !physicalAbsolutePath(accountHome) {
		return "", errors.New("invalid authenticated account home")
	}
	return filepath.Join(accountHome, ".config", "kuku", "stones-host.json"), nil
}

func DefaultClientConfigPath(accountHome string) (string, error) {
	if !physicalAbsolutePath(accountHome) {
		return "", errors.New("invalid account home")
	}
	return filepath.Join(accountHome, ".config", "kuku", "stones-client.json"), nil
}

func physicalAbsolutePath(value string) bool {
	return len(value) > 1 && len(value) <= 4096 && utf8.ValidString(value) && filepath.IsAbs(value) && filepath.Clean(value) == value && !containsControl(value)
}

func containsControl(value string) bool {
	for _, ch := range value {
		if ch < 32 || ch == 127 {
			return true
		}
	}
	return false
}

func (c HostConfig) Validate() error {
	if c.Version != WireVersion {
		return errors.New("unsupported Stones host config version")
	}
	for _, value := range []string{c.GitPath, c.GitDir, c.JournalPath, c.StageRoot} {
		if !physicalAbsolutePath(value) {
			return errors.New("Stones host paths must be clean absolute paths")
		}
	}
	if !portableToken(c.Repository, 128) || !validLine(c.Line) {
		return errors.New("invalid Stones host destination")
	}
	paths := []string{c.GitDir, c.JournalPath, c.StageRoot}
	for i, first := range paths {
		for _, second := range paths[i+1:] {
			if pathsOverlap(first, second) {
				return errors.New("Stones Git, journal and stage paths must not overlap")
			}
		}
	}
	if c.GitTimeoutSeconds < 1 || c.GitTimeoutSeconds > 300 || c.MaxTreeBytes < 1 || c.MaxTreeBytes > bundle.DefaultPortableMaxBytes {
		return errors.New("Stones host limits outside bounds")
	}
	if err := ValidateAuthorizations(c.Authorizations); err != nil {
		return err
	}
	for _, row := range c.Authorizations {
		if row.Repository != c.Repository || row.Line != c.Line {
			return errors.New("authorization differs from the configured host destination")
		}
	}
	if len(c.Checks) < 1 || len(c.Checks) > 64 {
		return errors.New("Stones host requires one to 64 checks")
	}
	seen := make(map[string]bool, len(c.Checks))
	for _, check := range c.Checks {
		if !portableToken(check.ID, 128) || seen[check.ID] || len(check.Argv) < 1 || len(check.Argv) > 128 || check.TimeoutSeconds < 1 || check.TimeoutSeconds > 86400 || check.OutputLimit < 0 || check.OutputLimit > maxCheckOutputLimit {
			return errors.New("invalid Stones host check")
		}
		seen[check.ID] = true
		for i, arg := range check.Argv {
			if arg == "" || len(arg) > 4096 || !utf8.ValidString(arg) || containsControl(arg) || i == 0 && !physicalAbsolutePath(arg) {
				return errors.New("invalid Stones host check argument")
			}
		}
	}
	return nil
}

func pathsOverlap(first, second string) bool {
	return first == second || strings.HasPrefix(first, second+string(filepath.Separator)) || strings.HasPrefix(second, first+string(filepath.Separator))
}

func DecodeHostConfig(raw []byte) (HostConfig, error) {
	if len(raw) == 0 || len(raw) > MaxConfigSize {
		return HostConfig{}, errors.New("Stones host config exceeds size bound")
	}
	var c HostConfig
	if err := decodeCanonical(raw, &c); err != nil {
		return HostConfig{}, err
	}
	return c, c.Validate()
}

func EncodeHostConfig(c HostConfig) ([]byte, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(c)
	if len(raw) > MaxConfigSize {
		return nil, errors.New("Stones host config exceeds size bound")
	}
	return raw, err
}

func LoadHostConfig(path string) (HostConfig, error) {
	raw, err := readPrivateConfig(path)
	if err != nil {
		return HostConfig{}, err
	}
	return DecodeHostConfig(raw)
}

func LoadClientConfig(path string) (ClientConfig, error) {
	raw, err := readPrivateConfig(path)
	if err != nil {
		return ClientConfig{}, err
	}
	return DecodeClientConfig(raw)
}

func (c HostConfig) validateAccountHome(accountHome string) error {
	if err := c.Validate(); err != nil {
		return err
	}
	if !physicalAbsolutePath(accountHome) {
		return errors.New("invalid authenticated account home")
	}
	for _, path := range []string{c.GitDir, c.JournalPath, c.StageRoot} {
		if path == accountHome || strings.HasPrefix(accountHome, path+string(filepath.Separator)) {
			return errors.New("Stones mutable root contains the authenticated account home")
		}
	}
	return checkHostDirectory(filepath.Dir(c.JournalPath), true)
}

// QueryFor reads the authorized request's journal independently of the Git
// repository, staging directory, and executables required for admission.
func (c HostConfig) QueryFor(ctx context.Context, accountHome string, query Request) (Response, error) {
	if err := query.Validate(); err != nil || query.Operation != OpQuery {
		return Response{}, errors.New("a valid query is required")
	}
	if err := c.validateAccountHome(accountHome); err != nil {
		return Response{}, err
	}
	if err := ctx.Err(); err != nil {
		return Response{}, err
	}
	response := Response{Version: WireVersion, Operation: OpQuery}
	j, err := existingJournal(c.JournalPath)
	if err == nil {
		response.Result, err = j.query(ctx, query.RequestID)
	}
	if err != nil && err != ErrNotFound {
		return Response{}, err
	}
	if err == ErrNotFound || NewQueryRequest(response.Result.Submission) != query {
		response.Result, response.Absent = Result{}, &query
	}
	return response, nil
}

// Open binds host-owned submission resources and may create the final journal
// directory. The closed Git environment excludes ambient repository settings.
func (c HostConfig) Open(accountHome string) (*Service, error) {
	if err := c.validateAccountHome(accountHome); err != nil {
		return nil, err
	}
	if err := checkHostExecutable(c.GitPath); err != nil {
		return nil, err
	}
	for _, check := range c.Checks {
		if err := checkHostExecutable(check.Argv[0]); err != nil {
			return nil, err
		}
	}
	for _, path := range []string{c.GitDir, c.StageRoot} {
		if err := checkHostDirectory(path, path == c.StageRoot); err != nil {
			return nil, err
		}
	}
	repo := GitRepository{Executable: c.GitPath, GitDir: c.GitDir, Reference: "refs/heads/" + c.Line,
		Environment: []string{"HOME=" + accountHome, "PATH=/usr/bin:/bin", "LC_ALL=C"}, Timeout: time.Duration(c.GitTimeoutSeconds) * time.Second}

	if err := repo.verifyStandaloneStore(context.Background()); err != nil {
		return nil, err
	}
	checks := make([]HostCheck, len(c.Checks))
	for i, check := range c.Checks {
		checks[i] = HostCheck{ID: check.ID, Argv: append([]string(nil), check.Argv...), Timeout: time.Duration(check.TimeoutSeconds) * time.Second, OutputLimit: check.OutputLimit}
	}
	admission := GitAdmission{Repository: repo, RepositoryName: c.Repository, Line: c.Line, StageRoot: c.StageRoot, MaxTreeBytes: c.MaxTreeBytes, Checks: checks}
	if err := admission.Validate(); err != nil {
		return nil, err
	}
	svc, err := OpenService(c.JournalPath, repo, admission.Admission())
	if err != nil {
		return nil, err
	}
	svc.requirePolicy = true
	return svc, nil
}

func checkPhysicalParents(path string) error {
	for parent := filepath.Dir(path); ; parent = filepath.Dir(parent) {
		info, err := os.Lstat(parent)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || !ownedInfo(info, true) || !safeParentMode(info) {
			return errors.New("Stones config or host path has a nonphysical parent")
		}
		if parent == string(filepath.Separator) {
			return nil
		}
	}
}

func safeParentMode(info os.FileInfo) bool {
	if info.Mode().Perm()&0o022 == 0 {
		return true
	}

	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0 && info.Mode()&os.ModeSticky != 0
}

func ownedInfo(info os.FileInfo, allowRoot bool) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && (st.Uid == uint32(os.Geteuid()) || allowRoot && st.Uid == 0)
}

func checkHostExecutable(path string) error {
	if err := checkPhysicalParents(path); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || !ownedInfo(info, true) || info.Mode().Perm()&0o022 != 0 || info.Mode().Perm()&0o111 == 0 || info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
		return fmt.Errorf("Stones host executable is not an owned regular executable: %s", path)
	}
	return nil
}

func checkHostDirectory(path string, private bool) error {
	if err := checkPhysicalParents(path); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || !ownedInfo(info, false) || info.Mode().Perm()&0o022 != 0 || private && info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("Stones host directory is not owned with safe permissions: %s", path)
	}
	return nil
}

func readPrivateConfig(path string) (raw []byte, resultErr error) {
	if !physicalAbsolutePath(path) {
		return nil, errors.New("Stones config path must be clean and absolute")
	}
	if err := checkPhysicalParents(path); err != nil {
		return nil, err
	}
	if err := checkHostDirectory(filepath.Dir(path), true); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer func() { resultErr = errors.Join(resultErr, f.Close()) }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || !ownedInfo(info, false) || st.Nlink != 1 || info.Mode().Perm()&0o177 != 0 || info.Size() < 1 || info.Size() > MaxConfigSize {
		return nil, errors.New("Stones config must be a bounded private owned regular file")
	}
	raw, err = io.ReadAll(io.LimitReader(f, MaxConfigSize+1))
	if err != nil || len(raw) != int(info.Size()) {
		return nil, errors.Join(errors.New("Stones config read was incomplete or changed"), err)
	}
	named, err := os.Lstat(path)
	if err != nil || !os.SameFile(info, named) || !ownedInfo(named, false) || named.Mode() != info.Mode() || named.Size() != info.Size() || named.ModTime() != info.ModTime() {
		return nil, errors.New("Stones config changed while reading")
	}
	namedStat, ok := named.Sys().(*syscall.Stat_t)
	if !ok || namedStat.Nlink != 1 {
		return nil, errors.New("Stones config links changed while reading")
	}
	return raw, nil
}
