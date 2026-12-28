package registrar

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/prismyard/kukunochi/internal/state"
)

// gitControlFile reads one Git-generated marker without following symlinks,
// accepting Git's ordinary modes while rejecting unsafe ownership and writes.
func gitControlFile(dir, name string) (string, error) {
	root, _, err := state.OpenReadRoot(dir)
	if err != nil {
		return "", err
	}
	defer root.Close()
	before, err := root.Lstat(name)
	if err != nil {
		return "", err
	}
	st, ok := before.Sys().(*syscall.Stat_t)
	if !ok || !before.Mode().IsRegular() || before.Mode().Perm()&0022 != 0 ||
		st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || before.Size() > 4096 {
		return "", errors.New("unsafe Git control file")
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(before, opened) || before.Mode() != opened.Mode() {
		return "", errors.New("Git control file changed while opening")
	}
	raw, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil {
		return "", err
	}
	after, err := f.Stat()
	named, namedErr := root.Lstat(name)
	if err != nil || namedErr != nil || !os.SameFile(opened, after) || !os.SameFile(after, named) ||
		after.Mode() != before.Mode() || after.Size() != before.Size() || after.ModTime() != before.ModTime() || len(raw) > 4096 || int64(len(raw)) != after.Size() {
		return "", errors.New("Git control file changed while reading")
	}
	line := strings.TrimSuffix(string(raw), "\n")
	if line == "" || strings.ContainsAny(line, "\x00\r\n") {
		return "", errors.New("malformed Git control file")
	}
	return line, nil
}

func gitPath(base, value string) (string, error) {
	if value == "" || strings.ContainsAny(value, "\x00\r\n") {
		return "", errors.New("invalid Git control path")
	}
	current := base
	if filepath.IsAbs(value) {
		current = "/"
	}

	for _, component := range strings.Split(value, string(filepath.Separator)) {
		if component == "" {
			continue
		}

		info, err := os.Lstat(current)
		if err != nil {
			return "", err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return "", errors.New("non-directory in Git control path")
		}
		switch component {
		case ".":
			continue
		case "..":
			current = filepath.Dir(current)
		default:
			current = filepath.Join(current, component)
			info, err := os.Lstat(current)
			if err != nil {
				return "", err
			}
			if info.Mode()&os.ModeSymlink != 0 {
				return "", errors.New("symlink in Git control path")
			}
		}
	}
	if strings.HasSuffix(value, string(filepath.Separator)) {
		info, err := os.Lstat(current)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return "", errors.New("non-directory at end of Git control path")
		}
	}
	if current == "/" {
		return "", errors.New("invalid Git control path")
	}
	return current, nil
}

func gitMarkerTarget(dir string) (string, error) {
	line, err := gitControlFile(dir, ".git")
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(line, "gitdir: ") {
		return "", errors.New("malformed gitdir marker")
	}
	return gitPath(dir, strings.TrimPrefix(line, "gitdir: "))
}

// gitWorktreeCommon validates a linked worktree's physical metadata directory,
// its common repository binding, and its backlink to this exact worktree.
func gitWorktreeCommon(worktree, gitdir string) (string, error) {
	root, info, err := state.OpenReadRoot(gitdir)
	if err != nil {
		return "", err
	}
	defer root.Close()
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) || info.Mode().Perm()&0022 != 0 {
		return "", errors.New("unsafe Git worktree directory")
	}
	commonLine, err := gitControlFile(gitdir, "commondir")
	if err != nil {
		return "", err
	}
	common, err := gitPath(gitdir, commonLine)
	if err != nil {
		return "", err
	}
	link, err := gitControlFile(gitdir, "gitdir")
	if err != nil {
		return "", err
	}
	backlink, err := gitPath(gitdir, link)
	if err != nil || backlink != filepath.Join(worktree, ".git") {
		return "", errors.New("Git worktree backlink differs")
	}
	if filepath.Dir(filepath.Dir(gitdir)) != common || filepath.Base(filepath.Dir(gitdir)) != "worktrees" || filepath.Base(gitdir) == "." {
		return "", errors.New("Git worktree is outside its common repository")
	}
	commonRoot, commonInfo, err := state.OpenReadRoot(common)
	if err != nil {
		return "", err
	}
	defer commonRoot.Close()
	commonStat, ok := commonInfo.Sys().(*syscall.Stat_t)
	if !ok || commonStat.Uid != uint32(os.Geteuid()) || commonInfo.Mode().Perm()&0022 != 0 {
		return "", errors.New("unsafe common Git repository")
	}
	return common, nil
}

func repositoryGitCommon(repository string) (string, error) {
	p := filepath.Join(repository, ".git")
	info, err := os.Lstat(p)
	if err != nil {
		return "", err
	}
	if info.IsDir() {
		root, identity, err := state.OpenReadRoot(p)
		if err != nil {
			return "", err
		}
		defer root.Close()
		st, ok := identity.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != uint32(os.Geteuid()) || identity.Mode().Perm()&0022 != 0 {
			return "", errors.New("unsafe configured Git repository")
		}
		return p, nil
	}
	gitdir, err := gitMarkerTarget(repository)
	if err != nil {
		return "", err
	}
	return gitWorktreeCommon(repository, gitdir)
}

func validateAllocatorGit(c Config) error {
	gitdir, err := gitMarkerTarget(c.AllocatorRoot)
	if err != nil {
		return fmt.Errorf("allocator Git marker: %w", err)
	}
	common, err := gitWorktreeCommon(c.AllocatorRoot, gitdir)
	if err != nil {
		return fmt.Errorf("allocator Git worktree: %w", err)
	}
	expected, err := repositoryGitCommon(c.Repository)
	if err != nil {
		return fmt.Errorf("configured Git repository: %w", err)
	}
	if common != expected {
		return errors.New("allocator Git common repository differs")
	}
	return nil
}
