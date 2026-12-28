package kukuhost

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"

	"github.com/prismyard/kukunochi/internal/helpers"
)

// ErrCandidateTopology means committed objects were read successfully and the
// candidate was observed to violate the client's linear-descendant policy.
// It does not describe a host response or establish any prior request's state.
var ErrCandidateTopology = errors.New("candidate topology refused")

func gitProcess(ctx context.Context, repository GitRepository, arguments []string, input []byte, outputLimit int) helpers.ProcessResult {
	return runGitProcess(ctx, repository, arguments, input, outputLimit, nil, false)
}

// gitMover runs the one Git command that can move the designated reference.
// It is contained: its descendants are killed and reaped even if this receiver
// dies, and fence, when present, stays open in them until that cleanup ends.
func gitMover(ctx context.Context, repository GitRepository, arguments []string, fence *os.File) helpers.ProcessResult {
	var extraFiles []*os.File
	if fence != nil {
		extraFiles = []*os.File{fence}
	}
	return runGitProcess(ctx, repository, arguments, nil, 64<<10, extraFiles, true)
}

func runGitProcess(ctx context.Context, repository GitRepository, arguments []string, input []byte, outputLimit int, extraFiles []*os.File, contain bool) helpers.ProcessResult {
	bound, cancel := context.WithTimeout(ctx, repository.Timeout)
	defer cancel()
	argv := []string{
		"--no-replace-objects",
		"--git-dir=" + repository.GitDir,
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.fsmonitor=false",
	}
	argv = append(argv, arguments...)
	environment := append([]string(nil), repository.Environment...)
	environment = append(environment,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_NO_REPLACE_OBJECTS=1",
		"GIT_OPTIONAL_LOCKS=0",
	)
	return helpers.RunProcess(bound, helpers.ProcessSpec{
		Path: repository.Executable, Args: argv, Env: environment,
		Stdin: input, OutputLimit: outputLimit,
		ExtraFiles: extraFiles, ContainDescendants: contain,
	})
}

func gitProcessError(operation string, result helpers.ProcessResult) error {
	if result.Err != nil {
		return fmt.Errorf("git %s custody: %w", operation, result.Err)
	}
	if result.Exit != 0 {
		return fmt.Errorf("git %s exited %d", operation, result.Exit)
	}
	return nil
}

// BuildPack exports precisely the candidate closure that is absent from the
// expected commit. It reads committed objects only and never creates a ref.
// The returned bytes are retained by the caller for every retry of one request.
func BuildPack(ctx context.Context, repository GitRepository, expected, candidate string) ([]byte, error) {
	if err := repository.valid(); err != nil {
		return nil, err
	}
	if !exactOID(expected) || !exactOID(candidate) || len(expected) != len(candidate) || expected == candidate {
		return nil, errors.New("invalid pack object IDs")
	}
	if _, err := repository.command(ctx, "cat-file", "-e", expected+"^{commit}"); err != nil {
		return nil, fmt.Errorf("expected commit unavailable: %w", err)
	}
	if _, err := repository.command(ctx, "cat-file", "-e", candidate+"^{commit}"); err != nil {
		return nil, fmt.Errorf("candidate commit unavailable: %w", err)
	}
	ancestry := gitProcess(ctx, repository, []string{"merge-base", "--is-ancestor", expected, candidate}, nil, 64<<10)

	if ancestry.Err == nil && ancestry.Exit == 1 {
		return nil, fmt.Errorf("%w: candidate is not a descendant of the expected tip", ErrCandidateTopology)
	}
	if err := gitProcessError("merge-base", ancestry); err != nil {
		return nil, fmt.Errorf("candidate ancestry unavailable: %w", err)
	}
	merges, err := repository.command(ctx, "rev-list", "--min-parents=2", "--max-count=1", expected+".."+candidate)
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(merges)) != 0 {
		return nil, fmt.Errorf("%w: candidate range contains a merge", ErrCandidateTopology)
	}
	result := gitProcess(ctx, repository,
		[]string{"pack-objects", "--stdout", "--revs", "--thin", "--delta-base-offset"},
		[]byte(candidate+"\n^"+expected+"\n"), int(MaxBundleSize)+1)
	if err := gitProcessError("pack-objects", result); err != nil {
		return nil, err
	}
	if len(result.Stdout) < 12 || int64(len(result.Stdout)) > MaxBundleSize || !bytes.Equal(result.Stdout[:4], []byte("PACK")) {
		return nil, errors.New("Git pack is empty, malformed, or oversized")
	}
	return append([]byte(nil), result.Stdout...), nil
}

// ImportPack admits objects without creating or moving any reference. A thin
// pack is completed only from objects already held by the designated host.
// Re-importing identical bytes is safe and supports pre-effect recovery.
func (repository GitRepository) ImportPack(ctx context.Context, pack []byte) error {
	if err := repository.verifyStandaloneStore(ctx); err != nil {
		return err
	}
	if len(pack) < 12 || int64(len(pack)) > MaxBundleSize || !strings.HasPrefix(string(pack[:4]), "PACK") {
		return errors.New("Git pack is empty, malformed, or oversized")
	}
	result := gitProcess(ctx, repository, []string{
		"-c", "core.fsync=none,pack,pack-metadata", "-c", "core.fsyncMethod=fsync",
		"index-pack", "--stdin", "--fix-thin", "--strict",
	}, pack, 1<<20)
	if err := gitProcessError("index-pack", result); err != nil {
		return err
	}
	output, hasPrefix := strings.CutPrefix(string(result.Stdout), "pack\t")
	id, hasNewline := strings.CutSuffix(output, "\n")
	if !hasPrefix || !hasNewline || !exactOID(id) {
		return errors.New("git index-pack did not identify the installed pack")
	}
	return confirmImportedPack(repository.GitDir, id)
}

func confirmImportedPack(gitDir, id string) (resultErr error) {
	namedRoot, err := os.Lstat(gitDir)
	if err != nil || !namedRoot.IsDir() {
		return errors.Join(errors.New("physical Git directory required for pack durability"), err)
	}
	root, err := os.OpenRoot(gitDir)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, root.Close()) }()

	base := "objects/pack/pack-" + id
	entries := []packSyncEntry{
		{name: ".", directory: true}, {name: "objects", directory: true}, {name: "objects/pack", directory: true},
		{name: base + ".rev", optional: true}, {name: base + ".idx"}, {name: base + ".pack"},
	}
	for i := range entries {
		entry := &entries[i]
		info, err := root.Lstat(entry.name)
		if entry.optional && errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		flags := os.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
		if entry.directory {
			flags |= syscall.O_DIRECTORY
			if !info.IsDir() {
				return fmt.Errorf("physical pack directory required: %s", entry.name)
			}
		} else if !info.Mode().IsRegular() {
			return fmt.Errorf("regular pack component required: %s", entry.name)
		}
		file, err := root.OpenFile(entry.name, flags, 0)
		if err != nil {
			return err
		}
		defer func() { resultErr = errors.Join(resultErr, file.Close()) }()
		entry.file, entry.identity = file, info
	}
	if !samePackEntry(namedRoot, entries[0].identity) {
		return errors.New("Git directory changed while opening for pack durability")
	}
	for i := len(entries) - 1; i >= 0; i-- {
		entry := &entries[i]
		if err := entry.recheck(root); err != nil {
			return err
		}
		if entry.file != nil {
			if err := entry.file.Sync(); err != nil {
				return fmt.Errorf("sync imported pack path %s: %w", entry.name, err)
			}
		}
	}
	for i := range entries {
		if err := entries[i].recheck(root); err != nil {
			return err
		}
	}
	afterRoot, err := os.Lstat(gitDir)
	if err != nil || !samePackEntry(namedRoot, afterRoot) {
		return errors.Join(errors.New("Git directory changed while syncing the imported pack"), err)
	}
	return nil
}

type packSyncEntry struct {
	name      string
	directory bool
	optional  bool
	identity  os.FileInfo
	file      *os.File
}

func (entry *packSyncEntry) recheck(root *os.Root) error {
	named, err := root.Lstat(entry.name)
	if entry.optional && entry.file == nil && errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if entry.file == nil || !samePackEntry(entry.identity, named) {
		return fmt.Errorf("imported pack path changed: %s", entry.name)
	}
	opened, err := entry.file.Stat()
	if err != nil || !samePackEntry(entry.identity, opened) {
		return errors.Join(fmt.Errorf("imported pack descriptor differs: %s", entry.name), err)
	}
	return nil
}

func samePackEntry(a, b os.FileInfo) bool {
	return os.SameFile(a, b) && a.Mode() == b.Mode() && (a.IsDir() || a.Size() == b.Size() && a.ModTime().Equal(b.ModTime()))
}
