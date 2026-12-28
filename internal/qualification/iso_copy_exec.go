package qualification

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/prismyard/kukunochi/internal/sysport"
)

// isoCopiedTool is the macOS stand-in for a sealed memfd in env isolation.
//
// macOS has neither memfd seals nor exec through /proc/self/fd, so the
// executable (and a #! script's direct interpreter) is copied once, hashed in
// the same pass, into a fresh 0700 directory of kuku's own and made 0555; the
// check then executes that copy by path. This is a WEAKER guarantee than
// Linux: a process of the same user can still chmod and rewrite the copy
// between verification and exec, or during the check. verify rehashes the
// copy afterwards, so a change that is left in place turns the result red, but
// a change that is restored before verify is not detected.
//
// A tool on the sealed, read-only system volume is the exception: macOS kills
// a copy of a platform binary such as /bin/sh at exec (seen on macOS 26:
// signal 9), and no process of this user can rewrite that volume. Such a
// tool is hashed and executed in place (inPlace), with no copy and no
// directory of kuku's own.
type isoCopiedTool struct {
	dir, path, sha256 string
	size              int64
	held              *os.File
	identity          os.FileInfo
	inPlace           bool
}

func (t *isoCopiedTool) close() {
	if t == nil {
		return
	}
	if t.held != nil {
		_ = t.held.Close()
	}
	if t.dir != "" {
		_ = os.RemoveAll(t.dir)
	}
}

// verify proves the path still names the same 0555 regular file with the
// bytes that were hashed when it was copied.
func (t *isoCopiedTool) verify() error {
	if t == nil || t.held == nil {
		return errors.New("private executable copy unavailable")
	}
	named, err := os.Lstat(t.path)
	modeOK := err == nil && named.Mode().Perm() == 0o555
	if t.inPlace {
		modeOK = err == nil && named.Mode().Perm()&0o022 == 0 && sysport.OnSealedSystemVolume(t.held)
	}
	if err != nil || !os.SameFile(named, t.identity) || !named.Mode().IsRegular() || !modeOK || named.Size() != t.size {
		return errors.New("private executable copy was replaced or changed")
	}
	h := sha256.New()
	n, err := io.Copy(h, io.NewSectionReader(t.held, 0, t.size+1))
	if err != nil || n != t.size || hex.EncodeToString(h.Sum(nil)) != t.sha256 {
		return errors.New("private executable copy bytes changed")
	}
	return nil
}

// isoCopyFile copies one regular executable (Mach-O or #! script) into a
// private directory while computing its SHA-256 and capturing up to 4096
// prefix bytes for single-pass #! parsing. Codes match isoSealFile.
func isoCopyFile(path, wantSHA string) (*isoCopiedTool, []byte, string, error) {
	if !advicePath(path) || (wantSHA != "" && !runnerHex(wantSHA, 64)) {
		return nil, nil, "TOOL_UNAVAILABLE", errors.New("invalid private-copy tool identity")
	}
	src, err := os.OpenFile(path, os.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, "TOOL_UNAVAILABLE", err
	}
	defer src.Close()
	before, err := src.Stat()
	if err != nil || !before.Mode().IsRegular() || before.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 || before.Mode().Perm()&0111 == 0 || before.Size() < 2 || before.Size() > 256<<20 {
		return nil, nil, "TOOL_UNAVAILABLE", errors.New("unsafe private-copy tool source")
	}
	if sysport.OnSealedSystemVolume(src) {
		return isoHoldInPlace(path, wantSHA, src, before)
	}
	created, err := os.MkdirTemp("", "kuku-iso-exec-")
	if err != nil {
		return nil, nil, "", errors.Join(ErrCheckIsolationUnavailable, err)
	}
	tool := &isoCopiedTool{dir: created}
	fail := func(code string, err error) (*isoCopiedTool, []byte, string, error) {
		tool.close()
		return nil, nil, code, err
	}
	dir, err := filepath.EvalSymlinks(created)
	if err != nil {
		return fail("", errors.Join(ErrCheckIsolationUnavailable, err))
	}
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		return fail("", errors.Join(ErrCheckIsolationUnavailable, errors.New("private executable directory is not 0700")))
	}
	tool.path = filepath.Join(dir, "tool")
	dst, err := os.OpenFile(tool.path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o700)
	if err != nil {
		return fail("", errors.Join(ErrCheckIsolationUnavailable, err))
	}
	h := sha256.New()
	var head bytes.Buffer
	buf := make([]byte, 128<<10)
	var total int64
	for {
		n, readErr := src.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			total += int64(n)
			if total > 256<<20 {
				_ = dst.Close()
				return fail("TOOL_UNAVAILABLE", errors.New("tool exceeds size bound"))
			}
			if head.Len() < 4097 {
				need := min(4097-head.Len(), len(chunk))
				_, _ = head.Write(chunk[:need])
			}
			_, _ = h.Write(chunk)
			if _, werr := dst.Write(chunk); werr != nil {
				_ = dst.Close()
				return fail("TOOL_UNAVAILABLE", werr)
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			_ = dst.Close()
			return fail("TOOL_UNAVAILABLE", readErr)
		}
	}
	chmodErr := dst.Chmod(0o555)
	written, statErr := dst.Stat()
	if err := errors.Join(chmodErr, statErr, dst.Close()); err != nil {
		return fail("", errors.Join(ErrCheckIsolationUnavailable, err))
	}
	after, statErr := src.Stat()
	named, namedErr := os.Lstat(path)
	if statErr != nil || namedErr != nil || total != before.Size() || !os.SameFile(before, named) || after.Size() != before.Size() || after.Mode() != before.Mode() || !after.ModTime().Equal(before.ModTime()) {
		return fail("TOOL_CHANGED", errors.New("tool source changed while copying"))
	}
	tool.sha256 = hex.EncodeToString(h.Sum(nil))
	if wantSHA != "" && tool.sha256 != wantSHA {
		return fail("TOOL_PIN_MISMATCH", errors.New("tool SHA-256 differs from pin"))
	}
	tool.size = total
	tool.held, err = os.OpenFile(tool.path, os.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return fail("", errors.Join(ErrCheckIsolationUnavailable, err))
	}
	if tool.identity, err = tool.held.Stat(); err != nil || !os.SameFile(tool.identity, written) {
		return fail("", errors.Join(ErrCheckIsolationUnavailable, errors.New("private executable copy changed before use")))
	}
	if err := tool.verify(); err != nil {
		return fail("", errors.Join(ErrCheckIsolationUnavailable, err))
	}
	return tool, head.Bytes(), "", nil
}

// isoHoldInPlace measures a tool that lives on the sealed system volume and
// plans its execution by its own path. It reads the file once through src,
// hashing it and keeping the prefix for #! parsing, exactly as the copy does.
func isoHoldInPlace(path, wantSHA string, src *os.File, before os.FileInfo) (*isoCopiedTool, []byte, string, error) {
	if before.Mode().Perm()&0o022 != 0 {
		return nil, nil, "TOOL_UNAVAILABLE", errors.New("unsafe sealed-volume tool source")
	}
	h := sha256.New()
	var head bytes.Buffer
	buf := make([]byte, 128<<10)
	var total int64
	for {
		n, readErr := src.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			total += int64(n)
			if total > 256<<20 {
				return nil, nil, "TOOL_UNAVAILABLE", errors.New("tool exceeds size bound")
			}
			if head.Len() < 4097 {
				need := min(4097-head.Len(), len(chunk))
				_, _ = head.Write(chunk[:need])
			}
			_, _ = h.Write(chunk)
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return nil, nil, "TOOL_UNAVAILABLE", readErr
		}
	}
	after, statErr := src.Stat()
	named, namedErr := os.Lstat(path)
	if statErr != nil || namedErr != nil || total != before.Size() || !os.SameFile(before, named) || after.Size() != before.Size() || after.Mode() != before.Mode() || !after.ModTime().Equal(before.ModTime()) {
		return nil, nil, "TOOL_CHANGED", errors.New("tool source changed while measuring")
	}
	tool := &isoCopiedTool{path: path, sha256: hex.EncodeToString(h.Sum(nil)), size: total, identity: before, inPlace: true}
	if wantSHA != "" && tool.sha256 != wantSHA {
		return nil, nil, "TOOL_PIN_MISMATCH", errors.New("tool SHA-256 differs from pin")
	}
	held, err := os.OpenFile(path, os.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, "", errors.Join(ErrCheckIsolationUnavailable, err)
	}
	tool.held = held
	if info, err := held.Stat(); err != nil || !os.SameFile(info, before) {
		tool.close()
		return nil, nil, "", errors.Join(ErrCheckIsolationUnavailable, errors.New("sealed-volume tool changed before use"))
	}
	if err := tool.verify(); err != nil {
		tool.close()
		return nil, nil, "", errors.Join(ErrCheckIsolationUnavailable, err)
	}
	return tool, head.Bytes(), "", nil
}

// isoCopyCommand is isoSealCommand for systems without sealed memfds: it
// returns an exec plan over private, hash-verified copies instead of sealed
// descriptors. The argv a check observes is the same as on Linux, except that
// a #! script's interpreter receives the copied script's path, where Linux
// passes /proc/self/fd/N.
func isoCopyCommand(argv []string, wantSHA string) (*sealedExec, string, error) {
	primary, head, code, err := isoCopyFile(argv[0], wantSHA)
	if err != nil {
		return nil, code, err
	}
	if len(head) >= 2 && head[0] == '#' && head[1] == '!' {
		interpPath, interpFields, shebangCode := parseShebangFromBytes(head)
		if shebangCode != "" {
			primary.close()
			return nil, shebangCode, errors.New("invalid script shebang")
		}
		resolvedInterp, evalErr := filepath.EvalSymlinks(interpPath)
		if evalErr != nil || !advicePath(resolvedInterp) {
			primary.close()
			return nil, "INTERPRETER_UNAVAILABLE", errors.New("script interpreter path unavailable")
		}
		interp, interpHead, interpCode, interpErr := isoCopyFile(resolvedInterp, "")
		if interpErr != nil {
			primary.close()
			if interpCode == "TOOL_UNAVAILABLE" {
				interpCode = "INTERPRETER_UNAVAILABLE"
			}
			return nil, interpCode, interpErr
		}
		if len(interpHead) >= 2 && interpHead[0] == '#' && interpHead[1] == '!' {
			interp.close()
			primary.close()
			return nil, "INTERPRETER_INVALID", errors.New("nested shebang interpreter refused")
		}
		execArgv := append([]string{resolvedInterp}, interpFields[1:]...)
		execArgv = append(execArgv, primary.path)
		execArgv = append(execArgv, argv[1:]...)
		return &sealedExec{
			execPath:   interp.path,
			execArgv:   execArgv,
			toolSHA:    primary.sha256,
			interpPath: resolvedInterp,
			interpSHA:  interp.sha256,
			copies:     []*isoCopiedTool{interp, primary},
		}, "", nil
	}
	return &sealedExec{
		execPath: primary.path,
		execArgv: append([]string{}, argv...),
		toolSHA:  primary.sha256,
		copies:   []*isoCopiedTool{primary},
	}, "", nil
}
