package main

import (
	"debug/macho"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"
)

const (
	versionSelfUnavailableFix = "run kuku from a regular, readable executable file that has not been replaced since it was started"
	versionSelfChangedFix     = "run a stable executable and retry the informational command"
)

// openRunningVersionSelf measures the running executable on macOS.
//
// Linux opens /proc/self/exe, which the kernel binds to the very file it
// mapped, so a later rename or replacement at the old path cannot change what
// is measured. macOS has no such handle without libproc (cgo), so this path
// is weaker:
//
//   - The file is found through os.Executable (the path the kernel recorded at
//     exec, made absolute against the starting directory) and opened once; the
//     retained descriptor is then measured, as on Linux.
//   - The file's __TEXT segment (Mach-O header, load commands, code and
//     read-only data) is compared byte for byte with the image mapped in this
//     process. A file replaced after exec by a different build fails here, and
//     the command refuses instead of reporting a digest of the wrong file.
//   - Bytes outside __TEXT (initial writable data, __LINKEDIT including the
//     code signature) are hashed from the opened file but are not compared
//     with the running process: a file with identical __TEXT and different
//     data, swapped in after exec, would not be detected.
//   - Where Linux still measures the original file after it was replaced,
//     macOS refuses.
func openRunningVersionSelf() (*versionSelf, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	path, err := filepath.EvalSymlinks(exe)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	digest, info, err := hashVersionFile(f)
	if err == nil {
		err = matchVersionRunningImage(f, info.Size())
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return &versionSelf{file: f, info: info, sha256: digest, path: path}, nil
}

func matchVersionRunningImage(f *os.File, size int64) error {
	var cpu macho.Cpu
	switch runtime.GOARCH {
	case "arm64":
		cpu = macho.CpuArm64
	case "amd64":
		cpu = macho.CpuAmd64
	default:
		return errors.New("running-file measurement is not implemented for this macOS architecture")
	}
	offset, length, headerLength, err := machoRunningText(f, size, cpu)
	if err != nil {
		return err
	}

	anchor := openRunningVersionSelf
	pc := **(**unsafe.Pointer)(unsafe.Pointer(&anchor))
	return compareRunningText(f, offset, length, headerLength, uintptr(pc), func(delta int64, n int) []byte {
		return unsafe.Slice((*byte)(unsafe.Add(pc, delta)), n)
	})
}
