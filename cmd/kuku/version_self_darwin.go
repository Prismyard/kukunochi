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

