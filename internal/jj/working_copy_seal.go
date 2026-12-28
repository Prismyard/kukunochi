package jj

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const workingCopyWriteBits = 0o222

func workingCopySealPaths(root string) (directory, mark string, err error) {
	if root == "" || !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return "", "", errors.New("working copy seal needs a clean absolute workspace root")
	}
	directory = filepath.Join(root, ".jj", "working_copy")
	return directory, filepath.Join(directory, "type"), nil
}

// WorkingCopySealMarked reports whether root's working copy carries the seal
// mark. A root without a .jj/working_copy/type file is not marked.
func WorkingCopySealMarked(root string) (bool, error) {
	directory, mark, err := workingCopySealPaths(root)
	if err != nil {
		return false, err
	}
	info, err := os.Lstat(mark)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() {
		return false, errors.New("working copy seal mark is not a regular file")
	}
	if held, err := os.Lstat(directory); err != nil || !held.IsDir() {
		return false, errors.New("working copy directory is not a physical directory")
	}
	return info.Mode().Perm()&workingCopyWriteBits == 0, nil
}

// WorkingCopySealed reports whether root's working copy is marked and its
// directory is closed.
func WorkingCopySealed(root string) (bool, error) {
	marked, err := WorkingCopySealMarked(root)
	if err != nil || !marked {
		return false, err
	}
	directory, _, _ := workingCopySealPaths(root)
	info, err := os.Lstat(directory)
	if err != nil {
		return false, err
	}
	return info.IsDir() && info.Mode().Perm()&workingCopyWriteBits == 0, nil
}

// CheckMoveSeal retains unmarked workspace support. A marked workspace must
// already be closed. Checking it must never change its permissions.
func CheckMoveSeal(root string) error {
	marked, err := WorkingCopySealMarked(root)
	if err != nil || !marked {
		return err
	}
	sealed, err := WorkingCopySealed(root)
	if err != nil {
		return err
	}
	if !sealed {
		return errors.New("marked default working copy is open")
	}
	return nil
}

// SealWorkingCopy marks root's working copy and closes its directory.
func SealWorkingCopy(root string) error {
	_, mark, err := workingCopySealPaths(root)
	if err != nil {
		return err
	}
	if err := setWorkingCopyWritable(mark, false, false); err != nil {
		return err
	}
	return closeWorkingCopy(root)
}

// UnsealWorkingCopy opens root's working copy directory and removes the mark.
func UnsealWorkingCopy(root string) error {
	_, mark, err := workingCopySealPaths(root)
	if err != nil {
		return err
	}
	if err := openWorkingCopy(root); err != nil {
		return err
	}
	return setWorkingCopyWritable(mark, false, true)
}

func openWorkingCopy(root string) error {
	directory, _, err := workingCopySealPaths(root)
	if err != nil {
		return err
	}
	return setWorkingCopyWritable(directory, true, true)
}

func closeWorkingCopy(root string) error {
	directory, _, err := workingCopySealPaths(root)
	if err != nil {
		return err
	}
	return setWorkingCopyWritable(directory, true, false)
}

// setWorkingCopyWritable gives the owner write permission or removes every
// write permission. It refuses a path that is not the expected physical kind,
// so a link is never followed.
func setWorkingCopyWritable(path string, directory, writable bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if directory && !info.IsDir() || !directory && !info.Mode().IsRegular() {
		return fmt.Errorf("working copy seal refuses %s: not the expected physical kind", filepath.Base(path))
	}
	mode := info.Mode().Perm() &^ workingCopyWriteBits
	if writable {
		mode |= 0o200
	}
	if mode == info.Mode().Perm() {
		return nil
	}
	return os.Chmod(path, mode)
}
