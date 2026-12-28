//go:build linux || darwin

// flock(2) is a BSD call and has the same meaning on macOS: the lock belongs
// to the open file description and is released when it is closed.
package boughpublic

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

type idOperationLease struct {
	directory *censusDirectory
	file      *os.File
	info      os.FileInfo
	name      string
	key       Generation
	locked    bool
}

func acquireOperation(roots Roots, key Generation) (_ operationLease, err error) {
	if !censusAbsolute(roots.Boughs) || !censusAbsolute(roots.State) || !isHex(roots.RepositorySHA256, 64) {
		return nil, censusUnsafe
	}
	d, err := censusOpenDirectory(filepath.Join(roots.Boughs, "public-v1", "ids"))
	if err != nil {
		return nil, err
	}
	l := &idOperationLease{directory: d, name: key.BoughID + ".json", key: key}
	defer func() {
		if err != nil {
			err = errors.Join(err, l.Close())
		}
	}()
	l.file, l.info, err = d.openRecord(l.name, 0444)
	if err != nil {
		return nil, err
	}
	if l.info.Size() > RecordLimit {
		return nil, &Fault{Code: "BOUND_EXCEEDED", Reason: "operation ID handle length"}
	}
	if err = syscall.Flock(int(l.file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, err
	}
	l.locked = true
	if err = l.Recheck(); err != nil {
		return nil, err
	}
	return l, nil
}
func (l *idOperationLease) Recheck() error {
	if l == nil || !l.locked || l.file == nil {
		return ErrOperationLock
	}
	if err := l.directory.recheck(); err != nil {
		return err
	}
	named, ne := l.directory.root.Lstat(l.name)
	opened, oe := l.file.Stat()
	if ne != nil || oe != nil || !censusPrivate(named, false, 0444) || !censusSameRecord(l.info, named) || !censusSameRecord(l.info, opened) {
		return errors.Join(censusChanged, ne, oe)
	}
	raw := make([]byte, int(l.info.Size())+1)
	n, err := l.file.ReadAt(raw, 0)
	if n != int(l.info.Size()) || err != nil && !errors.Is(err, io.EOF) {
		return errors.Join(censusChanged, err)
	}
	var actual Generation
	if err = decode(raw[:n], RecordLimit, &actual); err != nil || actual != l.key {
		return errors.Join(censusUnsafe, err)
	}
	want, err := encode(l.key)
	if err != nil || !bytes.Equal(raw[:n], want) {
		return errors.Join(censusUnsafe, err)
	}
	named, ne = l.directory.root.Lstat(l.name)
	opened, oe = l.file.Stat()
	if ne != nil || oe != nil || !censusSameRecord(l.info, named) || !censusSameRecord(l.info, opened) {
		return errors.Join(censusChanged, ne, oe)
	}
	return l.directory.recheck()
}
func (l *idOperationLease) Close() error {
	if l == nil {
		return nil
	}
	var err error
	if l.file != nil {
		if l.locked {
			err = syscall.Flock(int(l.file.Fd()), syscall.LOCK_UN)
			l.locked = false
		}
		err = errors.Join(err, l.file.Close())
		l.file = nil
	}
	if l.directory != nil {
		err = errors.Join(err, l.directory.root.Close())
		l.directory = nil
	}
	return err
}
