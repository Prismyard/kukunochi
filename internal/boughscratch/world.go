package boughscratch

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
)

// World tracks only source-created entries in a fresh private directory.
// Its owner serializes registration and Close; no cleanup walk adopts files.
type World struct {
	once        sync.Once
	parent, dir *os.Root
	dirs        map[string]*os.Root
	entries     []scratchEntry
	checkOutput bool

	err error
}

type scratchEntry struct {
	parent, dir *os.Root
	name        string
	info        os.FileInfo
	held        *os.File
}

func scratchName(prefix string) string {
	var nonce [16]byte
	rand.Read(nonce[:])
	return prefix + hex.EncodeToString(nonce[:])
}

func Open(base, prefix string) (*World, error) {
	parent, err := os.OpenRoot(base)
	if err != nil {
		return nil, err
	}
	name := scratchName(prefix)
	if err = parent.Mkdir(name, 0700); err != nil {
		return nil, errors.Join(err, parent.Close())
	}
	s := &World{parent: parent, dirs: make(map[string]*os.Root)}
	if err = s.add(parent, name, nil); err != nil {
		return nil, errors.Join(err, parent.Close())
	}
	s.dir = s.entries[0].dir
	return s, nil
}

func (s *World) add(parent *os.Root, name string, file *os.File) error {
	e := scratchEntry{parent: parent, name: name}
	var err error
	if file == nil {
		e.dir, err = parent.OpenRoot(name)
		if err != nil {
			return err
		}
		e.info, err = e.dir.Stat(".")
	} else {
		e.info, err = file.Stat()
	}
	at, statErr := parent.Lstat(name)
	if err != nil || statErr != nil || !os.SameFile(e.info, at) {
		if e.dir != nil {
			err = errors.Join(err, e.dir.Close())
		}
		return errors.Join(err, statErr, fmt.Errorf("scratch entry changed: %s", name))
	}
	s.entries = append(s.entries, e)
	if e.dir != nil {
		s.dirs[filepath.Clean(e.dir.Name())] = e.dir
	}
	return nil
}

func (s *World) Claim(parent *os.Root, name string, world *os.Root) error {
	got, err := parent.Stat(".")
	if err != nil || !os.SameFile(got, s.entries[0].info) {
		return errors.Join(err, errors.New("scratch owner changed"))
	}
	got, err = world.Stat(".")
	at, statErr := s.dir.Lstat(name)
	if err != nil || statErr != nil || !os.SameFile(got, at) {
		return errors.Join(err, statErr, errors.New("composition changed"))
	}
	held, err := world.OpenRoot(".")
	if err != nil {
		return err
	}
	s.entries = append(s.entries, scratchEntry{parent: s.dir, dir: held, name: name, info: got})
	s.dirs[world.Name()] = held
	return nil
}

func (s *World) Path() string { return s.dir.Name() }
func (s *World) Bound(parent *os.Root) bool {
	got, err := parent.Stat(".")
	return err == nil && os.SameFile(got, s.entries[0].info)
}
func (s *World) Record(parentPath, name string, file *os.File) error {
	parent := s.dirs[filepath.Clean(parentPath)]
	if parent == nil {
		return errors.New("unowned scratch parent")
	}
	return s.add(parent, name, file)
}

// Created records a staged entry before the subprocess can run. Keep regular
// files pinned so even an unlink followed by inode reuse cannot impersonate one.
func (s *World) Created(path string, info os.FileInfo) error {
	parent := s.dirs[filepath.Join(s.Path(), filepath.Dir(path))]
	if parent == nil {
		return errors.New("unowned staged parent")
	}
	name := filepath.Base(path)
	at, err := parent.Lstat(name)
	if err != nil || !os.SameFile(info, at) {
		return errors.Join(err, errors.New("staged entry replaced"))
	}
	e := scratchEntry{parent: parent, name: name, info: info}
	switch {
	case info.IsDir():
		e.dir, err = parent.OpenRoot(name)
		if err != nil {
			return err
		}
		got, err := e.dir.Stat(".")
		if err != nil || !os.SameFile(got, info) {
			return errors.Join(err, e.dir.Close(), errors.New("staged directory changed"))
		}
		s.dirs[filepath.Join(s.Path(), path)] = e.dir
	case info.Mode().IsRegular():
		e.held, err = parent.Open(name)
		if err != nil {
			return err
		}
		got, err := e.held.Stat()
		if err != nil || !os.SameFile(got, info) {
			return errors.Join(err, e.held.Close(), errors.New("staged file changed"))
		}
	case info.Mode()&os.ModeSymlink != 0:
	default:
		return errors.New("unexpected staged entry kind")
	}
	s.entries = append(s.entries, e)
	return nil
}

// CheckedOutputs grants cleanup of checker products only after its contained
// descendants have terminated. An exchanged tracked name invalidates the grant.
func (s *World) CheckedOutputs() error {
	top, err := fs.ReadDir(s.dir.FS(), ".")
	if err != nil || len(top) != 3 {
		return errors.Join(err, errors.New("private check world inventory changed"))
	}
	for _, name := range []string{"tree", "home", "tmp"} {
		if s.dirs[filepath.Join(s.Path(), name)] == nil {
			return errors.New("missing private check directory")
		}
	}
	for _, e := range s.entries {
		now, err := e.parent.Lstat(e.name)
		if err != nil || !os.SameFile(now, e.info) {
			return errors.Join(err, errors.New("private check entry changed"))
		}
	}
	s.checkOutput = true
	return nil
}

func (s *World) boundCheckParent(dir *os.Root) bool {
	for dir != s.parent {
		name := filepath.Clean(dir.Name())
		parent := s.parent
		if dir != s.dir {
			parent = s.dirs[filepath.Dir(name)]
		}
		if parent == nil {
			return false
		}
		named, err := parent.Lstat(filepath.Base(name))
		held, heldErr := dir.Stat(".")
		if err != nil || heldErr != nil || !os.SameFile(named, held) {
			return false
		}
		dir = parent
	}
	return true
}

func (e scratchEntry) remove(outputs bool) error {
	info, err := e.parent.Lstat(e.name)
	if err != nil || !os.SameFile(e.info, info) || (e.dir == nil && e.held == nil && (info.Size() != e.info.Size() || info.ModTime() != e.info.ModTime() || info.Mode() != e.info.Mode())) {
		return errors.Join(err, fmt.Errorf("retaining changed scratch entry: %s", e.name))
	}
	if e.dir != nil && !outputs {
		f, err := e.dir.Open(".")
		if err != nil {
			return err
		}
		names, readErr := f.ReadDir(1)
		err = f.Close()
		if len(names) > 0 {
			return errors.Join(err, fmt.Errorf("retaining nonempty scratch: %s", e.dir.Name()))
		}
		if !errors.Is(readErr, io.EOF) || err != nil {
			return errors.Join(readErr, err)
		}
	}

	isolated := scratchName(".kuku-fold-clean-")
	if err := e.parent.Rename(e.name, isolated); err != nil {
		return err
	}
	info, err = e.parent.Lstat(isolated)
	if err != nil || !os.SameFile(e.info, info) {
		return errors.Join(err, fmt.Errorf("changed scratch retained at %s", filepath.Join(e.parent.Name(), isolated)))
	}
	if outputs && e.dir != nil {

		f, err := e.dir.Open(".")
		if err != nil {
			return err
		}
		defer f.Close()
		for {
			names, err := f.Readdirnames(64)
			for _, name := range names {
				if err := e.dir.RemoveAll(name); err != nil {
					return err
				}
			}
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return err
			}
		}
	}
	return e.parent.Remove(isolated)
}

func (s *World) Close() error {
	s.once.Do(func() {
		for i := len(s.entries) - 1; i >= 0; i-- {
			e := s.entries[i]
			if s.checkOutput && !s.boundCheckParent(e.parent) {
				s.err = errors.Join(s.err, errors.New("private check ancestor changed before cleanup"))
			} else {
				s.err = errors.Join(s.err, e.remove(i != 0 && s.checkOutput && s.err == nil))
			}
			if e.dir != nil {
				s.err = errors.Join(s.err, e.dir.Close())
			}
			if e.held != nil {
				s.err = errors.Join(s.err, e.held.Close())
			}
		}
		s.err = errors.Join(s.err, s.parent.Close())
	})
	return s.err
}
