// Package kukustate keeps local setup observations. These are notes, not
// admission evidence or authority to choose a profile for a command.
package kukustate

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
)

// SourceTools preserves the complete setup preview for a later refresh prompt.
// These observations do not authorize commands or replace immutable settings.
type SourceTools struct {
	JJ               settings.Tool  `json:"jj"`
	Git              settings.Tool  `json:"git"`
	CheckTool        settings.Tool  `json:"check_tool"`
	CheckExecutable  settings.Tool  `json:"check_executable"`
	CheckInterpreter *settings.Tool `json:"check_interpreter,omitempty"`
}

type CurrentProfile struct {
	Schema           string       `json:"schema"`
	ProfileReference string       `json:"profile_reference"`
	ProfileSHA256    string       `json:"profile_sha256"`
	InitMain         string       `json:"init_main"`
	InitOperation    string       `json:"init_operation,omitempty"`
	SourceTools      *SourceTools `json:"source_tools,omitempty"`
	CheckSelector    string       `json:"check_selector,omitempty"`
	CheckArgsPrivate bool         `json:"check_args_private,omitempty"`
}

func (r CurrentProfile) validate() error {
	ref, err := state.ParseReference(r.ProfileReference)
	if err != nil || r.Schema != "kuku.current-profile.v1" || r.ProfileSHA256 != ref.SHA256 || !state.Hex(r.InitMain, 40) || r.InitOperation != "" && !state.Hex(r.InitOperation, 128) {
		return errors.New("invalid current-profile observation")
	}
	if r.SourceTools != nil {
		s := r.SourceTools
		tools := []settings.Tool{s.JJ, s.Git, s.CheckTool, s.CheckExecutable}
		if s.CheckInterpreter != nil {
			tools = append(tools, *s.CheckInterpreter)
		}
		for _, tool := range tools {
			if !filepath.IsAbs(tool.Path) || filepath.Clean(tool.Path) != tool.Path || !state.Hex(tool.SHA256, 64) {
				return errors.New("invalid source tool observation")
			}
		}
	}
	_, err = ref.Read(4 << 20)
	return err
}

// ReadCurrentProfile never creates state. It checks bounded, duplicate-free
// JSON and verifies the profile bytes independently of this mutable note.
func ReadCurrentProfile(directory string) (CurrentProfile, error) {
	var record CurrentProfile
	store, err := state.OpenExistingWriter(directory, nil)
	if err != nil {
		return record, err
	}
	defer store.Close()
	root, _, err := state.OpenReadRoot(directory)
	if err != nil {
		return record, err
	}
	defer root.Close()
	info, err := root.Lstat("current-profile")
	if err != nil {
		return record, err
	}
	if !info.Mode().IsRegular() || info.Size() > 16<<10 || info.Mode().Perm()&0077 != 0 {
		return record, errors.New("current-profile requires a private regular file up to 16 KiB")
	}
	f, err := root.OpenFile("current-profile", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return record, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return record, errors.New("current-profile changed while opening")
	}
	raw := make([]byte, info.Size()+1)
	n, err := f.ReadAt(raw, 0)
	if n != int(info.Size()) {
		return record, fmt.Errorf("current-profile changed while reading: %w", err)
	}
	if err := state.Decode(raw[:n], &record); err != nil {
		return record, err
	}
	return record, errors.Join(record.validate(), store.Recheck())
}

// WriteCurrentProfile atomically updates one bounded setup note. The caller
// serializes setup for this repository with the existing setup receipt lock.
func WriteCurrentProfile(directory, profileReference, initMain string, operation ...string) (err error) {
	initOperation := ""
	if len(operation) == 1 {
		initOperation = operation[0]
	}
	return WriteCurrentProfileTools(directory, profileReference, initMain, initOperation, nil)
}

func WriteCurrentProfileTools(directory, profileReference, initMain, initOperation string, tools *SourceTools) (err error) {
	return WriteCurrentProfileSelector(directory, profileReference, initMain, initOperation, tools, "")
}

func WriteCurrentProfileSelector(directory, profileReference, initMain, initOperation string, tools *SourceTools, selector string) (err error) {
	return WriteCurrentProfileBinding(directory, profileReference, initMain, initOperation, tools, selector, false)
}

func WriteCurrentProfileBinding(directory, profileReference, initMain, initOperation string, tools *SourceTools, selector string, private bool) (err error) {
	ref, err := state.ParseReference(profileReference)
	if err != nil {
		return err
	}
	record := CurrentProfile{Schema: "kuku.current-profile.v1", ProfileReference: profileReference, ProfileSHA256: ref.SHA256, InitMain: initMain, InitOperation: initOperation, SourceTools: tools, CheckSelector: selector, CheckArgsPrivate: private}
	if err := record.validate(); err != nil {
		return err
	}
	raw, err := state.Encode(record)
	if err != nil {
		return err
	}
	if len(raw) > 16<<10 {
		return errors.New("current-profile exceeds 16 KiB")
	}
	store, err := state.OpenExistingWriter(directory, nil)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, store.Close()) }()
	root, _, err := state.OpenReadRoot(directory)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	if info, err := root.Lstat("current-profile"); err == nil {
		if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
			return errors.New("current-profile is not a private regular file")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	temporary := ".current-profile-" + rand.Text()
	f, err := root.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer root.Remove(temporary)
	_, writeErr := f.Write(raw)
	if err := errors.Join(writeErr, f.Sync(), f.Close(), store.Recheck()); err != nil {
		return err
	}
	if err := root.Rename(temporary, "current-profile"); err != nil {
		return err
	}
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close(), store.Recheck())
}
