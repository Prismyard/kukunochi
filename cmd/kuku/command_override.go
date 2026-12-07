package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/commandguard"
	"github.com/prismyard/kukunochi/internal/state"
)

type overrideActor struct {
	Declaration    string `json:"declaration"`
	Source         string `json:"source"`
	IdentityStatus string `json:"identity_status"`
	UID            int    `json:"uid"`
	EffectiveUID   int    `json:"effective_uid"`
}

type overrideIntent struct {
	Schema     string              `json:"schema"`
	Authority  bool                `json:"authority"`
	ID         string              `json:"id"`
	At         string              `json:"at"`
	Reason     string              `json:"reason"`
	Actor      overrideActor       `json:"actor"`
	Kind       string              `json:"kind"`
	Executable state.Reference     `json:"executable"`
	Profile    state.Reference     `json:"profile"`
	CWD        string              `json:"cwd"`
	Argv       []string            `json:"argv"`
	Bypassed   []string            `json:"bypassed_rails"`
	Target     commandguard.Target `json:"target_before"`
}

type overrideOutcome struct {
	Schema      string               `json:"schema"`
	Authority   bool                 `json:"authority"`
	ID          string               `json:"id"`
	At          string               `json:"at"`
	Intent      state.Reference      `json:"intent"`
	State       string               `json:"state"`
	Exit        int                  `json:"exit"`
	Signal      int                  `json:"signal"`
	Error       string               `json:"error"`
	TargetAfter *commandguard.Target `json:"target_after"`
	Observation string               `json:"observation"`
}

type overrideAttempt struct {
	parent, store *state.Store
	ref           state.Reference
	intent        overrideIntent
	q             commandguard.Request
}

const overrideRecordLimit = 2 << 20

func overrideText(s string, max int) bool {
	return len(s) <= max && utf8.ValidString(s) && !strings.ContainsRune(s, 0)
}

func beginOverride(ctx context.Context, ref state.Reference, q commandguard.Request, kind, executable, reason string, a commandguard.OverrideAssessment) (_ *overrideAttempt, err error) {
	if !overrideText(reason, 1024) || strings.TrimSpace(reason) == "" {
		return nil, errors.New("override reason must be nonempty UTF-8, at most 1024 bytes")
	}
	if len(q.Args) > 256 {
		return nil, errors.New("override argv exceeds 256 arguments")
	}
	n := 0
	for _, arg := range q.Args {
		if !overrideText(arg, 65536) {
			return nil, errors.New("override argv is not exact bounded UTF-8")
		}
		n += len(arg)
	}
	if n > 256<<10 {
		return nil, errors.New("override argv exceeds byte bound")
	}
	cwd, err := filepath.EvalSymlinks(q.CWD)
	if err != nil || !overrideText(cwd, 4096) {
		return nil, errors.New("physical override cwd unavailable")
	}
	for _, path := range []string{a.Target.Repository, a.Target.GitDirectory, a.Target.GitCommonDirectory, a.Target.Worktree} {
		if !overrideText(path, 4096) {
			return nil, errors.New("target path cannot be recorded exactly")
		}
	}
	actor, source := commandguard.DeclaredActor(ctx, q, kind, executable, a.Target)
	if actor == "" {
		u, e := user.LookupId(fmt.Sprint(os.Getuid()))
		if e != nil {
			return nil, errors.New("local account attribution unavailable")
		}
		actor, source = u.Username, "local_account"
	}
	if !overrideText(actor, 1024) {
		return nil, errors.New("declared actor exceeds record bound")
	}
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	d := q.Settings
	forbidden := []string{d.Roots.Repository, d.Roots.Receipts, d.Roots.Workspaces, d.Roots.Install, d.Roots.Boughs}
	parent, err := state.OpenExistingWriter(d.Roots.State, forbidden)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = parent.Close()
		}
	}()
	before, err := os.Lstat(d.Roots.State)
	if err != nil {
		return nil, err
	}
	store, err := state.OpenWriter(filepath.Join(d.Roots.State, "command-overrides"), forbidden)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = store.Close()
		}
	}()

	fresh, err := state.OpenExistingWriter(d.Roots.State, forbidden)
	if err != nil {
		return nil, err
	}
	after, err := os.Lstat(d.Roots.State)
	if err != nil || !os.SameFile(before, after) {
		_ = fresh.Close()
		return nil, errors.New("state parent changed during namespace creation")
	}
	if err = parent.Close(); err != nil {
		_ = fresh.Close()
		return nil, err
	}
	parent = fresh
	toolDigest := d.JJ.BinarySHA256
	if kind == "git" {
		toolDigest = d.JJGuards.Git.SHA256
	}
	intent := overrideIntent{
		Schema: "kuku.command-override-intent.v1", ID: hex.EncodeToString(nonce[:]), At: time.Now().UTC().Format(time.RFC3339Nano),
		Reason: reason, Actor: overrideActor{actor, source, "self_declared", os.Getuid(), os.Geteuid()}, Kind: kind,
		Executable: state.Reference{Path: executable, SHA256: toolDigest}, Profile: ref, CWD: cwd,
		Argv: append([]string{}, q.Args...), Bypassed: append([]string{}, a.Bypassed...), Target: a.Target,
	}
	raw, err := state.Encode(intent)
	if err != nil {
		return nil, err
	}
	if len(raw) > overrideRecordLimit {
		return nil, errors.New("encoded override intent exceeds record bound")
	}
	if err = parent.Recheck(); err != nil {
		return nil, err
	}
	name := intent.ID + ".intent.json"
	if err = store.Publish(name, raw); err != nil {
		return nil, err
	}
	attempt := &overrideAttempt{parent, store, state.Reference{Path: filepath.Join(store.Path(), name), SHA256: state.Digest(raw)}, intent, q}
	if err = attempt.recheck(); err != nil {
		return nil, err
	}
	return attempt, nil
}

func (a *overrideAttempt) close() { _ = a.store.Close(); _ = a.parent.Close() }
func (a *overrideAttempt) recheck() error {
	if err := a.parent.Recheck(); err != nil {
		return err
	}
	if err := a.store.Recheck(); err != nil {
		return err
	}
	_, err := a.ref.Read(overrideRecordLimit)
	return err
}

func commandExit(child *exec.Cmd, err error) (exit, signal int, phase string) {
	if child.ProcessState != nil {
		if status, ok := child.ProcessState.Sys().(syscall.WaitStatus); ok && status.Signaled() {
			signal = int(status.Signal())
			return 128 + signal, signal, "signaled"
		}
		exit = child.ProcessState.ExitCode()
		if exit >= 0 {
			var status *exec.ExitError
			if err != nil && !errors.As(err, &status) {
				return exit, 0, "io_or_wait_failed"
			}
			return exit, 0, "exited"
		}
	}
	if err == nil {
		return 0, 0, "exited"
	}
	if child.Process == nil {
		return 4, 0, "not_started"
	}
	return 4, 0, "wait_failed"
}

func (a *overrideAttempt) finish(child *exec.Cmd, runErr error) error {
	exit, signal, phase := commandExit(child, runErr)
	o := overrideOutcome{Schema: "kuku.command-override-outcome.v1", ID: a.intent.ID, At: time.Now().UTC().Format(time.RFC3339Nano), Intent: a.ref, State: phase, Exit: exit, Signal: signal}
	if runErr != nil {
		o.Error = runErr.Error()
		if len(o.Error) > 4096 {
			o.Error = o.Error[:4096]
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	target, err := commandguard.ObserveOverrideTarget(ctx, a.q, a.intent.Kind, a.intent.Executable.Path)
	if err != nil {
		o.Observation = "unavailable"
	} else {
		o.TargetAfter = &target
		before, after := a.intent.Target, target
		before.JJOp, after.JJOp = "", ""
		if before != after {
			o.Observation = "target_changed"
		} else {
			o.Observation = "observed"
		}
	}
	raw, err := state.Encode(o)
	if err != nil {
		return err
	}
	if err = a.recheck(); err != nil {
		return err
	}
	return a.store.Publish(a.intent.ID+".outcome.json", raw)
}

