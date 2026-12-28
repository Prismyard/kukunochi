//go:build linux

package helpers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const descendantSupervisorArg = "--kuku-internal-descendant-supervisor-v1"
const descendantRequestLimit = 2 << 20

// supervisorProcRoot is the proc filesystem the supervisor's census reads.
// Tests point it at a prepared tree; it is always /proc in production.
var supervisorProcRoot = "/proc"

type descendantRequest struct {
	Path  string
	Args  []string
	Argv0 string `json:",omitempty"`
	Dir   string
	Env   []string
}

type descendantResult struct {
	Exit       int
	Signal     int    `json:",omitempty"`
	StartError string `json:",omitempty"`
	Error      string
	Complete   bool
}

type linuxProcessContainment struct {
	lifeRead, lifeWrite       *os.File
	requestRead, requestWrite *os.File
	resultRead, resultWrite   *os.File
	request                   []byte
	written                   chan error
	closeLife                 sync.Once
}

func containedProcessCommand(ctx context.Context, spec ProcessSpec) (*exec.Cmd, processContainment, error) {
	return descendantSupervisorCommand(ctx, descendantRequest{Path: spec.Path, Args: spec.Args, Dir: spec.Dir, Env: spec.Env}, spec.ExtraFiles)
}

// SupervisedCommandResult separates a shell exit, a proved failure to start,
// the cleanup owner's disposition, and the parent-side stream copies.
type SupervisedCommandResult struct {
	Exit       int
	StartErr   error
	CustodyErr error
	CaptureErr error
}

// StartSupervisedCommand establishes the private descendant owner before it
// forks target. The target must specify its path, argv and environment. The
// owner controls process attributes and cancellation. Stop closes its lifetime
// pipe, and the result arrives after it exits and the stream copies settle.
func StartSupervisedCommand(target *exec.Cmd) (stop func(), finished <-chan SupervisedCommandResult, err error) {
	if target == nil || !filepath.IsAbs(target.Path) || len(target.Args) == 0 || target.Args[0] == "" || target.Env == nil {
		return nil, nil, errors.New("supervised command requires an absolute path, explicit argv0 and environment")
	}
	if target.Process != nil || target.Err != nil || target.SysProcAttr != nil || target.Cancel != nil {
		return nil, nil, errors.New("supervised command must delegate process startup and cancellation")
	}
	request := descendantRequest{Path: target.Path, Args: target.Args[1:], Argv0: target.Args[0], Dir: target.Dir, Env: target.Env}

	cmd, owner, err := descendantSupervisorCommand(context.Background(), request, target.ExtraFiles)
	if err != nil {
		return nil, nil, err
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = target.Stdin, target.Stdout, target.Stderr
	cmd.WaitDelay = target.WaitDelay
	if err := cmd.Start(); err != nil {
		owner.Close()
		return nil, nil, err
	}
	owner.Started()
	settled := make(chan SupervisedCommandResult, 1)
	go func() {
		waitErr := cmd.Wait()
		var outcome SupervisedCommandResult
		if cmd.ProcessState != nil && cmd.ProcessState.Success() {
			outcome.CaptureErr, waitErr = waitErr, nil
		}
		result, err := owner.readResult(waitErr)
		owner.Close()
		outcome.Exit = result.Exit
		if result.Signal != 0 {
			outcome.Exit = 128 + result.Signal
		}
		switch {
		case err != nil:
			outcome.Exit = -1
			outcome.CustodyErr = errors.Join(ErrDescendantCustody, err)
		case result.StartError != "":
			outcome.StartErr = errors.New(result.StartError)
		case outcome.Exit < 0:
			outcome.CustodyErr = ErrDescendantCustody
		}
		settled <- outcome
	}()
	return owner.endLifetime, settled, nil
}

func descendantSupervisorCommand(ctx context.Context, request descendantRequest, extra []*os.File) (*exec.Cmd, *linuxProcessContainment, error) {
	raw, err := json.Marshal(request)
	if err != nil || len(raw) > descendantRequestLimit || len(extra) > 1024 {
		return nil, nil, errors.New("descendant containment request exceeds its bound")
	}
	c := &linuxProcessContainment{request: raw, written: make(chan error, 1)}
	fail := func(err error) (*exec.Cmd, *linuxProcessContainment, error) { c.Close(); return nil, nil, err }
	if c.lifeRead, c.lifeWrite, err = os.Pipe(); err != nil {
		return fail(err)
	}
	if c.requestRead, c.requestWrite, err = os.Pipe(); err != nil {
		return fail(err)
	}
	if c.resultRead, c.resultWrite, err = os.Pipe(); err != nil {
		return fail(err)
	}

	cmd := exec.CommandContext(ctx, "/proc/self/exe", descendantSupervisorArg, strconv.Itoa(os.Getpid()), strconv.Itoa(len(extra)))

	cmd.Env = []string{"GORACE=atexit_sleep_ms=0"}
	cmd.Dir = request.Dir
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.ExtraFiles = append([]*os.File{c.lifeRead, c.requestRead, c.resultWrite}, extra...)
	cmd.Cancel = func() error { c.endLifetime(); return nil }

	return cmd, c, nil
}

func (c *linuxProcessContainment) endLifetime() {
	c.closeLife.Do(func() { _ = c.lifeWrite.Close() })
}

func (c *linuxProcessContainment) Started() {
	_ = c.lifeRead.Close()
	_ = c.requestRead.Close()
	_ = c.resultWrite.Close()
	go func() {
		_, err := c.requestWrite.Write(c.request)
		c.written <- errors.Join(err, c.requestWrite.Close())
	}()
}

// Result reads the disposition the supervisor wrote before it exited. Any
// failure, its own or the supervisor's, comes with Exit -1, never 0, and keeps
// the supervisor's wait error.
func (c *linuxProcessContainment) Result(waitErr error, exit *exec.ExitError) (int, error) {
	if exit != nil {
		waitErr = errors.Join(waitErr, exit)
	}
	result, err := c.readResult(waitErr)
	if result.StartError != "" {
		err = errors.Join(err, errors.New("descendant supervisor: "+result.StartError))
	}
	return result.Exit, err
}

func (c *linuxProcessContainment) readResult(waitErr error) (descendantResult, error) {
	refused := descendantResult{Exit: -1}
	raw, readErr := io.ReadAll(io.LimitReader(c.resultRead, 16385))
	var result descendantResult
	decodeErr := json.Unmarshal(raw, &result)
	if len(raw) > 16384 {
		decodeErr = errors.New("descendant supervisor result exceeds its bound")
	}
	if err := errors.Join(<-c.written, readErr, decodeErr); err != nil {
		return refused, errors.Join(fmt.Errorf("descendant supervisor custody: %w", err), waitErr)
	}
	if result.Error != "" {
		return refused, errors.Join(waitErr, errors.New("descendant supervisor: "+result.Error))
	}
	if !result.Complete || result.Exit < -1 || result.Exit > 255 || result.Signal < 0 || result.Signal > 64 ||
		result.Signal != 0 && result.Exit != -1 || result.StartError != "" && (result.Exit != -1 || result.Signal != 0) {
		return refused, errors.Join(errors.New("descendant supervisor returned no complete disposition"), waitErr)
	}
	return result, waitErr
}

func (c *linuxProcessContainment) Close() {
	if c.lifeWrite != nil {
		c.endLifetime()
	}
	for _, file := range []*os.File{c.lifeRead, c.requestRead, c.requestWrite, c.resultRead, c.resultWrite} {
		if file != nil {
			_ = file.Close()
		}
	}
}

// This private re-exec runs before application main. It changes subreaper state
// only in the disposable supervisor, never in the receiver or a shared daemon.
func init() {
	if len(os.Args) < 2 || os.Args[1] != descendantSupervisorArg {
		return
	}
	status := os.NewFile(5, "descendant-result")
	result := runDescendantSupervisor(os.Args)
	if status == nil || json.NewEncoder(status).Encode(result) != nil || status.Close() != nil {
		os.Exit(125)
	}
	os.Exit(0)
}

func runDescendantSupervisor(args []string) (result descendantResult) {
	result.Exit = -1
	fail := func(err error) descendantResult { result.Error = err.Error(); return result }
	if len(args) != 4 {
		return fail(errors.New("invalid supervisor invocation"))
	}
	parent, err := strconv.Atoi(args[2])
	if err != nil || parent <= 1 || os.Getppid() != parent {
		return fail(errors.New("receiver no longer owns supervisor"))
	}
	extra, err := strconv.Atoi(args[3])
	if err != nil || extra < 0 || extra > 1024 {
		return fail(errors.New("invalid inherited descriptor count"))
	}
	for fd := 3; fd < 6+extra; fd++ {
		var stat syscall.Stat_t
		if err := syscall.Fstat(fd, &stat); err != nil {
			return fail(err)
		}
		if fd < 6 && stat.Mode&syscall.S_IFMT != syscall.S_IFIFO {
			return fail(errors.New("supervisor protocol requires anonymous pipes"))
		}
		if _, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_SETFD, syscall.FD_CLOEXEC); errno != 0 {
			return fail(errno)
		}
	}

	if _, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, 36, 1, 0, 0, 0, 0); errno != 0 {
		return fail(errno)
	}

	childrenExited := make(chan os.Signal, 1)
	signal.Notify(childrenExited, syscall.SIGCHLD)
	defer signal.Stop(childrenExited)

	if _, err := supervisorChildren(); err != nil {
		return fail(fmt.Errorf("descendant discovery unavailable: %w", err))
	}
	requestFile := os.NewFile(4, "descendant-request")
	raw, err := io.ReadAll(io.LimitReader(requestFile, descendantRequestLimit+1))
	err = errors.Join(err, requestFile.Close())
	var request descendantRequest
	if err == nil {
		err = json.Unmarshal(raw, &request)
	}
	if err != nil || len(raw) > descendantRequestLimit || request.Path == "" {
		return fail(errors.New("incomplete descendant request"))
	}

	if err := syscall.SetNonblock(3, true); err != nil {
		return fail(err)
	}
	var probe [1]byte
	n, err := syscall.Read(3, probe[:])
	if os.Getppid() != parent || n != -1 || !errors.Is(err, syscall.EAGAIN) {
		return fail(errors.New("receiver lifetime ended before command start"))
	}
	life := os.NewFile(3, "receiver-lifetime")
	defer life.Close()
	ended := make(chan struct{})
	go func() { _, _ = life.Read(probe[:]); close(ended) }()
	cmd := exec.Command(request.Path, request.Args...)
	if request.Argv0 != "" {
		cmd.Args[0] = request.Argv0
	}
	cmd.Dir, cmd.Env = request.Dir, request.Env
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	for index := 0; index < extra; index++ {
		file := os.NewFile(uintptr(6+index), "retained-check-descriptor")
		defer file.Close()
		cmd.ExtraFiles = append(cmd.ExtraFiles, file)
	}
	select {
	case <-ended:
		return fail(errors.New("receiver lifetime ended before command start"))
	default:
	}
	if startErr := cmd.Start(); startErr != nil {

		for {
			_, err := syscall.Wait4(-1, nil, syscall.WNOHANG, nil)
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			if !errors.Is(err, syscall.ECHILD) {
				return fail(errors.Join(startErr, errors.New("failed start left child custody unproved"), err, supervisorReapDescendants()))
			}
			result.StartError = startErr.Error()
			result.Complete = true
			return result
		}
	}
	waited := make(chan error, 1)
	go func() { waited <- cmd.Wait() }()
	var waitErr, killErr error
	select {
	case waitErr = <-waited:
	case <-ended:

		killErr = cmd.Process.Kill()
		if errors.Is(killErr, os.ErrProcessDone) {
			killErr = nil
		}
		waitErr = <-waited
	}

	if err := errors.Join(killErr, supervisorReapDescendants()); err != nil {
		return fail(errors.Join(err, waitErr))
	}
	result.Complete = true
	if waitErr == nil {
		result.Exit = 0
		return result
	}
	var exit *exec.ExitError
	if !errors.As(waitErr, &exit) {
		return fail(waitErr)
	}
	result.Exit = exit.ExitCode()
	if status, ok := exit.Sys().(syscall.WaitStatus); ok && status.Signaled() {
		result.Signal = int(status.Signal())
	}
	return result
}

// supervisorChildren is a strict census of this process's direct children: it
// lists every thread and reads every thread's children file. Every failure
// counts, whether listing, reading (a missing file included) or parsing, and
// so does a listing with no thread. The first failure is returned together
// with the pids of every file that was read and parsed in full. A file that is
// not a list of pids above 1 contributes no pid at all.
func supervisorChildren() ([]int, error) {
	var failure error
	fail := func(err error) {
		if failure == nil {
			failure = err
		}
	}
	taskRoot := filepath.Join(supervisorProcRoot, "self", "task")
	tasks, err := os.ReadDir(taskRoot)
	if err != nil {
		fail(err)
	} else if len(tasks) == 0 {
		fail(errors.New("descendant census listed no thread"))
	}
	seen := map[int]bool{}
	for _, task := range tasks {
		path := filepath.Join(taskRoot, task.Name(), "children")
		raw, err := os.ReadFile(path)
		if err != nil {
			fail(err)
			continue
		}
		var found []int
		for _, word := range strings.Fields(string(raw)) {
			pid, err := strconv.Atoi(word)
			if err != nil || pid <= 1 {
				found = nil
				fail(fmt.Errorf("invalid descendant identity in %s", path))
				break
			}
			found = append(found, pid)
		}
		for _, pid := range found {
			seen[pid] = true
		}
	}
	pids := make([]int, 0, len(seen))
	for pid := range seen {
		pids = append(pids, pid)
	}
	return pids, failure
}

// supervisorReapDescendants returns only when wait4 reports ECHILD, when this
// process has no child left. It returns the first custody failure seen on the
// way, or nil.
func supervisorReapDescendants() error {
	var custodyErr error
	for !supervisorReapRound(&custodyErr) {
	}
	return custodyErr
}

// supervisorReapRound reaps every exited child, then SIGKILLs every child that
// one census found, and reports whether no child is left. The first failure
// stays in *custodyErr for good: a later clean census cannot show that nothing
// escaped the failed one. A census failure still signals the children it did
// find and never ends custody: only ECHILD does, so the supervisor and its
// retained descriptors stay until every child is gone.
func supervisorReapRound(custodyErr *error) bool {
	remember := func(err error) {
		if *custodyErr == nil {
			*custodyErr = err
		}
	}
	for {
		var status syscall.WaitStatus
		pid, err := syscall.Wait4(-1, &status, syscall.WNOHANG, nil)
		if errors.Is(err, syscall.ECHILD) {
			return true
		}
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			remember(err)
			break
		}
		if pid == 0 {
			break
		}
	}
	pids, censusErr := supervisorChildren()
	if censusErr != nil {
		remember(fmt.Errorf("descendant discovery failed after start: %w", censusErr))
	}
	for _, pid := range pids {
		if err := syscall.Kill(pid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
			remember(err)
		}
	}
	if censusErr != nil {
		time.Sleep(10 * time.Millisecond)
	} else {
		time.Sleep(time.Millisecond)
	}
	return false
}
