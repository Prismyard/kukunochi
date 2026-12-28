package qualification

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
	"unsafe"

	"github.com/prismyard/kukunochi/internal/helpers"
	"github.com/prismyard/kukunochi/internal/kukupolicy"
)

// This is a qualified source policy, not a PATH lookup or caller-selected pin.
// Other builds of bubblewrap need a separately reviewed source qualification.
const offLauncherPath = "/usr/bin/bwrap"
const offLauncherSHA256 = "33516b9cd1fa6432307ad71f23765fa30604b0a8d769dac0d2ba054e85aeec83"
const offBootstrapMarker = "kuku-internal-off-fd-bootstrap-v1"

// Go also selects _linux.go files on Android.
func offSupportedPlatform(goos, goarch string) bool {
	return goos == "linux" && (goarch == "amd64" || goarch == "arm64")
}

type isoArchSpec struct {
	auditArch  uint32
	memfdNr    uintptr
	ppollNr    uintptr
	cloneNr    uint32
	checkX32   bool
	netBlocked []uint32
	sysBlocked []uint32
}

func isoArchABI(goarch string) (isoArchSpec, bool) {
	switch goarch {
	case "amd64":
		return isoArchSpec{
			auditArch:  0xc000003e,
			memfdNr:    319,
			ppollNr:    271,
			cloneNr:    56,
			checkX32:   true,
			netBlocked: []uint32{41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 288, 299, 307},
			sysBlocked: []uint32{
				425, 426, 427,
				101, 310, 311, 438,
				155, 165, 166, 272, 308, 428, 429, 430, 431, 432, 433, 442,
				248, 249, 250, 298, 303, 304, 321, 323,
			},
		}, true
	case "arm64":
		return isoArchSpec{
			auditArch:  0xc00000b7,
			memfdNr:    279,
			ppollNr:    73,
			cloneNr:    220,
			checkX32:   false,
			netBlocked: []uint32{198, 199, 200, 201, 202, 203, 204, 205, 206, 207, 208, 209, 210, 211, 212, 242, 243, 269},
			sysBlocked: []uint32{
				425, 426, 427,
				117, 270, 271, 438,
				41, 40, 39, 97, 268, 428, 429, 430, 431, 432, 433, 442,
				217, 218, 219, 241, 264, 265, 280, 282,
			},
		}, true
	default:
		return isoArchSpec{}, false
	}
}

func init() {
	if len(os.Args) < 2 || os.Args[0] != offBootstrapMarker || os.Args[1] != offBootstrapMarker {
		return
	}
	runtime.LockOSThread()
	if err := offBootstrap(os.Args[2:]); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "OFF bootstrap refused:", err)
	}
	os.Exit(125)
}

func offBootstrap(args []string) error {
	if !offSupportedPlatform(runtime.GOOS, runtime.GOARCH) {
		return errors.New("unsupported OFF bootstrap ABI")
	}
	if err := offBootstrapArguments(args); err != nil {
		return err
	}
	native := len(args) > 0 && args[0] == offNativeBootstrapMarker
	if native {
		args = args[1:]
	}
	lease := native && offHasLeaseArgument(args)
	if lease {
		if err := offLeaseFile(os.NewFile(8, "off-generation-lease")); err != nil {
			return err
		}
	}
	sealedTool := native && offHasSealedToolArgument(args, lease)
	if sealedTool {
		if err := offVerifySealedToolFD(offSealedToolFD(lease)); err != nil {
			return err
		}
	}
	var stats [5]syscall.Stat_t
	for i := range stats {
		if err := syscall.Fstat(i+3, &stats[i]); err != nil {
			return err
		}
	}
	if stats[0].Mode&syscall.S_IFMT != syscall.S_IFREG || stats[0].Size != int64(len(offFilter())) {
		return errors.New("OFF filter is not the exact sealed regular file")
	}
	seals, _, errno := syscall.Syscall(syscall.SYS_FCNTL, 3, 1034, 0)
	if errno != 0 || seals&15 != 15 {
		return errors.New("OFF filter seals unavailable")
	}
	filter := os.NewFile(3, "off-bootstrap-filter")
	defer filter.Close()
	raw := make([]byte, len(offFilter()))
	if _, err := filter.ReadAt(raw, 0); err != nil || !bytes.Equal(raw, offFilter()) {
		return errors.New("OFF filter bytes changed")
	}
	for i := 1; i <= 3; i++ {
		if stats[i].Mode&syscall.S_IFMT != syscall.S_IFIFO {
			return errors.New("OFF control descriptor is not a private pipe")
		}
		flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(i+3), syscall.F_GETFL, 0)
		want := uintptr(syscall.O_WRONLY)
		if i == 2 {
			want = syscall.O_RDONLY
		}
		if errno != 0 || flags&syscall.O_ACCMODE != want {
			return errors.New("OFF control pipe direction changed")
		}
	}
	if stats[2].Dev != stats[3].Dev || stats[2].Ino != stats[3].Ino || stats[1].Dev == stats[2].Dev && stats[1].Ino == stats[2].Ino {
		return errors.New("OFF execution gate/lifetime pipe identity changed")
	}
	launcher := os.NewFile(7, "off-bootstrap-launcher")
	defer launcher.Close()
	info, err := launcher.Stat()
	if err != nil || !offSystemOwned(info, false) || info.Mode().Perm()&0111 == 0 || info.Size() > 4<<20 {
		return errors.New("unsafe OFF bootstrap launcher")
	}
	h := sha256.New()
	if _, err := io.Copy(h, io.NewSectionReader(launcher, 0, info.Size())); err != nil || hex.EncodeToString(h.Sum(nil)) != offLauncherSHA256 {
		return errors.New("OFF bootstrap launcher pin mismatch")
	}
	path, _ := syscall.BytePtrFromString("/proc/self/fd/7")
	argv, err := syscall.SlicePtrFromStrings(append([]string{offLauncherPath}, args...))
	if err != nil {
		return err
	}
	env := []*byte{nil}

	closeFrom := uintptr(8)
	if lease {
		closeFrom = 9
	}
	if sealedTool {
		closeFrom++
	}
	_, _, errno = syscall.RawSyscall(436, closeFrom, ^uintptr(0), 2)
	if errno == 0 {
		_, _, _ = syscall.RawSyscall(syscall.SYS_EXECVE, uintptr(unsafe.Pointer(path)), uintptr(unsafe.Pointer(&argv[0])), uintptr(unsafe.Pointer(&env[0])))
	}
	_, _, _ = syscall.RawSyscall(syscall.SYS_EXIT_GROUP, 125, 0, 0)
	for {
	}
}

func offBootstrapArguments(args []string) error {
	if len(args) > 0 && args[0] == offNativeBootstrapMarker {
		return offNativeBootstrapArguments(args[1:])
	}
	prefix := offBaseArguments()
	if len(args) < len(prefix)+7 {
		return errors.New("short OFF bootstrap argument vector")
	}
	for i := range prefix {
		if args[i] != prefix[i] {
			return errors.New("OFF bootstrap boundary prefix changed")
		}
	}
	rest := args[len(prefix):]
	if rest[0] != "--bind" || rest[1] != rest[2] || !advicePath(rest[1]) || offPrivateDirectory(rest[1]) != nil {
		return errors.New("OFF bootstrap writable root changed")
	}
	dir := rest[1]
	rest = rest[3:]
	for n := 0; len(rest) >= 3 && rest[0] == "--ro-bind"; n++ {
		if n >= 2 || rest[1] != rest[2] || !advicePath(rest[1]) {
			return errors.New("OFF bootstrap executable mount changed")
		}
		info, err := os.Lstat(rest[1])
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
			return errors.New("OFF bootstrap mount is not an executable file")
		}
		rest = rest[3:]
	}
	if len(rest) < 3 || rest[0] != "--chdir" || rest[1] != dir || rest[2] != "--clearenv" {
		return errors.New("OFF bootstrap working directory changed")
	}
	rest = rest[3:]
	environment := []string{}
	for len(rest) >= 3 && rest[0] == "--setenv" {
		environment = append(environment, rest[1]+"="+rest[2])
		rest = rest[3:]
	}
	if !adviceEnvironment(environment) {
		return errors.New("OFF bootstrap environment changed")
	}
	suffix := []string{"--seccomp", "3", "--json-status-fd", "4", "--block-fd", "5", "--sync-fd", "6", "--"}
	if len(rest) <= len(suffix) || len(rest)-len(suffix) > 256 {
		return errors.New("OFF bootstrap descriptor/command vector changed")
	}
	for i := range suffix {
		if rest[i] != suffix[i] {
			return errors.New("OFF bootstrap control descriptor changed")
		}
	}
	command := rest[len(suffix):]
	if !advicePath(command[0]) {
		return errors.New("OFF bootstrap command is not absolute")
	}
	for _, arg := range command {
		if !utf8.ValidString(arg) || strings.ContainsRune(arg, 0) || len(arg) > 1<<20 {
			return errors.New("invalid OFF bootstrap command argument")
		}
	}
	return nil
}

type offLaunch struct {
	launcher       *os.File
	stdout, stderr []byte
	done           bool
	err            error
	native         *offNativePlan
}

func newOffLaunch() (*offLaunch, error) {
	if !offSupportedPlatform(runtime.GOOS, runtime.GOARCH) {
		return nil, errors.Join(ErrOffDescendantContainmentUnavailable, errors.New("unsupported OFF syscall ABI"))
	}
	f, err := offLauncherFile(offLauncherPath, offLauncherSHA256)
	if err != nil {
		return nil, errors.Join(ErrOffDescendantContainmentUnavailable, err)
	}

	fd, err := offPidfdOpen(os.Getpid())
	if err != nil {
		_ = f.Close()
		return nil, errors.Join(ErrOffDescendantContainmentUnavailable, err)
	}
	_ = syscall.Close(fd)
	return &offLaunch{launcher: f}, nil
}

func offLauncherFile(path, want string) (*os.File, error) {
	if !advicePath(path) || !runnerHex(want, 64) {
		return nil, errors.New("invalid OFF launcher identity")
	}
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		info, err := os.Lstat(dir)
		if err != nil || !offSystemOwned(info, true) {
			return nil, errors.New("unsafe OFF launcher directory")
		}
		if dir == "/" {
			break
		}
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !offSystemOwned(info, false) || info.Size() < 4 || info.Size() > 4<<20 || info.Mode().Perm()&0111 == 0 {
		_ = f.Close()
		return nil, errors.New("unsafe OFF launcher file")
	}
	h := sha256.New()
	_, err = io.Copy(h, io.LimitReader(f, (4<<20)+1))
	after, statErr := f.Stat()
	named, namedErr := os.Lstat(path)
	if err != nil || statErr != nil || namedErr != nil || !os.SameFile(info, after) || !os.SameFile(info, named) || info.Size() != after.Size() || info.ModTime() != after.ModTime() || hex.EncodeToString(h.Sum(nil)) != want {
		_ = f.Close()
		return nil, errors.New("OFF launcher pin mismatch or drift")
	}
	return f, nil
}

func offSystemOwned(info os.FileInfo, directory bool) bool {
	if info == nil || info.IsDir() != directory || info.Mode()&(os.ModeSymlink|os.ModeSetuid|os.ModeSetgid) != 0 || info.Mode().Perm()&0022 != 0 {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0 && (directory || info.Mode().IsRegular())
}

func (l *offLaunch) close() { _ = l.launcher.Close() }
func (l *offLaunch) streams() ([]byte, []byte) {
	return append([]byte{}, l.stdout...), append([]byte{}, l.stderr...)
}
func (l *offLaunch) complete() bool { return l.done && l.err == nil }
func (l *offLaunch) failure() error { return l.err }

type offStatus struct {
	ChildPID int    `json:"child-pid"`
	PID      uint64 `json:"pid-namespace"`
	Network  uint64 `json:"net-namespace"`
	Mount    uint64 `json:"mnt-namespace"`
	IPC      uint64 `json:"ipc-namespace"`
	UTS      uint64 `json:"uts-namespace"`
	Exit     *int   `json:"exit-code"`
}

type offStatusRead struct {
	status offStatus
	err    error
}

var errOffDescendantTeardown = errors.New("OFF_DESCENDANT_TEARDOWN_UNPROVEN")

func offReadStatus(r *os.File, initial chan<- offStatusRead, terminal chan<- offStatusRead) {
	defer r.Close()
	decoder := json.NewDecoder(io.LimitReader(r, 8193))
	var first, last offStatus
	err := decoder.Decode(&first)
	initial <- offStatusRead{first, err}
	if err == nil {
		err = decoder.Decode(&last)
	}
	if err == nil {
		var extra any
		if e := decoder.Decode(&extra); !errors.Is(e, io.EOF) {
			err = errors.New("extra or oversized OFF launcher status")
		}
	}
	terminal <- offStatusRead{last, err}
}

func (l *offLaunch) execute(ctx context.Context, check AdviceCheck, argv []string, output *adviceOutput) (waitErr, captureErr, cleanupErr error) {
	if l.native == nil {
		var err error
		l.native, err = offPrivatePlan(ctx, check)
		if err != nil {
			l.err = errors.Join(ErrOffDescendantContainmentUnavailable, err)
			return err, nil, nil
		}
	}
	filter, err := offFilterFile()
	if err != nil {
		l.err = errors.Join(ErrOffDescendantContainmentUnavailable, err)
		return err, nil, nil
	}
	defer filter.Close()
	statusR, statusW, err := os.Pipe()
	if err != nil {
		l.err = errors.Join(ErrOffDescendantContainmentUnavailable, err)
		return err, nil, nil
	}
	defer statusR.Close()
	defer statusW.Close()
	gateR, gateW, err := os.Pipe()
	if err != nil {
		l.err = errors.Join(ErrOffDescendantContainmentUnavailable, err)
		return err, nil, nil
	}
	defer gateR.Close()
	defer gateW.Close()
	args, err := offArguments(check, argv)
	if l.native != nil {
		args, err = offNativeArguments(l.native, check, argv)
	}
	if err != nil {
		l.err = errors.Join(ErrOffDescendantContainmentUnavailable, err)
		return err, nil, nil
	}
	streams := &offStreams{output: output}
	self, err := os.Open("/proc/self/exe")
	if err != nil {
		l.err = errors.Join(ErrOffDescendantContainmentUnavailable, err)
		return err, nil, nil
	}
	defer self.Close()
	files := []*os.File{filter, statusW, gateR, gateW, l.launcher}
	selfFD := 8
	if l.native != nil && l.native.lease != nil {
		files = append(files, l.native.lease)
		selfFD++
	}
	if l.native != nil && l.native.tool != nil {
		files = append(files, l.native.tool.file)
		selfFD++
	}
	files = append(files, self)
	cmd := &exec.Cmd{
		Path: "/proc/self/fd/" + strconv.Itoa(selfFD), Args: append([]string{offBootstrapMarker, offBootstrapMarker}, args...),
		Env: []string{}, Dir: "/", WaitDelay: adviceWaitDelay,
		Stdout: &offStream{streams: streams}, Stderr: &offStream{streams: streams, stderr: true},
		ExtraFiles: files,
	}
	if l.native != nil {
		cmd.Stdin = bytes.NewReader(l.native.stdin)
	}
	return l.runBootstrap(ctx, cmd, streams, statusR, statusW, gateR, gateW)
}

func (l *offLaunch) runBootstrap(ctx context.Context, cmd *exec.Cmd, streams *offStreams, statusR, statusW, gateR, gateW *os.File) (waitErr, captureErr, cleanupErr error) {
	if err := ctx.Err(); err != nil {
		l.err = errors.Join(ErrOffDescendantContainmentUnavailable, err)
		return err, nil, nil
	}
	stop, finished, err := helpers.StartSupervisedCommand(cmd)
	if err != nil {
		l.err = errors.Join(ErrOffDescendantContainmentUnavailable, err)
		return err, nil, nil
	}
	_ = statusW.Close()
	_ = gateR.Close()
	return l.finishBootstrap(ctx, streams, statusR, gateW, stop, finished)
}

func (l *offLaunch) finishBootstrap(ctx context.Context, streams *offStreams, statusR, gateW *os.File, stop func(), finished <-chan helpers.SupervisedCommandResult) (waitErr, captureErr, cleanupErr error) {
	defer func() { l.stdout, l.stderr = streams.seal() }()
	defer statusR.Close()
	defer stop()
	initial, terminal := make(chan offStatusRead, 1), make(chan offStatusRead, 1)
	go offReadStatus(statusR, initial, terminal)
	var first offStatusRead
	select {
	case first = <-initial:
	case <-ctx.Done():
		first.err = ctx.Err()
	}
	pidfd, admissionErr := -1, first.err
	if admissionErr == nil {
		pidfd, admissionErr = offNamespaceHandle(first.status)
		if pidfd >= 0 {
			defer syscall.Close(pidfd)
		}
		if admissionErr == nil && l.native != nil {
			admissionErr = offWaitNativeMounts(ctx, l.native, first.status.ChildPID)
		}
	}
	if admissionErr == nil {
		admissionErr = ctx.Err()
		if admissionErr == nil {
			_, admissionErr = gateW.Write([]byte{1})
		}
	}
	var outcome helpers.SupervisedCommandResult
	finishedNormally := false
	if admissionErr == nil {
		select {
		case outcome = <-finished:
			finishedNormally = true
		case <-ctx.Done():
		}
	}

	cleanupDeadline := time.Now().Add(adviceWaitDelay)
	if pidfd >= 0 {
		cleanupErr = offPidfdKill(pidfd)
	}
	if !finishedNormally {

		stop()
		outcome = offWaitSupervisor(finished, cleanupDeadline)
	}
	if pidfd >= 0 {
		cleanupErr = errors.Join(cleanupErr, offWaitPidfd(pidfd, time.Until(cleanupDeadline)))
	}
	captureErr = outcome.CaptureErr
	waitErr = outcome.CustodyErr
	if status := offSupervisedExit(outcome.Exit); status.valid() {
		waitErr = status
	}
	if cleanupErr = errors.Join(cleanupErr, outcome.CustodyErr); cleanupErr != nil {
		cleanupErr = errors.Join(errOffDescendantTeardown, cleanupErr)
	}
	if outcome.StartErr != nil && cleanupErr == nil {
		l.err = errors.Join(ErrOffDescendantContainmentUnavailable, outcome.StartErr)
		return outcome.StartErr, nil, nil
	}
	if admissionErr != nil {
		l.err = errors.Join(ErrOffDescendantContainmentUnavailable, admissionErr, cleanupErr)
		return waitErr, captureErr, cleanupErr
	}
	if cleanupErr != nil {
		l.err = cleanupErr
		return waitErr, captureErr, cleanupErr
	}
	var last offStatusRead
	select {
	case last = <-terminal:
	case <-time.After(adviceWaitDelay):
		last.err = errors.New("OFF launcher status did not close")
		_ = statusR.Close()
	}
	if ctx.Err() == nil && (last.err != nil || last.status.Exit == nil || *last.status.Exit != adviceExitCode(waitErr)) {
		l.err = errors.Join(errors.New("OFF_LAUNCH_STATUS_UNPROVEN"), last.err)
		cleanupErr = l.err
	} else if f, e := offLauncherFile(offLauncherPath, offLauncherSHA256); e != nil {
		l.err = errors.Join(errors.New("OFF_LAUNCHER_CHANGED"), e)
		cleanupErr = l.err
	} else {
		_ = f.Close()
		l.done = true
	}
	return waitErr, captureErr, cleanupErr
}

func offWaitSupervisor(finished <-chan helpers.SupervisedCommandResult, deadline time.Time) helpers.SupervisedCommandResult {
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	select {
	case result := <-finished:
		return result
	case <-timer.C:
		select {
		case result := <-finished:
			return result
		default:
			return helpers.SupervisedCommandResult{Exit: -1, CustodyErr: helpers.ErrDescendantCustody}
		}
	}
}

func offArguments(check AdviceCheck, argv []string) ([]string, error) {
	if err := offPrivateDirectory(check.Dir); err != nil {
		return nil, err
	}
	args := append(offBaseArguments(), "--bind", check.Dir, check.Dir)
	seen := map[string]bool{}
	for _, tool := range []string{check.Argv[0], argv[0]} {
		if !seen[tool] && !strings.HasPrefix(tool, "/usr/") {
			args = append(args, "--ro-bind", tool, tool)
		}
		seen[tool] = true
	}
	args = append(args, "--chdir", check.Dir, "--clearenv")
	for _, row := range check.Env {
		key, value, _ := strings.Cut(row, "=")
		args = append(args, "--setenv", key, value)
	}
	args = append(args, "--seccomp", "3", "--json-status-fd", "4", "--block-fd", "5", "--sync-fd", "6", "--")
	return append(args, argv...), nil
}

func offPrivateDirectory(dir string) error {
	for _, forbidden := range []string{"/", "/usr", "/proc", "/sys", "/dev", "/etc", "/run"} {
		if dir == forbidden || forbidden != "/" && strings.HasPrefix(dir, forbidden+"/") {
			return errors.New("OFF check directory is not a private source tree")
		}
	}
	return nil
}

func offBaseArguments() []string {
	return []string{
		"--unshare-user", "--unshare-pid", "--unshare-net", "--unshare-ipc", "--unshare-uts",
		"--disable-userns", "--assert-userns-disabled", "--die-with-parent", "--new-session", "--cap-drop", "ALL",
		"--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin", "--symlink", "usr/bin", "/sbin",
		"--symlink", "usr/lib", "/lib", "--symlink", "usr/lib", "/lib64",
		"--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
	}
}

func offNamespaceHandle(status offStatus) (int, error) {
	if status.ChildPID <= 1 || status.Exit != nil {
		return -1, errors.New("OFF namespace init was not reported")
	}
	fd, err := offPidfdOpen(status.ChildPID)
	if err != nil {
		return -1, err
	}
	refuse := func(err error) (int, error) { _ = syscall.Close(fd); return -1, err }
	root := "/proc/" + strconv.Itoa(status.ChildPID)
	raw, err := os.ReadFile(root + "/status")
	if err != nil {
		return refuse(err)
	}
	init := false
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 2 && fields[0] == "NSpid:" && fields[1] == strconv.Itoa(status.ChildPID) && fields[len(fields)-1] == "1" {
			init = true
		}
	}
	if !init {
		return refuse(errors.New("OFF reported child is not a nested namespace init"))
	}
	for _, ns := range []struct {
		name string
		want uint64
	}{{"pid", status.PID}, {"net", status.Network}, {"mnt", status.Mount}, {"ipc", status.IPC}, {"uts", status.UTS}, {"user", 0}} {
		child, e := os.Stat(root + "/ns/" + ns.name)
		self, e2 := os.Stat("/proc/self/ns/" + ns.name)
		if e != nil || e2 != nil || os.SameFile(child, self) {
			return refuse(errors.New("OFF namespace separation is unavailable: " + ns.name))
		}
		st, ok := child.Sys().(*syscall.Stat_t)
		if !ok || ns.want == 0 && ns.name != "user" || ns.want != 0 && st.Ino != ns.want {
			return refuse(errors.New("OFF namespace status mismatch: " + ns.name))
		}
	}
	return fd, nil
}

func offVerifyNativeMounts(plan *offNativePlan, pid int) error {
	if err := plan.recheck(); err != nil {
		return err
	}
	root := "/proc/" + strconv.Itoa(pid) + "/root"
	masked, err := os.ReadDir(root + "/proc/1")
	var maskFS syscall.Statfs_t
	if err != nil || len(masked) != 0 || syscall.Statfs(root+"/proc/1", &maskFS) != nil || maskFS.Type != 0x01021994 {
		return errors.Join(errors.New("OFF native namespace init is not hidden from descendants"), err)
	}
	for _, mount := range plan.mounts {
		inside, err := os.Stat(root + mount.Path)
		if err != nil || !os.SameFile(inside, mount.info) {
			return errors.Join(errors.New("OFF native mounted identity differs"), err)
		}
		var fs syscall.Statfs_t
		if err := syscall.Statfs(root+mount.Path, &fs); err != nil || (fs.Flags&1 != 0) != !mount.Writable {
			return errors.Join(fmt.Errorf("OFF native mounted access mode differs at %q (flags=%x writable=%t)", mount.Path, fs.Flags, mount.Writable), err)
		}
	}
	if plan.lease != nil {
		want, err := plan.lease.Stat()
		got, statErr := os.Stat("/proc/" + strconv.Itoa(pid) + "/fd/8")
		if err != nil || statErr != nil || !os.SameFile(want, got) {
			return errors.Join(errors.New("OFF namespace init did not retain the exact generation lease"), err, statErr)
		}
	}
	return nil
}

func offWaitNativeMounts(ctx context.Context, plan *offNativePlan, pid int) error {

	until := time.Now().Add(2 * time.Second)
	var last error
	for {
		if last = offVerifyNativeMounts(plan, pid); last == nil {
			return nil
		}
		if ctx.Err() != nil || time.Now().After(until) {
			return errors.Join(last, ctx.Err())
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func offPidfdOpen(pid int) (int, error) {
	if !offSupportedPlatform(runtime.GOOS, runtime.GOARCH) {
		return -1, errors.New("unsupported OFF pidfd ABI")
	}
	fd, _, errno := syscall.Syscall(434, uintptr(pid), 0, 0)
	if errno != 0 {
		return -1, errno
	}
	syscall.CloseOnExec(int(fd))
	return int(fd), nil
}

func offPidfdKill(fd int) error {
	if !offSupportedPlatform(runtime.GOOS, runtime.GOARCH) {
		return errors.New("unsupported OFF pidfd ABI")
	}
	_, _, errno := syscall.Syscall6(424, uintptr(fd), uintptr(syscall.SIGKILL), 0, 0, 0, 0)
	if errno == syscall.ESRCH {
		return nil
	}
	if errno != 0 {
		return errno
	}
	return nil
}

func offWaitPidfd(fd int, timeout time.Duration) error {
	if !offSupportedPlatform(runtime.GOOS, runtime.GOARCH) {
		return errors.New("unsupported OFF poll ABI")
	}
	poll := struct {
		fd      int32
		events  int16
		revents int16
	}{fd: int32(fd), events: 1}
	abi, _ := isoArchABI(runtime.GOARCH)
	until := time.Now().Add(timeout)
	for {
		remaining := time.Until(until)
		if remaining <= 0 {
			return errors.New("OFF namespace init did not terminate")
		}
		if remaining < time.Millisecond {
			remaining = time.Millisecond
		}
		ts := syscall.NsecToTimespec(remaining.Nanoseconds())
		n, _, errno := syscall.Syscall6(abi.ppollNr, uintptr(unsafe.Pointer(&poll)), 1, uintptr(unsafe.Pointer(&ts)), 0, 0, 0)
		if errno == syscall.EINTR {
			continue
		}
		if errno != 0 {
			return errno
		}
		if n > 0 && poll.revents&1 != 0 {
			return nil
		}
		return errors.New("OFF namespace teardown deadline exceeded")
	}
}

func offFilterFile() (*os.File, error) {
	if !offSupportedPlatform(runtime.GOOS, runtime.GOARCH) {
		return nil, errors.New("unsupported OFF filter ABI")
	}
	return isoFilterMemfd(offFilter())
}

func isoFilterMemfd(bytecode []byte) (*os.File, error) {
	if !offSupportedPlatform(runtime.GOOS, runtime.GOARCH) {
		return nil, errors.New("unsupported OFF filter ABI")
	}
	abi, _ := isoArchABI(runtime.GOARCH)
	name, _ := syscall.BytePtrFromString("kuku-off-seccomp")
	fd, _, errno := syscall.Syscall(abi.memfdNr, uintptr(unsafe.Pointer(name)), 3, 0)
	if errno != 0 {
		return nil, errno
	}
	f := os.NewFile(fd, "kuku-off-seccomp")
	if _, err := f.Write(bytecode); err != nil {
		_ = f.Close()
		return nil, err
	}
	if _, err := f.Seek(0, 0); err != nil {
		_ = f.Close()
		return nil, err
	}
	_, _, errno = syscall.Syscall(syscall.SYS_FCNTL, fd, 1033, 15)
	if errno != 0 {
		_ = f.Close()
		return nil, errno
	}
	return f, nil
}

type offSealedTool struct {
	path   string
	sha256 string
	file   *os.File
}

func (t *offSealedTool) close() {
	if t != nil && t.file != nil {
		_ = t.file.Close()
	}
}

func (t *offSealedTool) verifySealed() error {
	if t == nil || t.file == nil {
		return errors.New("OFF sealed tool unavailable")
	}
	return offVerifySealedToolFD(t.file.Fd())
}

func offHasSealedToolArgument(args []string, lease bool) bool {
	i := len(offBaseArguments())
	if len(args) < i+2 || args[i] != "--tmpfs" || args[i+1] != "/proc/1" {
		return false
	}
	i += 2
	for i+1 < len(args) && args[i] == "--dir" {
		i += 2
	}
	for i+2 < len(args) && (args[i] == "--bind" || args[i] == "--ro-bind") {
		i += 3
	}
	if i+2 >= len(args) || args[i] != "--chdir" || args[i+2] != "--clearenv" {
		return false
	}
	i += 3
	for i+2 < len(args) && args[i] == "--setenv" {
		i += 3
	}
	suffix := []string{"--seccomp", "3", "--json-status-fd", "4", "--block-fd", "5", "--sync-fd", "6"}
	if len(args)-i <= len(suffix) || !equalStrings(args[i:i+len(suffix)], suffix) {
		return false
	}
	rest := args[i+len(suffix):]
	if lease {
		if len(rest) < 2 || rest[0] != "--sync-fd" || rest[1] != "8" {
			return false
		}
		rest = rest[2:]
	}
	return len(rest) >= 4 && rest[0] == "--argv0" && advicePath(rest[1]) && rest[2] == "--" && rest[3] == "/proc/self/fd/"+strconv.Itoa(int(offSealedToolFD(lease)))
}

func offVerifySealedToolFD(fd uintptr) error {
	if !offSupportedPlatform(runtime.GOOS, runtime.GOARCH) {
		return errors.New("unsupported OFF sealed-tool ABI")
	}
	var stat syscall.Stat_t
	if err := syscall.Fstat(int(fd), &stat); err != nil {
		return err
	}
	if stat.Mode&syscall.S_IFMT != syscall.S_IFREG || stat.Size < 4 || stat.Size > 256<<20 || stat.Mode&0111 == 0 || stat.Mode&(syscall.S_ISUID|syscall.S_ISGID) != 0 {
		return errors.New("OFF sealed tool is not an executable regular file")
	}
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, fd, syscall.F_GETFL, 0)
	if errno != 0 || flags&syscall.O_ACCMODE != syscall.O_RDONLY {
		return errors.New("OFF sealed tool descriptor is not read-only")
	}
	seals, _, errno := syscall.Syscall(syscall.SYS_FCNTL, fd, 1034, 0)
	if errno != 0 || seals&15 != 15 {
		return errors.New("OFF sealed tool seals unavailable")
	}
	return nil
}

// offSealedExecutable streams a direct executable once into a kernel-sealed
// memfd (F_SEAL_SEAL|F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_WRITE), verifying its
// SHA-256 in the same pass and returning a read-only descriptor. Shebang
// scripts return (nil, nil) so callers retain per-call script/interpreter checks.
func offSealedExecutable(path, wantSHA string) (*offSealedTool, error) {
	if !offSupportedPlatform(runtime.GOOS, runtime.GOARCH) {
		return nil, errors.New("unsupported OFF sealed-tool ABI")
	}
	if !advicePath(path) || !runnerHex(wantSHA, 64) {
		return nil, errors.New("invalid OFF sealed tool identity")
	}
	src, err := os.OpenFile(path, os.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer src.Close()
	before, err := src.Stat()
	if err != nil || !before.Mode().IsRegular() || before.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 || before.Mode().Perm()&0111 == 0 || before.Size() < 4 || before.Size() > 256<<20 {
		return nil, errors.New("unsafe OFF sealed tool source")
	}
	var head [2]byte
	if _, err := io.ReadFull(src, head[:]); err != nil {
		return nil, err
	}
	if head[0] == '#' && head[1] == '!' {
		return nil, nil
	}
	abi, _ := isoArchABI(runtime.GOARCH)
	name, _ := syscall.BytePtrFromString("kuku-off-tool")
	fd, _, errno := syscall.Syscall(abi.memfdNr, uintptr(unsafe.Pointer(name)), 3, 0)
	if errno != 0 {
		return nil, errno
	}
	mem := os.NewFile(fd, "kuku-off-tool")
	defer func() {
		if mem != nil {
			_ = mem.Close()
		}
	}()
	h := sha256.New()
	if _, err := h.Write(head[:]); err != nil {
		return nil, err
	}
	if _, err := mem.Write(head[:]); err != nil {
		return nil, err
	}
	buf := make([]byte, 128<<10)
	n, err := io.CopyBuffer(mem, io.TeeReader(io.LimitReader(src, (256<<20)-1), h), buf)
	if err != nil || n+2 != before.Size() {
		return nil, errors.New("OFF sealed tool size mismatch during copy")
	}
	after, statErr := src.Stat()
	named, namedErr := os.Lstat(path)
	if statErr != nil || namedErr != nil || !os.SameFile(before, named) || after.Size() != before.Size() || after.Mode() != before.Mode() || !after.ModTime().Equal(before.ModTime()) {
		return nil, errors.New("OFF sealed tool source changed during copy")
	}
	if hex.EncodeToString(h.Sum(nil)) != wantSHA {
		return nil, errors.New("OFF sealed tool pin mismatch")
	}
	if err := mem.Chmod(0555); err != nil {
		return nil, err
	}
	if _, err := mem.Seek(0, 0); err != nil {
		return nil, err
	}
	_, _, errno = syscall.Syscall(syscall.SYS_FCNTL, fd, 1033, 15)
	if errno != 0 {
		return nil, errno
	}
	ro, err := os.OpenFile("/proc/self/fd/"+strconv.Itoa(int(fd)), os.O_RDONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	if err := mem.Close(); err != nil {
		_ = ro.Close()
		return nil, err
	}
	mem = nil
	if err := offVerifySealedToolFD(ro.Fd()); err != nil {
		_ = ro.Close()
		return nil, err
	}
	return &offSealedTool{path: path, sha256: wantSHA, file: ro}, nil
}

func offFilter() []byte {
	raw, err := isoFilterForArch(runtime.GOARCH, true)
	if err != nil {
		panic(fmt.Sprintf("fixed OFF filter: %v", err))
	}
	return raw
}

func isoFilterForArch(goarch string, blockNetwork bool) ([]byte, error) {
	abi, ok := isoArchABI(goarch)
	if !ok {
		return nil, fmt.Errorf("unsupported seccomp architecture: %s", goarch)
	}

	program := []syscall.SockFilter{
		{Code: 0x20, K: 4}, {Code: 0x15, Jt: 1, K: abi.auditArch}, {Code: 0x06, K: 0x80000000},
		{Code: 0x20},
	}
	if abi.checkX32 {
		program = append(program,
			syscall.SockFilter{Code: 0x45, Jf: 1, K: 0x40000000},
			syscall.SockFilter{Code: 0x06, K: 0x80000000},
		)
	}
	if blockNetwork {
		for _, nr := range abi.netBlocked {
			program = append(program, syscall.SockFilter{Code: 0x15, Jf: 1, K: nr}, syscall.SockFilter{Code: 0x06, K: 0x50000 | uint32(syscall.EPERM)})
		}
	}
	for _, nr := range abi.sysBlocked {
		program = append(program, syscall.SockFilter{Code: 0x15, Jf: 1, K: nr}, syscall.SockFilter{Code: 0x06, K: 0x50000 | uint32(syscall.EPERM)})
	}

	program = append(program,
		syscall.SockFilter{Code: 0x15, Jf: 1, K: 435}, syscall.SockFilter{Code: 0x06, K: 0x50000 | uint32(syscall.ENOSYS)},
		syscall.SockFilter{Code: 0x15, Jf: 3, K: abi.cloneNr}, syscall.SockFilter{Code: 0x20, K: 16},
		syscall.SockFilter{Code: 0x45, Jf: 1, K: 0x7e020000}, syscall.SockFilter{Code: 0x06, K: 0x50000 | uint32(syscall.EPERM)},
		syscall.SockFilter{Code: 0x06, K: 0x7fff0000},
	)
	var raw bytes.Buffer
	if err := binary.Write(&raw, binary.LittleEndian, program); err != nil {
		return nil, err
	}
	return raw.Bytes(), nil
}

// isoSealFile streams any regular executable (ELF or #! script) once into a
// kernel-sealed read-only memfd while computing its SHA-256 and capturing up
// to 4096 prefix bytes for single-pass #! parsing.
func isoSealFile(path, wantSHA string) (*offSealedTool, []byte, string, error) {
	if !offSupportedPlatform(runtime.GOOS, runtime.GOARCH) {
		return nil, nil, "", errors.Join(ErrCheckIsolationUnavailable, errors.New("unsupported Linux sealed-exec ABI"))
	}
	if !advicePath(path) || (wantSHA != "" && !runnerHex(wantSHA, 64)) {
		return nil, nil, "TOOL_UNAVAILABLE", errors.New("invalid sealed tool identity")
	}
	src, err := os.OpenFile(path, os.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, "TOOL_UNAVAILABLE", err
	}
	defer src.Close()
	before, err := src.Stat()
	if err != nil || !before.Mode().IsRegular() || before.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 || before.Mode().Perm()&0111 == 0 || before.Size() < 2 || before.Size() > 256<<20 {
		return nil, nil, "TOOL_UNAVAILABLE", errors.New("unsafe sealed tool source")
	}
	abi, _ := isoArchABI(runtime.GOARCH)
	name, _ := syscall.BytePtrFromString("kuku-iso-tool")
	fd, _, errno := syscall.Syscall(abi.memfdNr, uintptr(unsafe.Pointer(name)), 3, 0)
	if errno != 0 {
		return nil, nil, "", errors.Join(ErrCheckIsolationUnavailable, errno)
	}
	mem := os.NewFile(fd, "kuku-iso-tool")
	defer func() {
		if mem != nil {
			_ = mem.Close()
		}
	}()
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
				need := 4097 - head.Len()
				if len(chunk) < need {
					need = len(chunk)
				}
				_, _ = head.Write(chunk[:need])
			}
			_, _ = h.Write(chunk)
			if _, werr := mem.Write(chunk); werr != nil {
				return nil, nil, "TOOL_UNAVAILABLE", werr
			}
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
		return nil, nil, "TOOL_CHANGED", errors.New("tool source changed while sealing")
	}
	gotSHA := hex.EncodeToString(h.Sum(nil))
	if wantSHA != "" && gotSHA != wantSHA {
		return nil, nil, "TOOL_PIN_MISMATCH", errors.New("tool SHA-256 differs from pin")
	}
	if err := mem.Chmod(0555); err != nil {
		return nil, nil, "", errors.Join(ErrCheckIsolationUnavailable, err)
	}
	if _, err := mem.Seek(0, 0); err != nil {
		return nil, nil, "", errors.Join(ErrCheckIsolationUnavailable, err)
	}
	_, _, errno = syscall.Syscall(syscall.SYS_FCNTL, fd, 1033, 15)
	if errno != 0 {
		return nil, nil, "", errors.Join(ErrCheckIsolationUnavailable, errno)
	}
	ro, err := os.OpenFile("/proc/self/fd/"+strconv.Itoa(int(fd)), os.O_RDONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, "", errors.Join(ErrCheckIsolationUnavailable, err)
	}
	if err := mem.Close(); err != nil {
		_ = ro.Close()
		return nil, nil, "", errors.Join(ErrCheckIsolationUnavailable, err)
	}
	mem = nil
	if err := offVerifySealedToolFD(ro.Fd()); err != nil {
		_ = ro.Close()
		return nil, nil, "", errors.Join(ErrCheckIsolationUnavailable, err)
	}
	return &offSealedTool{path: path, sha256: gotSHA, file: ro}, head.Bytes(), "", nil
}

func isoSealCommand(argv []string, wantSHA string, baseFD int) (*sealedExec, string, error) {
	primary, head, code, err := isoSealFile(argv[0], wantSHA)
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
		interp, interpHead, interpCode, interpErr := isoSealFile(resolvedInterp, "")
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
		execArgv = append(execArgv, "/proc/self/fd/"+strconv.Itoa(baseFD+1))
		execArgv = append(execArgv, argv[1:]...)
		return &sealedExec{
			execPath:   "/proc/self/fd/" + strconv.Itoa(baseFD),
			execArgv:   execArgv,
			extraFiles: []*os.File{interp.file, primary.file},
			toolSHA:    primary.sha256,
			interpPath: resolvedInterp,
			interpSHA:  interp.sha256,
			owned:      []*offSealedTool{interp, primary},
		}, "", nil
	}
	return &sealedExec{
		execPath:   "/proc/self/fd/" + strconv.Itoa(baseFD),
		execArgv:   append([]string{}, argv...),
		extraFiles: []*os.File{primary.file},
		toolSHA:    primary.sha256,
		owned:      []*offSealedTool{primary},
	}, "", nil
}

func isoConfigureCleanProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func isoConfigureUnshare(cmd *exec.Cmd, network string) error {
	if !offSupportedPlatform(runtime.GOOS, runtime.GOARCH) {
		return errors.New("unshare isolation requires Linux amd64 or arm64")
	}
	flags := uintptr(syscall.CLONE_NEWUSER | syscall.CLONE_NEWIPC | syscall.CLONE_NEWUTS)
	if network != kukupolicy.NetworkInherit {
		flags |= syscall.CLONE_NEWNET
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid:                    true,
		Cloneflags:                 flags,
		UidMappings:                []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
		GidMappings:                []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
		GidMappingsEnableSetgroups: false,
	}
	return nil
}

// isoWildBwrapFile verifies a standalone Linux bwrap executable for public/Wild
// installations without requiring a single distro-specific SHA-256 hash: every
// ancestor directory up to / and the binary itself must be root-owned regular
// non-symlink paths with no group/world write bits, and its digest is observed
// once so post-run drift is caught fail-closed.
func isoWildBwrapFile(path string) (*os.File, string, error) {
	if !advicePath(path) {
		return nil, "", errors.New("invalid wild bwrap launcher path")
	}
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		info, err := os.Lstat(dir)
		if err != nil || !offSystemOwned(info, true) {
			return nil, "", errors.New("unsafe wild bwrap launcher directory")
		}
		if dir == "/" {
			break
		}
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, "", err
	}
	info, err := f.Stat()
	if err != nil || !offSystemOwned(info, false) || info.Size() < 4 || info.Size() > 4<<20 || info.Mode().Perm()&0111 == 0 {
		_ = f.Close()
		return nil, "", errors.New("unsafe wild bwrap launcher file (must be root-owned, non-group/world-writable regular executable)")
	}
	h := sha256.New()
	_, err = io.Copy(h, io.LimitReader(f, (4<<20)+1))
	after, statErr := f.Stat()
	named, namedErr := os.Lstat(path)
	if err != nil || statErr != nil || namedErr != nil || !os.SameFile(info, after) || !os.SameFile(info, named) || info.Size() != after.Size() || info.ModTime() != after.ModTime() {
		_ = f.Close()
		return nil, "", errors.New("wild bwrap launcher drifted while inspecting")
	}
	return f, hex.EncodeToString(h.Sum(nil)), nil
}

func isoRunBwrap(parent context.Context, policy kukupolicy.CheckIsolationPolicy, check AdviceCheck, limits AdviceLimits) (AdviceResult, error) {
	if !offSupportedPlatform(runtime.GOOS, runtime.GOARCH) {
		return AdviceResult{}, errors.Join(ErrCheckIsolationUnavailable, errors.New("bwrap isolation requires Linux amd64 or arm64"))
	}
	var (
		launcherPath string
		launcherSHA  string
		launcher     *os.File
		err          error
	)
	if policy.LauncherPath != "" {
		launcherPath, launcherSHA = policy.LauncherPath, policy.LauncherSHA256
		launcher, err = offLauncherFile(launcherPath, launcherSHA)
	} else if policy.EffectiveLauncherVerification() == kukupolicy.LauncherVerifyPinned {
		launcherPath, launcherSHA = offLauncherPath, offLauncherSHA256
		launcher, err = offLauncherFile(launcherPath, launcherSHA)
	} else {
		launcherPath = offLauncherPath
		launcher, launcherSHA, err = isoWildBwrapFile(launcherPath)
	}
	if err != nil {
		return AdviceResult{}, errors.Join(ErrCheckIsolationUnavailable, err)
	}
	defer launcher.Close()

	started := time.Now()
	result := AdviceResult{
		ID:     check.ID,
		Argv:   append([]string{}, check.Argv...),
		Env:    append([]string{}, check.Env...),
		Dir:    check.Dir,
		SHA256: check.SHA256,
		RC:     255,
		Output: []byte{},
		Code:   "CHECK_INVALID",
	}
	defer func() {
		h := sha256.Sum256(result.Output)
		result.OutputSHA256 = hex.EncodeToString(h[:])
		result.DurationMillis = time.Since(started).Milliseconds()
	}()

	if parent.Err() != nil {
		result.Code = "CHECK_CANCELLED"
		return result, nil
	}
	if !adviceText(check.ID, 128) || len(check.Argv) < 1 || len(check.Argv) > 256 || !advicePath(check.Argv[0]) || !runnerHex(check.SHA256, 64) {
		return result, nil
	}
	if !adviceEnvironment(check.Env) {
		result.Code = "ENVIRONMENT_INVALID"
		return result, nil
	}
	directory, err := adviceDirectory(check.Dir)
	if err != nil {
		result.Code = "DIRECTORY_INVALID"
		return result, nil
	}
	if err := offPrivateDirectory(check.Dir); err != nil {
		return AdviceResult{}, errors.Join(ErrCheckIsolationUnavailable, err)
	}

	blockNet := policy.Network != kukupolicy.NetworkInherit
	bytecode, err := isoFilterForArch(runtime.GOARCH, blockNet)
	if err != nil {
		return AdviceResult{}, errors.Join(ErrCheckIsolationUnavailable, err)
	}
	filterFile, err := isoFilterMemfd(bytecode)
	if err != nil {
		return AdviceResult{}, errors.Join(ErrCheckIsolationUnavailable, err)
	}
	defer filterFile.Close()

	statusR, statusW, err := os.Pipe()
	if err != nil {
		return AdviceResult{}, errors.Join(ErrCheckIsolationUnavailable, err)
	}
	defer statusR.Close()
	defer statusW.Close()

	sealed, code, sealErr := isoSealCommand(check.Argv, check.SHA256, 5)
	if sealErr != nil {
		if errors.Is(sealErr, ErrCheckIsolationUnavailable) {
			return AdviceResult{}, sealErr
		}
		if code != "" {
			result.Code = code
			return result, nil
		}
		result.Code = "TOOL_UNAVAILABLE"
		return result, nil
	}
	defer sealed.close()

	result.SHA256 = sealed.toolSHA
	result.ExecutedArgv = append([]string{}, sealed.execArgv...)
	result.InterpreterPath = sealed.interpPath
	result.InterpreterSHA256 = sealed.interpSHA

	args := []string{
		"--unshare-user", "--unshare-pid", "--unshare-ipc", "--unshare-uts",
		"--disable-userns", "--assert-userns-disabled", "--die-with-parent", "--new-session", "--cap-drop", "ALL",
	}
	if blockNet {
		args = append(args, "--unshare-net")
	}
	args = append(args,
		"--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin", "--symlink", "usr/bin", "/sbin",
		"--symlink", "usr/lib", "/lib", "--symlink", "usr/lib", "/lib64",
		"--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
	)
	if policy.ROTree {
		args = append(args, "--ro-bind", check.Dir, check.Dir)
	} else {
		args = append(args, "--bind", check.Dir, check.Dir)
	}

	mounted := map[string]bool{check.Dir: true, "/tmp": true}
	for _, row := range check.Env {
		k, v, ok := strings.Cut(row, "=")
		if !ok || (k != "HOME" && k != "TMPDIR") || !advicePath(v) || mounted[v] {
			continue
		}
		if offPrivateDirectory(v) == nil {
			if info, statErr := os.Stat(v); statErr == nil && info.IsDir() {
				args = append(args, "--bind", v, v)
				mounted[v] = true
			}
		}
	}
	for _, ro := range policy.ExtraROPaths {
		if mounted[ro] {
			continue
		}
		if _, statErr := os.Stat(ro); statErr != nil {
			return AdviceResult{}, errors.Join(ErrCheckIsolationUnavailable, statErr)
		}
		args = append(args, "--ro-bind", ro, ro)
		mounted[ro] = true
	}
	args = append(args, "--chdir", check.Dir, "--clearenv")
	for _, row := range check.Env {
		key, value, _ := strings.Cut(row, "=")
		args = append(args, "--setenv", key, value)
	}
	args = append(args, "--seccomp", "3", "--json-status-fd", "4", "--argv0", sealed.execArgv[0], "--", sealed.execPath)
	args = append(args, sealed.execArgv[1:]...)

	deadline, stopDeadline := context.WithTimeout(parent, limits.Timeout)
	defer stopDeadline()
	ctx, cancel := context.WithCancelCause(deadline)
	defer cancel(nil)
	output := &adviceOutput{limit: limits.OutputBytes, cancel: cancel}

	extraFiles := make([]*os.File, 0, 2+len(sealed.extraFiles))
	extraFiles = append(extraFiles, filterFile, statusW)
	extraFiles = append(extraFiles, sealed.extraFiles...)

	cmd := exec.CommandContext(ctx, launcherPath, args...)
	cmd.Dir = "/"
	cmd.Env = []string{}
	cmd.ExtraFiles = extraFiles
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = adviceWaitDelay
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return adviceKillGroup(cmd.Process.Pid)
	}

	waitErr, captureErr, cleanupErr := adviceExecute(cmd, output)
	_ = statusW.Close()
	statusRaw, _ := io.ReadAll(io.LimitReader(statusR, 8192))
	sandboxStarted := false
	if len(statusRaw) > 0 {
		dec := json.NewDecoder(bytes.NewReader(statusRaw))
		var first offStatus
		if dec.Decode(&first) == nil && first.ChildPID > 1 {
			sandboxStarted = true
		}
	}
	if !sandboxStarted && parent.Err() == nil && deadline.Err() == nil && !errors.Is(context.Cause(ctx), errAdviceOutputLimit) {
		return AdviceResult{}, errors.Join(ErrCheckIsolationUnavailable, errors.New("bwrap failed before starting sandboxed check"))
	}
	if waitErr != nil {
		var exitErr *exec.ExitError
		if !errors.As(waitErr, &exitErr) && parent.Err() == nil && deadline.Err() == nil && !errors.Is(context.Cause(ctx), errAdviceOutputLimit) {
			return AdviceResult{}, errors.Join(ErrCheckIsolationUnavailable, waitErr)
		}
	}
	if recheck, err := offLauncherFile(launcherPath, launcherSHA); err != nil {
		return AdviceResult{}, errors.Join(ErrCheckIsolationUnavailable, err)
	} else {
		_ = recheck.Close()
	}

	result.Output, result.OutputBytes, result.Truncated = output.snapshot()
	result.RC = adviceExitCode(waitErr)
	switch {
	case errors.Is(context.Cause(ctx), errAdviceOutputLimit):
		result.Code = "OUTPUT_LIMIT"
	case errors.Is(deadline.Err(), context.DeadlineExceeded):
		result.Code = "CHECK_TIMEOUT"
	case parent.Err() != nil:
		result.Code = "CHECK_CANCELLED"
	default:
		result.Code = adviceProcessCode(waitErr, captureErr, cleanupErr)
	}
	if sealed.verify() != nil {
		result.Code = "TOOL_CHANGED"
	}
	if after, e := adviceDirectory(check.Dir); e != nil || !os.SameFile(directory, after) {
		result.Code = "DIRECTORY_CHANGED"
	}
	return result, nil
}

type offStreams struct {
	output         *adviceOutput
	stdout, stderr []byte
	sealed         bool
}

type offStream struct {
	streams *offStreams
	stderr  bool
}

func (s *offStream) Write(p []byte) (int, error) {
	out := s.streams.output
	out.mu.Lock()
	if s.streams.sealed {
		out.mu.Unlock()
		return 0, os.ErrClosed
	}
	out.total += int64(len(p))
	remaining := out.limit - int64(len(out.bytes))
	kept := p[:min(int64(len(p)), remaining)]
	out.bytes = append(out.bytes, kept...)
	if s.stderr {
		s.streams.stderr = append(s.streams.stderr, kept...)
	} else {
		s.streams.stdout = append(s.streams.stdout, kept...)
	}
	exceeded := out.total > out.limit
	out.truncated = out.truncated || exceeded
	out.mu.Unlock()
	if exceeded {
		out.cancel(errAdviceOutputLimit)
		return len(p), errAdviceOutputLimit
	}
	return len(p), nil
}

func (s *offStreams) seal() ([]byte, []byte) {
	s.output.mu.Lock()
	defer s.output.mu.Unlock()
	s.sealed = true
	return append([]byte{}, s.stdout...), append([]byte{}, s.stderr...)
}
