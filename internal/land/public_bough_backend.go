package land

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/prismyard/kukunochi/internal/kukutrain/journal"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/prismyard/kukunochi/internal/boughpublic"
	"github.com/prismyard/kukunochi/internal/boughscratch"
	"github.com/prismyard/kukunochi/internal/bundle"
	"github.com/prismyard/kukunochi/internal/helpers"
	"github.com/prismyard/kukunochi/internal/jj"
	"github.com/prismyard/kukunochi/internal/kukupolicy"
	"github.com/prismyard/kukunochi/internal/profile"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/refcas"
	"github.com/prismyard/kukunochi/internal/state"
)

// These are source-only process ports, never imported proof records or product
// argv. The runtime owner must verify its sealed OFF token against the complete
// request/result. Missing capabilities have no direct-execution fallback.
type PublicBoughProcessRequest struct {
	Executable, SHA256, Dir, InvocationSHA256 string
	Args, Env                                 []string
	Stdin                                     []byte
	ExtraFiles                                []*os.File
	OutputLimit                               int
}

type PublicBoughProcessResult struct {
	Stdout, Stderr []byte
	Exit           int
}

type PublicBoughProcessRunner interface {
	Run(context.Context, PublicBoughProcessRequest) (PublicBoughProcessResult, error)
	Verify(PublicBoughProcessRequest, PublicBoughProcessResult) error
}

type publicBoughDirectProcess struct {
	mu       sync.Mutex
	returned map[string]string
}

func publicBoughProcessDigest(request PublicBoughProcessRequest, result PublicBoughProcessResult) string {
	files := make([]uintptr, len(request.ExtraFiles))
	for index, file := range request.ExtraFiles {
		files[index] = file.Fd()
	}
	raw, _ := state.Encode(struct {
		Executable, SHA256, Dir, Invocation string
		Args, Env                           []string
		OutputLimit                         int
		Files                               []uintptr
		Stdin                               []byte
		Result                              PublicBoughProcessResult
	}{request.Executable, request.SHA256, request.Dir, request.InvocationSHA256, request.Args, request.Env, request.OutputLimit, files, request.Stdin, result})
	return state.Digest(raw)
}

func (p *publicBoughDirectProcess) Run(ctx context.Context, request PublicBoughProcessRequest) (PublicBoughProcessResult, error) {
	r := helpers.RunProcess(ctx, helpers.ProcessSpec{Path: request.Executable, Args: request.Args, Env: request.Env, Dir: request.Dir, Stdin: request.Stdin, ExtraFiles: request.ExtraFiles, OutputLimit: request.OutputLimit})
	result := PublicBoughProcessResult{Stdout: r.Stdout, Stderr: r.Stderr, Exit: r.Exit}
	p.mu.Lock()
	if p.returned == nil {
		p.returned = map[string]string{}
	}
	p.returned[request.InvocationSHA256] = publicBoughProcessDigest(request, result)
	p.mu.Unlock()
	return result, errors.Join(r.Err, ctx.Err())
}

func (p *publicBoughDirectProcess) Verify(request PublicBoughProcessRequest, result PublicBoughProcessResult) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	digest, exists := p.returned[request.InvocationSHA256]
	delete(p.returned, request.InvocationSHA256)
	if !exists || digest != publicBoughProcessDigest(request, result) {
		return errors.Join(ErrPublicBoughNative, errors.New("process invocation/result association differs or was already consumed"))
	}
	return nil
}

func publicBoughRunProcess(ctx context.Context, runner PublicBoughProcessRunner, request PublicBoughProcessRequest) (PublicBoughProcessResult, error) {
	if runner == nil || ctx == nil || !publicBoughPath(request.Dir) || !publicBoughPath(request.Executable) || !state.Hex(request.SHA256, 64) || request.OutputLimit < 1 || request.OutputLimit > publicBoughNativeReadBytes {
		return PublicBoughProcessResult{}, ErrPublicBoughNative
	}
	if owner, ok := runner.(interface {
		ProcessContext(context.Context, PublicBoughProcessRequest) (context.Context, error)
	}); ok {
		var err error
		ctx, err = owner.ProcessContext(ctx, request)
		if err != nil {
			return PublicBoughProcessResult{}, err
		}
	}
	if len(request.ExtraFiles) != 0 {
		if _, direct := runner.(*publicBoughDirectProcess); !direct {
			if len(request.ExtraFiles) != 1 {
				return PublicBoughProcessResult{}, ErrPublicBoughNative
			}
			if err := helpers.VerifyOffNativeFD(ctx, request.ExtraFiles[0]); err != nil {
				return PublicBoughProcessResult{}, errors.Join(ErrPublicBoughNative, err)
			}
		}
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return PublicBoughProcessResult{}, err
	}
	request.Args, request.Env, request.ExtraFiles = append([]string(nil), request.Args...), append([]string(nil), request.Env...), append([]*os.File(nil), request.ExtraFiles...)
	request.Stdin = append([]byte(nil), request.Stdin...)
	request.InvocationSHA256 = state.Digest(nonce[:])
	pin, err := publicBoughExecutableDigest(request.Executable)
	if err != nil || pin != request.SHA256 {
		return PublicBoughProcessResult{}, errors.Join(ErrPublicBoughNative, err)
	}
	passed := request
	passed.Args, passed.Env, passed.ExtraFiles = append([]string(nil), request.Args...), append([]string(nil), request.Env...), append([]*os.File(nil), request.ExtraFiles...)
	passed.Stdin = append([]byte(nil), request.Stdin...)
	result, runErr := runner.Run(ctx, passed)
	result.Stdout, result.Stderr = append([]byte(nil), result.Stdout...), append([]byte(nil), result.Stderr...)
	digest := publicBoughProcessDigest(request, result)
	verifyErr := runner.Verify(request, result)
	if digest != publicBoughProcessDigest(request, result) || !reflect.DeepEqual(passed.Args, request.Args) || !reflect.DeepEqual(passed.Env, request.Env) || !reflect.DeepEqual(passed.ExtraFiles, request.ExtraFiles) || !bytes.Equal(passed.Stdin, request.Stdin) || len(result.Stdout)+len(result.Stderr) > request.OutputLimit {
		verifyErr = errors.Join(verifyErr, ErrPublicBoughNative)
	}
	after, afterErr := publicBoughExecutableDigest(request.Executable)
	if after != pin {
		afterErr = errors.Join(afterErr, errors.New("process executable changed during invocation"))
	}
	return result, errors.Join(runErr, verifyErr, afterErr, ctx.Err())
}

// PublicBoughReadPort routes every source-owned observer read through the same
// process runner. Its private process binding cannot be constructed with fields.
type PublicBoughReadPort struct {
	reader jj.Reader
	runner PublicBoughProcessRunner
	sha    string
}

func NewPublicBoughReadPort(reader jj.Reader, runner PublicBoughProcessRunner) (*PublicBoughReadPort, error) {
	if runner == nil || !publicBoughPath(reader.Dir) {
		return nil, ErrPublicBoughNative
	}
	sha, err := publicBoughExecutableDigest(reader.Executable)
	if err != nil {
		return nil, err
	}
	reader.Env = append([]string(nil), reader.Env...)
	return &PublicBoughReadPort{reader: reader, runner: runner, sha: sha}, nil
}

func (p *PublicBoughReadPort) Query(ctx context.Context, root, operation string, args ...string) ([]byte, error) {
	if p == nil || !publicBoughPath(root) || operation != "@" && !state.Hex(operation, 128) {
		return nil, ErrPublicBoughNative
	}
	argv := append([]string{"-R", root, "--at-operation", operation, "--ignore-working-copy"}, args...)
	result, err := publicBoughRunProcess(ctx, p.runner, PublicBoughProcessRequest{Executable: p.reader.Executable, SHA256: p.sha, Dir: p.reader.Dir, Args: argv, Env: p.reader.Env, OutputLimit: publicBoughNativeReadBytes})
	if err != nil || result.Exit != 0 || len(result.Stderr) != 0 {
		return nil, errors.Join(ErrPublicBoughNative, err, &jj.QueryFailure{Stderr: result.Stderr, Exit: result.Exit}, errors.New(string(jj.BoundedDiagnostic(result.Stderr))))
	}
	return result.Stdout, nil
}

func (p *PublicBoughReadPort) CaptureOperation(ctx context.Context, root string) (string, error) {
	raw, err := p.Query(ctx, root, "@", "op", "log", "--no-graph", "-n", "1", "-T", `id ++ "\n"`)
	if err != nil || len(raw) != 129 || raw[128] != '\n' || !state.Hex(string(raw[:128]), 128) {
		return "", errors.Join(ErrPublicBoughNative, err)
	}
	return string(raw[:128]), nil
}

func (p *PublicBoughReadPort) ManifestDiffTo(ctx context.Context, root, op, from, to string, dst io.Writer) error {
	if !state.Hex(op, 128) || !state.Hex(from, 40) || !state.Hex(to, 40) || dst == nil {
		return ErrPublicBoughNative
	}
	raw, err := p.Query(ctx, root, op, "diff", "--from", "commit_id("+from+")", "--to", "commit_id("+to+")", "-T", jj.ManifestDiffTemplate)
	if err == nil {
		_, err = io.Copy(dst, bytes.NewReader(raw))
	}
	return err
}

func (p *PublicBoughReadPort) Fingerprint(ctx context.Context, root, op, candidate, path string) (jj.FileFingerprint, error) {
	if !state.Hex(op, 128) || !state.Hex(candidate, 40) || validatePath("public file fingerprint", path, nil) != nil {
		return jj.FileFingerprint{}, ErrPublicBoughNative
	}
	literal := literalFileset(path)
	listed, err := p.Query(ctx, root, op, "file", "list", "-r", "commit_id("+candidate+")", "-T", `json(path) ++ "\n"`, "--", literal)
	var selected string
	if err != nil || bytes.IndexByte(bytes.TrimRight(listed, "\n"), '\n') >= 0 || json.Unmarshal(bytes.TrimRight(listed, "\n"), &selected) != nil || selected != path {
		return jj.FileFingerprint{}, errors.Join(ErrPublicBoughNative, err)
	}
	raw, err := p.Query(ctx, root, op, "file", "show", "-r", "commit_id("+candidate+")", "--", literal)
	if err != nil {
		return jj.FileFingerprint{}, err
	}
	return jj.FileFingerprint{SHA256: state.Digest(raw), Bytes: uint64(len(raw)), ContainsNUL: bytes.IndexByte(raw, 0) >= 0}, nil
}

type publicBoughBoundQuery struct{ reader jj.Reader }

func (q publicBoughBoundQuery) Query(ctx context.Context, root, operation string, args ...string) ([]byte, error) {
	if !publicBoughPath(root) || operation != "@" && !state.Hex(operation, 128) {
		return nil, ErrPublicBoughNative
	}
	argv := append([]string{"-R", root, "--at-operation", operation, "--ignore-working-copy"}, args...)
	result := helpers.RunProcess(ctx, helpers.ProcessSpec{Path: q.reader.Executable, Args: argv, Dir: q.reader.Dir, Env: append([]string(nil), q.reader.Env...), OutputLimit: publicBoughNativeReadBytes})
	if result.Err != nil || result.Exit != 0 || len(result.Stderr) != 0 || ctx.Err() != nil {
		return nil, errors.Join(&jj.QueryFailure{Stderr: result.Stderr, Exit: result.Exit, Err: result.Err}, ctx.Err(), errors.New(string(jj.BoundedDiagnostic(result.Stderr))))
	}
	return result.Stdout, nil
}

// PublicBoughBackend is the concrete primary-only, non-projecting native port.
// The Observer's independent configuration, physical-tree and public policy
// hooks remain mandatory. This direct process binding does not provide an OFF
// sandbox or D/T2 authority; those compositions must refuse before calling it.
type PublicBoughBackend struct {
	observer    Observer
	reader      jj.Reader
	read        ReadOnly
	process     PublicBoughProcessRunner
	store       *receipt.Store
	policy      receipt.ValidationPolicy
	attachments *PublicBoughAttachments
	history     *PublicBoughHistory
	executable  string
	mu          sync.Mutex
	prepared    *Prepared
	nativeSHA   string
	sawAbsent   bool
	attempted   bool
	checkTree   *bundle.PortableTree
	checks      map[string]LocalCheckResult
	scratch     []string
}

func NewPublicBoughBackend(ctx context.Context, observer Observer, store *receipt.Store, policy receipt.ValidationPolicy, attachments *PublicBoughAttachments) (*PublicBoughBackend, error) {
	if ctx == nil || store == nil || attachments == nil || policy.ReceiptRoot != store.Root() || policy.RepositoryRoot != observer.Repository || !publicBoughPath(observer.InvokingRoot) || observer.Hooks.VerifyJJ == nil || observer.Hooks.RecheckConfig == nil || observer.Hooks.PublicCallerClean == nil || observer.Hooks.PublicWorkspaceInputs == nil || observer.Hooks.DefaultClean == nil || observer.Hooks.ConfiguredTrunk == nil || observer.Hooks.NoNetworkTracking == nil || observer.Hooks.TreeID == nil || !observer.SkipHistoricalMain && observer.Hooks.HistoricalMainMarker == nil {
		return nil, errors.Join(ErrPublicBoughNative, errors.New("concrete public observation, receipt custody and independent policy owners required"))
	}
	reader, ok := observer.Reader.(jj.Reader)
	var readPort *PublicBoughReadPort
	if port, portOK := observer.Reader.(*PublicBoughReadPort); portOK && port != nil {
		reader, ok, readPort = port.reader, true, port
	}
	if !ok {
		if pointer, pointerOK := observer.Reader.(*jj.Reader); pointerOK && pointer != nil {
			reader, ok = *pointer, true
		}
	}
	if !ok || reader.Executable == "" || !reflect.DeepEqual(reader.Env, observer.Env) {
		return nil, errors.Join(ErrPublicBoughNative, errors.New("concrete retained Jujutsu process binding required"))
	}
	if err := observer.Hooks.VerifyJJ(ctx); err != nil {
		return nil, err
	}
	primary, alias, err := policy.PrimaryBinding()
	observedPrimary, observedAlias, observerErr := (receipt.ValidationPolicy{PrimaryReference: observer.PrimaryReference, PrimaryAliasConfig: observer.PrimaryAliasConfig}).PrimaryBinding()
	if err != nil || observerErr != nil || primary != observedPrimary || alias != observedAlias {
		return nil, errors.Join(ErrPublicBoughNative, err, observerErr)
	}
	pin, err := publicBoughExecutableDigest(reader.Executable)
	if err != nil {
		return nil, err
	}
	history, err := NewPublicBoughHistory(reader, observer.Repository, observer.InvokingRoot, policy)
	if err != nil {
		return nil, err
	}
	history.skipMain = observer.SkipHistoricalMain
	process := PublicBoughProcessRunner(&publicBoughDirectProcess{})
	if readPort != nil {
		process = readPort.runner
		history.query = readPort
	}
	return &PublicBoughBackend{observer: observer, reader: reader, read: observer.Reader, process: process, store: store, policy: policy, attachments: attachments, history: history, executable: pin}, nil
}

type publicBoughExecutableKey struct {
	path      string
	dev, ino  uint64
	mode      os.FileMode
	size      int64
	mtimeSec  int64
	mtimeNsec int64
	uid       uint32
	nlink     uint64
	ctime     int64
}

var publicBoughExecutableCache struct {
	mu      sync.Mutex
	entries map[publicBoughExecutableKey]string
}

func publicBoughExecutableCacheKey(path string, info os.FileInfo) (publicBoughExecutableKey, bool) {
	if info.Size() < 1<<20 {
		return publicBoughExecutableKey{}, false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return publicBoughExecutableKey{}, false
	}
	ctime := publicBoughCTime(info)
	if ctime < 0 {
		return publicBoughExecutableKey{}, false
	}

	writableBySelf := info.Mode().Perm()&0222 != 0 && stat.Uid == uint32(os.Geteuid())
	if writableBySelf && time.Since(time.Unix(0, ctime)) < 2*time.Second {
		return publicBoughExecutableKey{}, false
	}
	return publicBoughExecutableKey{
		path:      path,
		dev:       uint64(stat.Dev),
		ino:       stat.Ino,
		mode:      info.Mode(),
		size:      info.Size(),
		mtimeSec:  info.ModTime().Unix(),
		mtimeNsec: int64(info.ModTime().Nanosecond()),
		uid:       stat.Uid,
		nlink:     uint64(stat.Nlink),
		ctime:     ctime,
	}, true
}

func publicBoughExecutableDigest(path string) (result string, err error) {
	if !publicBoughPath(path) {
		return "", ErrPublicBoughNative
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	before, err := file.Stat()
	if err != nil || !before.Mode().IsRegular() || before.Mode().Perm()&0111 == 0 || before.Size() > 128<<20 {
		return "", errors.Join(ErrPublicBoughNative, err)
	}
	key, cacheable := publicBoughExecutableCacheKey(path, before)
	if cacheable {
		named, namedErr := os.Lstat(path)
		if namedErr == nil && os.SameFile(before, named) && publicBoughStableInfo(before, named) {
			publicBoughExecutableCache.mu.Lock()
			cached, ok := publicBoughExecutableCache.entries[key]
			publicBoughExecutableCache.mu.Unlock()
			if ok {
				return cached, nil
			}
		}
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, io.LimitReader(file, (128<<20)+1)); err != nil {
		return "", err
	}
	after, err := file.Stat()
	named, namedErr := os.Lstat(path)
	if err != nil || namedErr != nil || !os.SameFile(before, named) || !publicBoughStableInfo(before, after) {
		return "", errors.Join(ErrPublicBoughNative, err, namedErr)
	}
	digest := hex.EncodeToString(hash.Sum(nil))
	if cacheable {
		publicBoughExecutableCache.mu.Lock()
		if publicBoughExecutableCache.entries == nil {
			publicBoughExecutableCache.entries = make(map[publicBoughExecutableKey]string)
		} else if len(publicBoughExecutableCache.entries) >= 64 {
			clear(publicBoughExecutableCache.entries)
		}
		publicBoughExecutableCache.entries[key] = digest
		publicBoughExecutableCache.mu.Unlock()
	}
	return digest, nil
}

func (b *PublicBoughBackend) verify(ctx context.Context) error {
	if b == nil || ctx == nil {
		return ErrPublicBoughNative
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := b.observer.Hooks.VerifyJJ(ctx); err != nil {
		return err
	}
	pin, err := publicBoughExecutableDigest(b.reader.Executable)
	if err != nil || pin != b.executable {
		return errors.Join(ErrPublicBoughNative, errors.New("native executable binding changed"), err)
	}
	return nil
}

func (b *PublicBoughBackend) operation(ctx context.Context) (string, error) {
	if err := b.verify(ctx); err != nil {
		return "", err
	}
	raw, err := b.history.query.Query(ctx, b.observer.Repository, "@", "op", "log", "--no-graph", "-n", "1", "-T", `id ++ "\n"`)
	if err != nil || len(raw) != 129 || raw[128] != '\n' || !state.Hex(string(raw[:128]), 128) {
		return "", errors.Join(ErrPublicBoughNative, err)
	}
	return string(raw[:128]), nil
}

func (b *PublicBoughBackend) bind(p Prepared) error {
	if _, err := nativePreparedDigest(p); err != nil || p.Observation.Repository != b.observer.Repository || p.Observation.InvokingRoot != b.observer.InvokingRoot {
		return errors.Join(ErrPublicBoughNative, err)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.prepared != nil {
		left, _ := nativePreparedDigest(*b.prepared)
		right, _ := nativePreparedDigest(p)
		if left != right {
			return errors.Join(ErrPublicBoughNative, errors.New("backend cannot change its original observed preparation"))
		}
	} else {
		copy := clonePrepared(p)
		b.prepared = &copy
		b.history.caller = p.Observation.CallerRoot
	}
	return nil
}

func (b *PublicBoughBackend) historyCopy() *PublicBoughHistory {
	b.mu.Lock()
	defer b.mu.Unlock()
	history := *b.history
	return &history
}

func (b *PublicBoughBackend) Fresh(ctx context.Context, p Prepared) (TransactionSnapshot, error) {
	if err := b.bind(p); err != nil {
		return TransactionSnapshot{}, err
	}
	op, err := b.operation(ctx)
	if err != nil {
		return TransactionSnapshot{}, err
	}
	if err := b.observer.Hooks.RecheckConfig(ctx, op, "public native fresh"); err != nil {
		return TransactionSnapshot{}, err
	}
	snapshot, err := b.historyCopy().snapshotAt(ctx, op, p.Request.Candidate)
	return snapshot, errors.Join(err, b.verify(ctx))
}

func (b *PublicBoughBackend) TerminalSnapshot(ctx context.Context, p Prepared) (TransactionSnapshot, error) {
	op, err := b.operation(ctx)
	if err != nil {
		return TransactionSnapshot{}, err
	}

	history := b.historyCopy()
	history.caller = p.Observation.CallerRoot
	value, err := history.snapshotAt(ctx, op, p.Request.Candidate)
	return value, errors.Join(err, b.verify(ctx))
}

func (b *PublicBoughBackend) Recheck(ctx context.Context, stage string) error {
	b.mu.Lock()
	if b.prepared == nil {
		b.mu.Unlock()
		return ErrPublicBoughNative
	}
	p := clonePrepared(*b.prepared)
	b.mu.Unlock()
	op, err := b.operation(ctx)
	if err != nil {
		return err
	}
	if err := b.observer.Hooks.RecheckConfig(ctx, op, stage); err != nil {
		return err
	}
	history := b.historyCopy()
	graph, err := history.interval(ctx, p.Observation.Operation, op)
	if err != nil {
		return err
	}
	base, err := history.snapshotAt(ctx, p.Observation.Operation, p.Request.Candidate)
	if err != nil {
		return err
	}
	for id := range graph {
		view, err := history.snapshotAt(ctx, id, p.Request.Candidate)
		if err != nil || !publicBoughEqualView(base, view) {
			return errors.Join(ErrPublicBoughNative, errors.New("governed native view changed before effect, including ABA"), err)
		}
	}
	return b.verify(ctx)
}

func (b *PublicBoughBackend) CompareDefault(ctx context.Context, commit string) error {
	op, err := b.operation(ctx)
	if err != nil {
		return err
	}
	return b.observer.Hooks.DefaultClean(ctx, op, commit)
}

func (b *PublicBoughBackend) Check(ctx context.Context, command string) (outcome CheckResult, resultErr error) {
	b.mu.Lock()
	checked, exists := b.checks[command]
	if b.prepared == nil || !contains(b.prepared.Request.Checks, command) || !exists || b.checkTree == nil {
		b.mu.Unlock()
		return CheckResult{}, errors.Join(ErrPublicBoughNative, errors.New("exact portable candidate and typed committed-check plan required"))
	}
	candidate := b.checkTree
	b.mu.Unlock()
	if err := b.verify(ctx); err != nil {
		return CheckResult{}, err
	}
	toolArgv, _, err := kukupolicy.CheckCommand(checked.Argv, nil)
	if err != nil || len(checked.ExecutedArgv) < len(toolArgv) || !reflect.DeepEqual(checked.ExecutedArgv[len(checked.ExecutedArgv)-len(toolArgv):], toolArgv) {
		return CheckResult{}, errors.Join(ErrPublicBoughNative, err)
	}
	toolSHA, err := publicBoughExecutableDigest(toolArgv[0])
	if err != nil || toolSHA != checked.SHA256 {
		return CheckResult{}, errors.Join(ErrPublicBoughNative, errors.New("committed check tool changed"), err)
	}
	if checked.InterpreterPath != "" {
		interpreterSHA, err := publicBoughExecutableDigest(checked.InterpreterPath)
		if err != nil || interpreterSHA != checked.InterpreterSHA256 || checked.ExecutedArgv[0] != checked.InterpreterPath || len(checked.ExecutedArgv)-len(toolArgv) < 1 || len(checked.ExecutedArgv)-len(toolArgv) > 2 {
			return CheckResult{}, errors.Join(ErrPublicBoughNative, errors.New("committed check interpreter changed"), err)
		}
	} else if !reflect.DeepEqual(checked.ExecutedArgv, toolArgv) {
		return CheckResult{}, ErrPublicBoughNative
	}
	owner, err := boughscratch.Open("/tmp", "kuku-public-native-check-")
	if err != nil {
		return CheckResult{}, err
	}
	defer func() { resultErr = errors.Join(resultErr, owner.Close()) }()
	world := owner.Path()
	b.mu.Lock()
	b.scratch = append(b.scratch, world)
	b.mu.Unlock()
	tree := filepath.Join(world, "tree")
	if err := candidate.StageTracked(ctx, tree, func(name string, info os.FileInfo) error {
		return owner.Created(filepath.Join("tree", name), info)
	}); err != nil {
		return CheckResult{}, err
	}
	home, tmp := filepath.Join(world, "home"), filepath.Join(world, "tmp")
	for _, directory := range []string{home, tmp} {
		if err := os.Mkdir(directory, 0700); err != nil {
			return CheckResult{}, err
		}
		if err := owner.Record(world, filepath.Base(directory), nil); err != nil {
			return CheckResult{}, err
		}
	}
	environment := append([]string(nil), checked.Env...)
	oldWorld := filepath.Dir(checked.Dir)
	haveHome, haveTmp := false, false
	for index, entry := range environment {
		key, value, _ := strings.Cut(entry, "=")
		switch key {
		case "HOME":
			if value != filepath.Join(oldWorld, "home") {
				return CheckResult{}, ErrPublicBoughNative
			}
			environment[index], haveHome = "HOME="+home, true
		case "TMPDIR":
			if value != filepath.Join(oldWorld, "tmp") {
				return CheckResult{}, ErrPublicBoughNative
			}
			environment[index], haveTmp = "TMPDIR="+tmp, true
		}
	}
	if !haveHome || !haveTmp {
		return CheckResult{}, errors.Join(ErrPublicBoughNative, errors.New("private committed-check HOME/TMPDIR binding required"))
	}
	launchSHA := checked.SHA256
	if checked.InterpreterPath != "" {
		launchSHA = checked.InterpreterSHA256
	}
	result, processErr := publicBoughRunProcess(ctx, b.process, PublicBoughProcessRequest{Executable: checked.ExecutedArgv[0], SHA256: launchSHA, Args: append([]string(nil), checked.ExecutedArgv[1:]...), Dir: tree, Env: environment, OutputLimit: publicBoughNativeReadBytes})
	if p, ok := b.process.(interface{ OwnsContainedCheckOutputs() bool }); processErr == nil && ok && p.OwnsContainedCheckOutputs() {
		processErr = owner.CheckedOutputs()
	}
	output := append(append([]byte(nil), result.Stdout...), result.Stderr...)
	toolAfter, toolErr := publicBoughExecutableDigest(toolArgv[0])
	if toolAfter != toolSHA {
		toolErr = errors.Join(toolErr, errors.New("committed check mutated its executable"))
	}
	if checked.InterpreterPath != "" {
		sha, err := publicBoughExecutableDigest(checked.InterpreterPath)
		if err != nil || sha != checked.InterpreterSHA256 {
			toolErr = errors.Join(toolErr, err, errors.New("committed check mutated its interpreter"))
		}
	}
	return CheckResult{Exit: result.Exit, Output: output}, errors.Join(processErr, ctx.Err(), toolErr, candidate.VerifyTracked(ctx, tree), b.verify(ctx))
}

func (b *PublicBoughBackend) CallerClean(ctx context.Context, p Prepared) error {
	if err := b.bind(p); err != nil {
		return err
	}
	return b.observer.Hooks.PublicCallerClean(ctx, p.Observation)
}

func (b *PublicBoughBackend) VerifyCandidate(ctx context.Context, p Prepared) error {
	op, err := b.operation(ctx)
	if err != nil {
		return err
	}
	for _, row := range p.SHA256Rows {
		actual, err := b.read.Fingerprint(ctx, b.observer.Repository, op, p.Request.Candidate, row.Path)
		if err != nil || actual.SHA256 != row.SHA256 {
			return errors.Join(ErrPublicBoughNative, errors.New("candidate file bytes differ"), err)
		}
	}
	digest, err := VerifyReviewedDigests(ctx, b.read, b.observer.Repository, op, p)
	if err != nil || digest != p.ReviewedDigestsSHA256 {
		return errors.Join(ErrPublicBoughNative, err)
	}
	return b.verify(ctx)
}

func (*PublicBoughBackend) MoveTrunk(context.Context, string, string) error {
	return errors.Join(ErrPublicBoughNative, errors.New("public backend exposes only the retained request-tagged non-projecting effect"))
}
func (*PublicBoughBackend) ProjectDefault(context.Context, string, string) error {
	return errors.Join(ErrPublicBoughNative, errors.New("public backend never projects a workspace"))
}

func (b *PublicBoughBackend) CommitFacts(ctx context.Context, id string) (TransactionCommit, error) {
	op, err := b.operation(ctx)
	if err != nil {
		return TransactionCommit{}, err
	}
	workspace, err := b.history.workspace(ctx, op, id, nil, false)
	if err != nil {
		return TransactionCommit{}, err
	}
	tree, err := b.observer.Hooks.TreeID(ctx, op, id)
	return TransactionCommit{Parents: workspace.Parents, Tree: tree, Clean: workspace.Conflict == "clean"}, err
}

func (b *PublicBoughBackend) IntegratedCommits(ctx context.Context, base, candidate string) ([]IntegratedCommit, error) {
	if !state.Hex(base, 40) || !state.Hex(candidate, 40) {
		return nil, ErrPublicBoughNative
	}
	op, err := b.operation(ctx)
	if err != nil {
		return nil, err
	}
	raw, err := b.history.query.Query(ctx, b.observer.Repository, op, "log", "--no-graph", "-r", "commit_id("+base+")..commit_id("+candidate+")", "-T", `"{\"commit_id\":" ++ json(commit_id) ++ ",\"description\":" ++ json(description.first_line()) ++ "}\n"`)
	if err != nil {
		return nil, err
	}
	rows, err := publicBoughRows[IntegratedCommit](raw, 100000)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, row := range rows {
		if !state.Hex(row.CommitID, 40) || seen[row.CommitID] || strings.ContainsAny(row.Description, "\x00\r\n") {
			return nil, ErrPublicBoughNative
		}
		seen[row.CommitID] = true
	}
	return rows, nil
}

func (b *PublicBoughBackend) AdmitNonProjecting(ctx context.Context, p Prepared, n NonProjectingRequest) error {
	if err := b.bind(p); err != nil {
		return err
	}
	if err := b.store.Recheck(); err != nil {
		return err
	}
	held, err := b.store.HeldLease()
	if err != nil {
		return err
	}
	if err = journal.CheckClear(held, b.store.Root()); err != nil {
		return err
	}

	snapshot, fault := boughpublic.ReadSnapshot(ctx, b.attachments.roots, b.attachments.duties)
	if fault != nil {
		return fault
	}
	var live boughpublic.Live
	for _, row := range snapshot.Generations() {
		if row.Event.IntentSHA256 == n.request.PublicIntentSHA256 {
			if live.Key.BoughID != "" {
				return ErrPublicBoughNative
			}
			live = row
		}
	}
	if live.Key.BoughID == "" {
		return errors.Join(ErrPublicBoughNative, errors.New("original native operation is not current"))
	}
	_, origin, fault := boughpublic.ReadRetainedOperation(ctx, b.attachments.roots, snapshot, live.Key, n.request.PublicIntentSHA256)
	if fault != nil || origin.Phase != "primary_initiated" || live.Intent.Kind != "fold" || !reflect.DeepEqual(p.Request.Admits, []string{live.Intent.ExpectedBough}) || !reflect.DeepEqual(p.Observation.CandidateParents, []string{live.Intent.ExpectedMain, live.Intent.ExpectedBough}) {
		return errors.Join(ErrPublicBoughNative, errors.New("original primary phase is not initiated"), fault)
	}
	raw, err := b.attachments.NativeRequest(ctx, live.Key, n.request.PublicIntentSHA256, "primary")
	preparedDigest, digestErr := nativePreparedDigest(p)
	if err != nil || digestErr != nil || !bytes.Equal(raw, n.Bytes()) || n.request.PreparedSHA256 != preparedDigest || n.request.Repository != b.observer.Repository || n.request.Primary != live.Formation.Primary || n.request.Expected != p.Request.ExpectedTrunk || n.request.Candidate != p.Request.Candidate || n.request.Tree != p.Observation.CandidateTree || !reflect.DeepEqual(p.Request.Scopes, live.Formation.Scope) {
		return errors.Join(ErrPublicBoughNative, errors.New("durable original phase attachment differs from exact native preparation"), err, digestErr)
	}
	intentRaw, readErr := b.store.ReadRecord(n.TransactionID() + ".intent.json")
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return readErr
	}
	if readErr == nil {
		binding, id, _, err := receipt.DecodeNonProjectingIntent(intentRaw, b.policy)
		if err != nil || id != n.TransactionID() || binding.NativeRequest != string(n.Bytes()) {
			return errors.Join(ErrPublicBoughNative, err)
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.nativeSHA != "" && b.nativeSHA != n.SHA256() {
		return ErrPublicBoughNative
	}
	b.nativeSHA = n.SHA256()
	b.history.boughName, b.history.boughHead = live.Formation.Bookmark, live.Intent.ExpectedBough
	if errors.Is(readErr, os.ErrNotExist) {
		b.sawAbsent = true
	}
	return b.verify(ctx)
}

func (b *PublicBoughBackend) MoveNonProjecting(ctx context.Context, n NonProjectingRequest) error {
	b.mu.Lock()
	if !b.sawAbsent || b.attempted || b.prepared == nil || b.nativeSHA != n.SHA256() {
		b.mu.Unlock()
		return errors.Join(ErrPublicBoughNative, errors.New("native effect is not this newly admitted original invocation; replay forbidden"))
	}
	p := clonePrepared(*b.prepared)
	b.mu.Unlock()
	if err := b.AdmitNonProjecting(ctx, p, n); err != nil {
		return err
	}
	if err := b.Recheck(ctx, "before request-tagged non-projecting effect"); err != nil {
		return err
	}
	intent, err := b.store.ReadRecord(n.TransactionID() + ".intent.json")
	if err != nil {
		return err
	}
	binding, id, qualified, err := receipt.DecodeNonProjectingIntent(intent, b.policy)
	if err != nil || id != n.TransactionID() || binding.NativeRequest != string(n.Bytes()) {
		return errors.Join(ErrPublicBoughNative, err)
	}
	if _, err := b.store.ReadRecord(n.TransactionID() + ".terminal.json"); !errors.Is(err, os.ErrNotExist) {
		return errors.Join(ErrPublicBoughNative, errors.New("native terminal already present or uncertain"), err)
	}
	op, err := b.operation(ctx)
	if err != nil {
		return err
	}
	steps, err := b.historyCopy().Read(ctx, n, qualified, op)
	if err != nil || receipt.ValidateNonProjectingChronology(binding, qualified, op, steps, false) != nil {
		return errors.Join(ErrPublicBoughNative, err)
	}
	lease, err := b.store.HeldFile()
	if err != nil {
		return err
	}
	primary, _, err := b.policy.PrimaryBinding()
	ref, refErr := profile.ProtectedReference(primary)
	if err != nil || refErr != nil || ref.Value() != n.request.Primary {
		return errors.Join(ErrPublicBoughNative, err, refErr)
	}
	b.mu.Lock()
	if b.attempted {
		b.mu.Unlock()
		return ErrPublicBoughNative
	}
	b.attempted = true
	b.mu.Unlock()
	args := []string{"-R", b.observer.Repository, "--ignore-working-copy", "--config", `revset-aliases."immutable_heads()"="none()"`, "--config", "operation.username=kuku-native-" + n.SHA256(), "--config", "operation.hostname=kuku-native", "bookmark", "move", ref.Value(), "--from", "commit_id(" + n.request.Expected + ")", "--to", "commit_id(" + n.request.Candidate + ")"}
	result, err := publicBoughRunProcess(ctx, b.process, PublicBoughProcessRequest{Executable: b.reader.Executable, SHA256: b.executable, Env: b.reader.Env, Dir: b.reader.Dir, Args: args, ExtraFiles: []*os.File{lease}, OutputLimit: publicBoughNativeReadBytes})
	if err != nil || result.Exit != 0 {
		err = errors.Join(err, &refcas.Failure{Result: refcas.Result{Stdout: result.Stdout, Stderr: result.Stderr}, Exit: result.Exit, Err: err})
	} else {
		b.confirmContainedExit(lease)
	}

	return errors.Join(err, b.verify(ctx), b.store.Recheck())
}

func (b *PublicBoughBackend) confirmContainedExit(file *os.File) {
	if b == nil || b.store == nil || file == nil {
		return
	}
	if _, direct := b.process.(*publicBoughDirectProcess); !direct {
		b.store.ConfirmContainedChildExit(file)
	}
}

func (b *PublicBoughBackend) NonProjectingHistory(ctx context.Context, n NonProjectingRequest, from, to string) ([]receipt.GenerationStep, error) {
	if err := b.verify(ctx); err != nil {
		return nil, err
	}
	live, err := b.attachments.original(ctx, n.request.PublicIntentSHA256)
	if err != nil || live.Intent.Kind != "fold" || live.Intent.Candidate != n.request.Candidate || live.Intent.ExpectedMain != n.request.Expected || live.Intent.CheckedTree != n.request.Tree {
		return nil, errors.Join(ErrPublicBoughNative, err)
	}
	publicRaw, err := b.attachments.NativeRequest(ctx, live.Key, n.request.PublicIntentSHA256, "primary")
	if err != nil || !bytes.Equal(publicRaw, n.Bytes()) {
		return nil, errors.Join(ErrPublicBoughNative, errors.New("retained public/native request payloads differ"), err)
	}
	intent, err := b.store.ReadRecord(n.TransactionID() + ".intent.json")
	if err != nil {
		return nil, err
	}
	binding, id, qualified, err := receipt.DecodeNonProjectingIntent(intent, b.policy)
	if err != nil || id != n.TransactionID() || binding.NativeRequest != string(n.Bytes()) || qualified != from {
		return nil, errors.Join(ErrPublicBoughNative, errors.New("native history is not the exact original retained interval"), err)
	}
	history := b.historyCopy()
	history.caller = binding.CallerRoot
	history.boughName, history.boughHead = live.Formation.Bookmark, live.Intent.ExpectedBough
	steps, err := history.Read(ctx, n, from, to)
	return steps, errors.Join(err, b.verify(ctx))
}

// PrepareFold composes the typed checked fold into the existing native
// observer. It imports no objects, publishes nothing, and fixes no replacement
// identity after interruption. The normal object materializer is an owner join.
func (b *PublicBoughBackend) PrepareFold(ctx context.Context, fold *PreparedFold) (Prepared, NonProjectingRequest, []byte, error) {
	if fold == nil || fold.candidate == nil || fold.intent.Kind != "fold" {
		return Prepared{}, NonProjectingRequest{}, nil, ErrPublicBoughNative
	}
	snapshot, fault := boughpublic.ReadSnapshot(ctx, b.attachments.roots, b.attachments.duties)
	if fault != nil {
		return Prepared{}, NonProjectingRequest{}, nil, fault
	}
	live, _, fault := boughpublic.ReadRetainedOperation(ctx, b.attachments.roots, snapshot, fold.intent.Bough, fold.record.SHA256)
	if fault != nil || live.Intent != fold.intent {
		return Prepared{}, NonProjectingRequest{}, nil, errors.Join(ErrPublicBoughNative, fault)
	}
	b.mu.Lock()
	b.history.boughName, b.history.boughHead = live.Formation.Bookmark, live.Intent.ExpectedBough
	b.mu.Unlock()
	r := fold.ExplicitMergeRequest()
	r.Actor, r.Scopes = "public-bough", append([]string(nil), live.Formation.Scope...)
	op, err := b.operation(ctx)
	if err != nil {
		return Prepared{}, NonProjectingRequest{}, nil, err
	}
	defaultID, err := b.history.reference(ctx, op, "default@-")
	if err != nil || !state.Hex(defaultID, 40) {
		return Prepared{}, NonProjectingRequest{}, nil, errors.Join(ErrPublicBoughNative, err)
	}
	r.ExpectedDefault = defaultID
	for _, spec := range fold.specs {
		words := make([]string, len(spec.Argv))
		for index, arg := range spec.Argv {
			words[index] = "'" + strings.ReplaceAll(arg, "'", "'\\''") + "'"
		}
		r.Checks = append(r.Checks, strings.Join(words, " "))
	}
	if err := receipt.ValidateLocalChecks(fold.specs, fold.results); err != nil {
		return Prepared{}, NonProjectingRequest{}, nil, err
	}
	var stream diffStream
	if err := b.read.ManifestDiffTo(ctx, b.observer.Repository, op, r.ExpectedTrunk, r.Candidate, &stream); err != nil {
		return Prepared{}, NonProjectingRequest{}, nil, err
	}
	if len(stream.line) != 0 {
		stream.accept()
	}
	if stream.err != nil {
		return Prepared{}, NonProjectingRequest{}, nil, stream.err
	}
	for _, change := range stream.rows {
		path, err := rowPath("public fold", change.Path)
		if err != nil {
			return Prepared{}, NonProjectingRequest{}, nil, err
		}
		if change.Status == "removed" {
			r.Deletes = append(r.Deletes, path)
		} else if change.TargetType == "file" {
			actual, err := b.read.Fingerprint(ctx, b.observer.Repository, op, r.Candidate, path)
			if err != nil {
				return Prepared{}, NonProjectingRequest{}, nil, err
			}
			r.SHA256Rows = append(r.SHA256Rows, HashRow{Path: path, SHA256: actual.SHA256})
		}
	}
	sort.Slice(r.SHA256Rows, func(i, j int) bool { return r.SHA256Rows[i].Path < r.SHA256Rows[j].Path })
	r.SHA256Count = len(r.SHA256Rows)
	custody, err := foldCustodyFor(fold, b.observer.Repository)
	if err != nil {
		return Prepared{}, NonProjectingRequest{}, nil, err
	}
	observed, err := b.observer.observeFold(ctx, r, custody)
	if err != nil {
		return Prepared{}, NonProjectingRequest{}, nil, err
	}
	t := Transaction{Mode: PreserveWorkspacesMode, Store: b.store, Policy: b.policy, Backend: b}
	native, err := t.PrepareNonProjecting(observed.Prepared, NativeCorrelation{PublicIntentSHA256: fold.record.SHA256, Phase: "primary"})
	if err != nil {
		return Prepared{}, NonProjectingRequest{}, nil, err
	}
	var qualification []byte
	if fold.omissionsStatus == receipt.PortableOmissionsRecorded {
		type foldQualificationCandidate struct {
			Commit         string
			Tree           string
			ManifestSHA256 string
		}
		type foldQualificationProof struct {
			Candidate          foldQualificationCandidate
			ProfileSHA256      string
			CheckProfileSHA256 string
			Specs              []LocalCheckSpec
			Results            []LocalCheckResult
			OmissionsStatus    string              `json:",omitempty"`
			ChecksOmitted      []LocalCheckOmitted `json:",omitempty"`
		}
		qualification, err = state.Encode(foldQualificationProof{
			Candidate: foldQualificationCandidate{
				Commit:         fold.candidate.Commit(),
				Tree:           fold.candidate.Tree(),
				ManifestSHA256: fold.candidate.Digest(),
			},
			ProfileSHA256:      fold.intent.ProfileSHA256,
			CheckProfileSHA256: fold.checkPolicySHA256,
			Specs:              fold.specs,
			Results:            fold.results,
			OmissionsStatus:    fold.omissionsStatus,
			ChecksOmitted:      fold.checksOmitted,
		})
	} else {
		qualification, err = state.Encode(fold.results)
	}
	if err == nil {
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.checkTree != nil && b.checkTree.Digest() != fold.candidate.Digest() {
			return Prepared{}, NonProjectingRequest{}, nil, ErrPublicBoughNative
		}
		b.checkTree = fold.candidate
		b.checks = map[string]LocalCheckResult{}
		_, results := cloneFoldChecks(fold.specs, fold.results)
		for index, command := range r.Checks {
			if _, exists := b.checks[command]; exists {
				return Prepared{}, NonProjectingRequest{}, nil, errors.Join(ErrPublicBoughNative, errors.New("native check commands are not unique"))
			}
			b.checks[command] = results[index]
		}
	}
	return observed.Prepared, native, qualification, err
}

// foldCustodyFor builds the typed carrier-free custody from the source-owned
// prepared fold alone: its exact intent, original record, content and ordered
// parents. Nothing persisted or caller-supplied can stand in for it.
func foldCustodyFor(fold *PreparedFold, repository string) (*foldCustody, error) {
	if fold == nil || fold.candidate == nil || fold.intent.Kind != "fold" || fold.candidate.Commit() != fold.intent.Candidate || fold.candidate.Tree() != fold.intent.CheckedTree {
		return nil, errors.Join(ErrPublicBoughNative, errors.New("prepared fold content differs from its intent"))
	}
	custody := &foldCustody{Intent: fold.intent, Record: fold.record, Repository: repository, Candidate: fold.intent.Candidate, Tree: fold.intent.CheckedTree, ManifestSHA256: fold.candidate.Digest(), Parents: [2]string{fold.intent.ExpectedMain, fold.intent.ExpectedBough}, ProfileSHA256: fold.intent.ProfileSHA256, Correlation: fold.record.SHA256}
	if !custody.complete() {
		return nil, errors.Join(ErrPublicBoughNative, errors.New("incomplete typed fold custody"))
	}
	return custody, nil
}

// CheckScratch reports attempted check locations for diagnosis, not deletion
// authority. Normally Check has already removed them.
func (b *PublicBoughBackend) CheckScratch() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.scratch...)
}

var _ TransactionBackend = (*PublicBoughBackend)(nil)
var _ NonProjectingBackend = (*PublicBoughBackend)(nil)
