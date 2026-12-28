package checkuser

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/prismyard/kukunochi/internal/bundle"
	"github.com/prismyard/kukunochi/internal/kukupolicy"
	"github.com/prismyard/kukunochi/internal/qualification"
	"github.com/prismyard/kukunochi/internal/state"
)

const (
	TransportSchema     = "kuku.check-user-transport.v1"
	PublicRequestSchema = "kuku.check-user-public-request.v1"
	WorkerProfileSchema = "kuku.check-user-worker-profile.v1"

	// MaxMetaBytes, MaxRequestBytes, MaxManifestBytes, MaxArchiveBytes, and
	// MaxResponseBytes bound all reads on the Unix-socket wire protocol.
	MaxMetaBytes     = 1 << 20
	MaxRequestBytes  = 4 << 20
	MaxManifestBytes = 4 << 20
	MaxArchiveBytes  = 128 << 20
	MaxResponseBytes = 16 << 20
)

var (
	wireMagic       = []byte{'K', 'U', 'K', 'U', 'C', 'U', '0', '1'}
	workerCredMagic = []byte{'K', 'U', 'K', 'U', 'I', 'D', '0', '1'}
)

// EnvelopeMeta carries bounded JSON metadata ahead of the raw runner request,
// canonical bundle manifest, and immutable bundle archive payloads.
type EnvelopeMeta struct {
	Schema             string   `json:"schema"`
	RequestSHA256      string   `json:"request_sha256"`
	CheckIDs           []string `json:"check_ids"`
	SetuidRequested    bool     `json:"setuid_requested,omitempty"`
	RunnerRequestBytes int      `json:"runner_request_bytes"`
	ManifestBytes      int      `json:"manifest_bytes"`
	ArchiveBytes       int      `json:"archive_bytes"`
}

// Envelope is one self-contained check execution request streamed over the
// dedicated check user's Unix socket so caller and check user share zero
// writable directories.
type Envelope struct {
	RequestSHA256   string
	CheckIDs        []string
	SetuidRequested bool
	RunnerRequest   []byte
	Manifest        []byte
	Archive         []byte
}

// Response is the bounded worker verdict returned over the same Unix socket.
type Response struct {
	Schema    string `json:"schema"`
	OK        bool   `json:"ok"`
	Code      string `json:"code,omitempty"`
	Error     string `json:"error,omitempty"`
	ResultRaw []byte `json:"result_raw,omitempty"`
}

// PeerCred holds kernel-reported peer process credentials for a Unix socket.
type PeerCred struct {
	PID int
	UID int
	GID int
}

// VerifyPeerCred checks that the connected socket peer (authenticated via
// kernel SCM_CREDENTIALS) is the exact dedicated unprivileged account and
// distinct from callerUID.
func VerifyPeerCred(cred PeerCred, expectedUID, expectedGID, callerUID int) error {
	if expectedUID <= 0 || expectedGID <= 0 {
		return errors.New("peer credential check requires non-root expected UID and GID")
	}
	if cred.UID <= 0 || cred.GID <= 0 {
		return fmt.Errorf("socket peer runs as privileged or invalid identity %d:%d", cred.UID, cred.GID)
	}
	if cred.UID != expectedUID || cred.GID != expectedGID {
		return fmt.Errorf("socket peer identity %d:%d does not match expected check user %d:%d", cred.UID, cred.GID, expectedUID, expectedGID)
	}
	if callerUID > 0 && cred.UID == callerUID {
		return fmt.Errorf("socket peer UID %d equals caller UID %d", cred.UID, callerUID)
	}
	return nil
}

// VerifyCallerPeerCred enforces server-side SO_PEERCRED authorization on an
// incoming worker socket connection. It unconditionally rejects root/invalid
// callers and the check-user itself (so an unprivileged tight check can never
// invoke the worker or setuid socket) and requires an explicit match against
// allowedCallerUIDs or allowedCallerGID.
func VerifyCallerPeerCred(cred PeerCred, checkUserUID int, allowedCallerUIDs []int, allowedCallerGID int) error {
	if checkUserUID <= 0 {
		return errors.New("caller credential check requires non-root check-user UID")
	}
	if cred.UID <= 0 || cred.GID <= 0 {
		return fmt.Errorf("socket caller runs as privileged or invalid identity %d:%d", cred.UID, cred.GID)
	}
	if cred.UID == checkUserUID {
		return fmt.Errorf("socket caller UID %d equals check-user UID %d; check user cannot invoke worker socket", cred.UID, checkUserUID)
	}
	if len(allowedCallerUIDs) == 0 && allowedCallerGID <= 0 {
		return errors.New("worker requires explicit --allow-caller-uid or --allow-caller-group allowlist")
	}
	for _, allowedUID := range allowedCallerUIDs {
		if allowedUID > 0 && cred.UID == allowedUID {
			return nil
		}
	}
	if allowedCallerGID > 0 && cred.GID == allowedCallerGID {
		return nil
	}
	return fmt.Errorf("socket caller identity %d:%d is not in worker caller allowlist", cred.UID, cred.GID)
}

// ValidateEnvelopeForWorker enforces the per-check setuid boundary before a
// worker unpacks or runs anything:
//   - On the default tight unit (setuidHelper=false), any setuid request is refused.
//   - On the scoped setuid-helper unit (setuidHelper=true), the request MUST
//     request setuid, carry exactly one check ID, and match allowedSetuidChecks.
func ValidateEnvelopeForWorker(env Envelope, setuidHelper bool, allowedSetuidChecks []string) error {
	if len(env.CheckIDs) == 0 {
		return errors.New("CHECK_USER_ENVELOPE_EMPTY: envelope carries no check IDs")
	}
	if !setuidHelper {
		if env.SetuidRequested {
			return errors.New("CHECK_USER_SETUID_REQUIRED_ON_TIGHT_SOCKET: check requires the scoped setuid-helper socket, not the default NoNewPrivileges=yes socket")
		}
		return nil
	}
	if !env.SetuidRequested {
		return errors.New("CHECK_USER_SETUID_REFUSED: ordinary checks must run on the default NoNewPrivileges=yes socket, not the setuid-helper socket")
	}
	if len(env.CheckIDs) != 1 {
		return fmt.Errorf("CHECK_USER_SETUID_REFUSED: setuid-helper unit accepts exactly one check per invocation (got %d); multi-check bundles cannot share setuid capabilities", len(env.CheckIDs))
	}
	target := env.CheckIDs[0]
	for _, allowed := range allowedSetuidChecks {
		if allowed == target {
			return nil
		}
	}
	return fmt.Errorf("CHECK_USER_SETUID_REFUSED: check %q is not in this unit's pinned --allow-setuid-check allowlist", target)
}

// WriteEnvelope writes a bounded framed Envelope to w.
func WriteEnvelope(w io.Writer, env Envelope) error {
	if len(env.RunnerRequest) == 0 || len(env.RunnerRequest) > MaxRequestBytes {
		return errors.New("runner request payload out of bounds")
	}
	if len(env.Manifest) == 0 || len(env.Manifest) > MaxManifestBytes {
		return errors.New("manifest payload out of bounds")
	}
	if len(env.Archive) == 0 || len(env.Archive) > MaxArchiveBytes {
		return errors.New("archive payload out of bounds")
	}
	if !state.Hex(env.RequestSHA256, 64) {
		return errors.New("envelope request_sha256 must be 64 lowercase hex characters")
	}
	if len(env.CheckIDs) == 0 {
		return errors.New("envelope requires at least one check ID")
	}
	meta := EnvelopeMeta{
		Schema:             TransportSchema,
		RequestSHA256:      env.RequestSHA256,
		CheckIDs:           append([]string(nil), env.CheckIDs...),
		SetuidRequested:    env.SetuidRequested,
		RunnerRequestBytes: len(env.RunnerRequest),
		ManifestBytes:      len(env.Manifest),
		ArchiveBytes:       len(env.Archive),
	}
	metaRaw, err := state.Encode(meta)
	if err != nil {
		return err
	}
	if len(metaRaw) > MaxMetaBytes {
		return errors.New("envelope metadata exceeds bound")
	}
	if _, err := w.Write(wireMagic); err != nil {
		return err
	}
	for _, chunk := range [][]byte{metaRaw, env.RunnerRequest, env.Manifest, env.Archive} {
		if err := writeFrame(w, chunk); err != nil {
			return err
		}
	}
	return nil
}

// ReadEnvelope reads and validates one bounded framed Envelope from r.
func ReadEnvelope(r io.Reader, maxArchive int) (Envelope, error) {
	if maxArchive <= 0 || maxArchive > MaxArchiveBytes {
		maxArchive = MaxArchiveBytes
	}
	magic := make([]byte, len(wireMagic))
	if _, err := io.ReadFull(r, magic); err != nil {
		return Envelope{}, fmt.Errorf("read transport header: %w", err)
	}
	if !bytes.Equal(magic, wireMagic) {
		return Envelope{}, errors.New("invalid check-user transport magic")
	}
	metaRaw, err := readFrame(r, MaxMetaBytes)
	if err != nil {
		return Envelope{}, fmt.Errorf("read envelope metadata: %w", err)
	}
	var meta EnvelopeMeta
	if err := state.Decode(metaRaw, &meta); err != nil {
		return Envelope{}, fmt.Errorf("decode envelope metadata: %w", err)
	}
	if meta.Schema != TransportSchema {
		return Envelope{}, fmt.Errorf("unsupported transport schema %q", meta.Schema)
	}
	if !state.Hex(meta.RequestSHA256, 64) || len(meta.CheckIDs) == 0 {
		return Envelope{}, errors.New("envelope metadata missing request digest or check IDs")
	}
	reqRaw, err := readFrame(r, MaxRequestBytes)
	if err != nil {
		return Envelope{}, fmt.Errorf("read runner request: %w", err)
	}
	manifestRaw, err := readFrame(r, MaxManifestBytes)
	if err != nil {
		return Envelope{}, fmt.Errorf("read manifest: %w", err)
	}
	archiveRaw, err := readFrame(r, maxArchive)
	if err != nil {
		return Envelope{}, fmt.Errorf("read archive: %w", err)
	}
	if len(reqRaw) != meta.RunnerRequestBytes || len(manifestRaw) != meta.ManifestBytes || len(archiveRaw) != meta.ArchiveBytes {
		return Envelope{}, errors.New("envelope payload lengths differ from declared metadata")
	}
	return Envelope{
		RequestSHA256:   meta.RequestSHA256,
		CheckIDs:        meta.CheckIDs,
		SetuidRequested: meta.SetuidRequested,
		RunnerRequest:   reqRaw,
		Manifest:        manifestRaw,
		Archive:         archiveRaw,
	}, nil
}

// WriteResponse writes one bounded framed Response to w.
func WriteResponse(w io.Writer, resp Response) error {
	if resp.Schema == "" {
		resp.Schema = TransportSchema
	}
	raw, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	if len(raw) > MaxResponseBytes {
		return errors.New("check-user response exceeds bound")
	}
	if _, err := w.Write(wireMagic); err != nil {
		return err
	}
	return writeFrame(w, raw)
}

// ReadResponse reads one bounded framed Response from r.
func ReadResponse(r io.Reader) (Response, error) {
	magic := make([]byte, len(wireMagic))
	if _, err := io.ReadFull(r, magic); err != nil {
		return Response{}, fmt.Errorf("read response header: %w", err)
	}
	if !bytes.Equal(magic, wireMagic) {
		return Response{}, errors.New("invalid check-user response magic")
	}
	return readResponseAfterMagic(r)
}

func readResponseAfterMagic(r io.Reader) (Response, error) {
	raw, err := readFrame(r, MaxResponseBytes)
	if err != nil {
		return Response{}, fmt.Errorf("read response body: %w", err)
	}
	var resp Response
	if err := json.Unmarshal(raw, &resp); err != nil {
		return Response{}, fmt.Errorf("decode response: %w", err)
	}
	if resp.Schema != TransportSchema {
		return Response{}, fmt.Errorf("unsupported response schema %q", resp.Schema)
	}
	return resp, nil
}

// DialOptions controls how SendOverSocket dials and authenticates the worker
// Unix socket.
type DialOptions struct {
	SocketPath  string
	ExpectedUID int
	ExpectedGID int
	CallerUID   int
	// VerifyPeer is an optional extra peer check executed on the dialed Unix
	// socket before reading the worker's SCM_CREDENTIALS handshake.
	VerifyPeer func(*net.UnixConn) error
	// VerifyWorkerCred overrides the final VerifyPeerCred comparison on the
	// real kernel-authenticated SCM_CREDENTIALS received from the worker ONLY
	// in same-UID tests where a synthetic lookup maps a different UID than the
	// live test process UID. Production callers leave this nil.
	VerifyWorkerCred func(PeerCred) error
}

// SendOverSocket connects to a Unix domain socket, enables SO_PASSCRED,
// authenticates the live worker process via kernel SCM_CREDENTIALS sent in the
// worker handshake (working behind systemd Accept=yes where SO_PEERCRED sees
// systemd UID 0), streams env, half-closes the write side, and reads the
// bounded Response.
func SendOverSocket(ctx context.Context, opts DialOptions, env Envelope) (Response, error) {
	if strings.TrimSpace(opts.SocketPath) == "" {
		return Response{}, errors.New("check-user socket path is empty")
	}
	var dialer net.Dialer
	rawConn, err := dialer.DialContext(ctx, "unix", opts.SocketPath)
	if err != nil {
		return Response{}, fmt.Errorf("dial check-user socket %q: %w", opts.SocketPath, err)
	}
	conn, ok := rawConn.(*net.UnixConn)
	if !ok {
		_ = rawConn.Close()
		return Response{}, errors.New("dialed connection is not a Unix domain socket")
	}
	defer conn.Close()

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopCancel()

	if err := EnablePassCred(conn); err != nil {
		return Response{}, fmt.Errorf("enable SO_PASSCRED on check-user socket: %w", err)
	}
	if opts.VerifyPeer != nil {
		if err := opts.VerifyPeer(conn); err != nil {
			return Response{}, err
		}
	}

	workerCred, hdr, err := ReadWorkerCredHandshake(conn)
	if err != nil {
		return Response{}, fmt.Errorf("authenticate check-user worker SCM_CREDENTIALS: %w", err)
	}
	if bytes.Equal(hdr, wireMagic) {

		resp, err := readResponseAfterMagic(conn)
		if err != nil {
			return Response{}, fmt.Errorf("read pre-handshake check-user refusal: %w", err)
		}
		if resp.OK {
			return Response{}, errors.New("worker sent OK response without SCM_CREDENTIALS handshake")
		}
		return resp, nil
	}
	if opts.VerifyWorkerCred != nil {
		if err := opts.VerifyWorkerCred(workerCred); err != nil {
			return Response{}, err
		}
	} else {
		if err := VerifyPeerCred(workerCred, opts.ExpectedUID, opts.ExpectedGID, opts.CallerUID); err != nil {
			return Response{}, err
		}
	}

	if err := WriteEnvelope(conn, env); err != nil {
		return Response{}, fmt.Errorf("write check-user envelope: %w", err)
	}
	if err := conn.CloseWrite(); err != nil {
		return Response{}, fmt.Errorf("close check-user write half: %w", err)
	}
	resp, err := ReadResponse(conn)
	if err != nil {
		return Response{}, fmt.Errorf("read check-user response: %w", err)
	}
	return resp, nil
}

func writeFrame(w io.Writer, data []byte) error {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(data)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(data) == 0 {
		return nil
	}
	_, err := w.Write(data)
	return err
}

func readFrame(r io.Reader, limit int) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if int(n) > limit {
		return nil, fmt.Errorf("frame length %d exceeds bound %d", n, limit)
	}
	buf := make([]byte, int(n))
	if n > 0 {
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
	}
	return buf, nil
}

// ClientHooks attaches optional client-side checks or test-only account lookup
// overrides. Production callers leave hooks unset so SendOverSocket strictly
// enforces kernel SCM_CREDENTIALS against the OS account database.
type ClientHooks struct {
	Lookup           SystemLookup
	VerifyPeer       func(*net.UnixConn) error
	VerifyWorkerCred func(PeerCred) error
}

type clientHooksKey struct{}

// WithClientHooks attaches test-only check-user client hooks to ctx.
func WithClientHooks(ctx context.Context, hooks ClientHooks) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, clientHooksKey{}, hooks)
}

// ClientHooksFrom returns any test-only client hooks attached to ctx.
func ClientHooksFrom(ctx context.Context) (ClientHooks, bool) {
	if ctx == nil {
		return ClientHooks{}, false
	}
	h, ok := ctx.Value(clientHooksKey{}).(ClientHooks)
	return h, ok
}

// PinnedCheckProfile defines the server/worker-side allowlisted execution
// profile for one check ID. The worker resolves check_id strictly from its own
// pinned profile map and NEVER trusts caller-supplied argv, env_overrides,
// path_value, dir, or tool_sha256.
type PinnedCheckProfile struct {
	ID                string                           `json:"id"`
	Mode              string                           `json:"mode"`
	Argv              []string                         `json:"argv,omitempty"`
	TreeTool          string                           `json:"tree_tool,omitempty"`
	EnvOverrides      map[string]string                `json:"env_overrides,omitempty"`
	PathValue         string                           `json:"path_value"`
	Dir               string                           `json:"dir,omitempty"`
	ToolSHA256        string                           `json:"tool_sha256"`
	InterpreterPath   string                           `json:"interpreter_path,omitempty"`
	InterpreterSHA256 string                           `json:"interpreter_sha256,omitempty"`
	OutputBytes       int64                            `json:"output_bytes"`
	TimeoutSeconds    int                              `json:"timeout_seconds"`
	Isolation         *kukupolicy.CheckIsolationPolicy `json:"isolation,omitempty"`
	Setuid            bool                             `json:"setuid,omitempty"`
}

// WorkerProfileFile is the root-owned JSON allowlist file loaded by
// `kuku check-user serve --profile PATH`.
type WorkerProfileFile struct {
	Schema string                        `json:"schema"`
	Checks map[string]PinnedCheckProfile `json:"checks"`
}

type canonicalProfileBinding struct {
	CheckID           string                           `json:"check_id"`
	Mode              string                           `json:"mode"`
	Argv              []string                         `json:"argv,omitempty"`
	TreeTool          string                           `json:"tree_tool,omitempty"`
	EnvOverrides      map[string]string                `json:"env_overrides,omitempty"`
	PathValue         string                           `json:"path_value"`
	Dir               string                           `json:"dir"`
	ToolSHA256        string                           `json:"tool_sha256"`
	InterpreterPath   string                           `json:"interpreter_path,omitempty"`
	InterpreterSHA256 string                           `json:"interpreter_sha256,omitempty"`
	OutputBytes       int64                            `json:"output_bytes"`
	TimeoutSeconds    int                              `json:"timeout_seconds"`
	Isolation         *kukupolicy.CheckIsolationPolicy `json:"isolation,omitempty"`
	AllowSetuid       bool                             `json:"allow_setuid"`
}

// BindingDigest returns the canonical SHA-256 digest binding every execution
// parameter of the check profile (ID, mode, tool/tree_tool, digest, argv, env,
// PATH, dir, isolation, interpreter pin, timeout, output cap, and setuid bit).
// Both client and worker compute this exact digest so any mismatch fails closed
// with CHECK_USER_PROFILE_MISMATCH rather than producing a false GREEN.
func (p PinnedCheckProfile) BindingDigest() (string, error) {
	if err := ValidatePinnedCheckProfile(p.ID, p); err != nil {
		return "", err
	}
	dir := strings.TrimSpace(p.Dir)
	if dir == "" {
		dir = "."
	}
	dir = filepath.ToSlash(filepath.Clean(filepath.FromSlash(dir)))
	var env map[string]string
	if len(p.EnvOverrides) > 0 {
		env = make(map[string]string, len(p.EnvOverrides))
		for k, v := range p.EnvOverrides {
			env[k] = v
		}
	}
	var iso *kukupolicy.CheckIsolationPolicy
	if p.Isolation != nil && p.Isolation.Mode != "" && p.Isolation.Mode != kukupolicy.IsolationOff {
		eff := p.Isolation.Effective()
		iso = &eff
	}
	var argv []string
	if len(p.Argv) > 0 {
		argv = append([]string(nil), p.Argv...)
	}
	binding := canonicalProfileBinding{
		CheckID:           p.ID,
		Mode:              p.Mode,
		Argv:              argv,
		TreeTool:          p.TreeTool,
		EnvOverrides:      env,
		PathValue:         p.PathValue,
		Dir:               dir,
		ToolSHA256:        p.ToolSHA256,
		InterpreterPath:   p.InterpreterPath,
		InterpreterSHA256: p.InterpreterSHA256,
		OutputBytes:       p.OutputBytes,
		TimeoutSeconds:    p.TimeoutSeconds,
		Isolation:         iso,
		AllowSetuid:       p.Setuid,
	}
	raw, err := state.Encode(binding)
	if err != nil {
		return "", err
	}
	return state.Digest(raw), nil
}

// ValidatePinnedCheckProfile checks that one server-side check profile is
// complete, canonical, and safe to execute.
func ValidatePinnedCheckProfile(id string, p PinnedCheckProfile) error {
	if !checkIDPattern.MatchString(id) {
		return fmt.Errorf("invalid pinned check ID %q", id)
	}
	if p.ID != "" && p.ID != id {
		return fmt.Errorf("pinned check ID mismatch: map key %q != profile id %q", id, p.ID)
	}
	if p.Mode != "advice" && p.Mode != "local" {
		return fmt.Errorf("pinned check %q has unsupported mode %q", id, p.Mode)
	}
	if p.TreeTool == "" {
		if len(p.Argv) == 0 || !filepath.IsAbs(p.Argv[0]) || filepath.Clean(p.Argv[0]) != p.Argv[0] {
			return fmt.Errorf("pinned check %q requires a clean absolute executable in argv[0]", id)
		}
	}
	if !state.Hex(p.ToolSHA256, 64) {
		return fmt.Errorf("pinned check %q tool_sha256 must be 64 lowercase hex characters", id)
	}
	if p.InterpreterPath != "" {
		if !filepath.IsAbs(p.InterpreterPath) || filepath.Clean(p.InterpreterPath) != p.InterpreterPath || !state.Hex(p.InterpreterSHA256, 64) {
			return fmt.Errorf("pinned check %q interpreter pin is invalid", id)
		}
	}
	if p.OutputBytes <= 0 || p.TimeoutSeconds <= 0 {
		return fmt.Errorf("pinned check %q output_bytes and timeout_seconds must be positive", id)
	}
	if strings.TrimSpace(p.PathValue) == "" {
		return fmt.Errorf("pinned check %q path_value is required", id)
	}
	if p.Isolation != nil {
		if err := p.Isolation.Validate(false); err != nil {
			return fmt.Errorf("pinned check %q invalid isolation: %w", id, err)
		}
	}
	return nil
}

// LoadWorkerProfileFile opens path via fd-anchored Openat(O_NOFOLLOW) walking
// from "/", verifies every ancestor directory and the final regular file are
// root-owned (UID 0) and not group/world-writable (mode & 0o022 == 0), reads
// strictly from the opened descriptor, and validates all pinned check entries.
func LoadWorkerProfileFile(path string) (map[string]PinnedCheckProfile, error) {
	return loadWorkerProfileFileWithOwner(path, 0, "/")
}

func loadWorkerProfileFileWithOwner(path string, requiredOwnerUID int, trustedRoot string) (map[string]PinnedCheckProfile, error) {
	raw, err := readOwnedProfileFileFD(path, requiredOwnerUID, trustedRoot)
	if err != nil {
		return nil, err
	}
	var doc WorkerProfileFile
	if err := state.Decode(raw, &doc); err != nil {
		return nil, fmt.Errorf("decode worker profile %q: %w", path, err)
	}
	if doc.Schema != WorkerProfileSchema {
		return nil, fmt.Errorf("unsupported worker profile schema %q", doc.Schema)
	}
	if len(doc.Checks) == 0 {
		return nil, errors.New("worker profile defines zero pinned checks")
	}
	out := make(map[string]PinnedCheckProfile, len(doc.Checks))
	for id, prof := range doc.Checks {
		if prof.ID == "" {
			prof.ID = id
		}
		if err := ValidatePinnedCheckProfile(id, prof); err != nil {
			return nil, err
		}
		out[id] = prof
	}
	return out, nil
}

// LoadWorkerProfileAtStartup loads cfg.ProfilePath ONCE at worker startup into
// cfg.PinnedChecks so per-connection request handling never re-opens the file.
func LoadWorkerProfileAtStartup(cfg PublicWorkerConfig) (PublicWorkerConfig, error) {
	if len(cfg.PinnedChecks) > 0 {
		return cfg, nil
	}
	if strings.TrimSpace(cfg.ProfilePath) == "" {
		return cfg, errors.New("worker requires --profile PATH (or startup PinnedChecks)")
	}
	loaded, err := LoadWorkerProfileFile(cfg.ProfilePath)
	if err != nil {
		return cfg, err
	}
	cfg.PinnedChecks = loaded
	return cfg, nil
}

// PublicWorkerConfig configures `kuku check-user serve`.
type PublicWorkerConfig struct {
	User                string
	Group               string
	ProfilePath         string
	PinnedChecks        map[string]PinnedCheckProfile
	WorkRoot            string
	AllowedCallerUIDs   []int
	AllowedCallerGroup  string
	SetuidHelper        bool
	AllowedSetuidChecks []string
}

// PublicWorkerHooks allows hermetic tests to substitute the live OS process
// identity, caller SO_PEERCRED, or startup profile loader while exercising real
// archive extraction and pinned profile execution.
type PublicWorkerHooks struct {
	VerifyIdentity func(PublicWorkerConfig) error
	VerifyCaller   func(PublicWorkerConfig, io.Reader) error
	LoadProfile    func(path string) (map[string]PinnedCheckProfile, error)
}

// PublicCheckRequest carries one public `kuku check` or local landing check
// selector inside Envelope.RunnerRequest. The caller supplies ONLY Schema,
// Mode, CheckID, ManifestSHA256, and ExpectedProfileSHA256; execution fields
// (Argv, TreeTool, EnvOverrides, PathValue, Dir, ToolSHA256, Interpreter*,
// OutputBytes, TimeoutSeconds, Isolation) are intentionally retained on the
// struct solely so the worker can detect and explicitly refuse any caller
// attempt to supply them.
type PublicCheckRequest struct {
	Schema                string                           `json:"schema"`
	Mode                  string                           `json:"mode"`
	CheckID               string                           `json:"check_id"`
	ManifestSHA256        string                           `json:"manifest_sha256"`
	ExpectedProfileSHA256 string                           `json:"expected_profile_sha256"`
	Argv                  []string                         `json:"argv,omitempty"`
	TreeTool              string                           `json:"tree_tool,omitempty"`
	EnvOverrides          map[string]string                `json:"env_overrides,omitempty"`
	PathValue             string                           `json:"path_value,omitempty"`
	Dir                   string                           `json:"dir,omitempty"`
	ToolSHA256            string                           `json:"tool_sha256,omitempty"`
	InterpreterPath       string                           `json:"interpreter_path,omitempty"`
	InterpreterSHA256     string                           `json:"interpreter_sha256,omitempty"`
	OutputBytes           int64                            `json:"output_bytes,omitempty"`
	TimeoutSeconds        int                              `json:"timeout_seconds,omitempty"`
	Isolation             *kukupolicy.CheckIsolationPolicy `json:"isolation,omitempty"`
}

// PublicCheckResult is the bounded check verdict serialized into
// Response.ResultRaw by ServePublicWithHooks.
type PublicCheckResult struct {
	ID                    string   `json:"id"`
	ExecutedProfileSHA256 string   `json:"executed_profile_sha256"`
	ExecutedIsolation     string   `json:"executed_isolation,omitempty"`
	Argv                  []string `json:"argv"`
	ExecutedArgv          []string `json:"executed_argv,omitempty"`
	Env                   []string `json:"env"`
	Dir                   string   `json:"dir"`
	SHA256                string   `json:"sha256"`
	InterpreterPath       string   `json:"interpreter_path,omitempty"`
	InterpreterSHA256     string   `json:"interpreter_sha256,omitempty"`
	RC                    int      `json:"rc"`
	Code                  string   `json:"code"`
	Output                []byte   `json:"output,omitempty"`
	OutputSHA256          string   `json:"output_sha256,omitempty"`
	OutputBytes           int64    `json:"output_bytes"`
	Truncated             bool     `json:"truncated"`
	DurationMillis        int64    `json:"duration_ms"`
	TreeChanged           bool     `json:"tree_changed,omitempty"`
	TreeChangedError      string   `json:"tree_changed_error,omitempty"`
}

// ParsePublicWorkerArgs parses CLI arguments for `kuku check-user serve`.
func ParsePublicWorkerArgs(args []string) (PublicWorkerConfig, error) {
	var cfg PublicWorkerConfig
	seen := map[string]bool{}
	for len(args) != 0 {
		key := args[0]
		args = args[1:]
		if key == "--setuid-helper" && !seen[key] {
			seen[key] = true
			cfg.SetuidHelper = true
			continue
		}
		repeatable := key == "--allow-setuid-check" || key == "--allow-caller-uid"
		validKey := key == "--user" || key == "--group" || key == "--profile" || key == "--allow-caller-group" || repeatable
		if len(args) == 0 || !validKey || (!repeatable && seen[key]) {
			return cfg, fmt.Errorf("invalid, duplicate, or incomplete check-user serve option: %s", key)
		}
		val := args[0]
		args = args[1:]
		seen[key] = true
		if val == "" {
			return cfg, fmt.Errorf("%s cannot be empty", key)
		}
		switch key {
		case "--user":
			cfg.User = val
		case "--group":
			cfg.Group = val
		case "--profile":
			if !filepath.IsAbs(val) || filepath.Clean(val) != val {
				return cfg, fmt.Errorf("--profile must be a clean absolute path: %q", val)
			}
			cfg.ProfilePath = val
		case "--allow-caller-group":
			if !callerGroupPattern.MatchString(val) || val == "root" || val == "wheel" {
				return cfg, fmt.Errorf("invalid --allow-caller-group %q", val)
			}
			cfg.AllowedCallerGroup = val
		case "--allow-caller-uid":
			uid, err := strconv.Atoi(val)
			if err != nil || uid <= 0 {
				return cfg, fmt.Errorf("invalid --allow-caller-uid %q: must be a positive non-root UID", val)
			}
			cfg.AllowedCallerUIDs = append(cfg.AllowedCallerUIDs, uid)
		case "--allow-setuid-check":
			cfg.AllowedSetuidChecks = append(cfg.AllowedSetuidChecks, val)
		}
	}
	policy := &kukupolicy.CheckUserPolicy{
		User:         cfg.User,
		Group:        cfg.Group,
		SetuidChecks: cfg.AllowedSetuidChecks,
	}
	if err := policy.Validate(true); err != nil {
		return cfg, err
	}
	cfg.Group = policy.EffectiveGroup()
	if cfg.AllowedCallerGroup != "" && cfg.AllowedCallerGroup == cfg.Group {
		return cfg, errors.New("--allow-caller-group must be distinct from the check user's primary group")
	}
	if cfg.SetuidHelper && len(cfg.AllowedSetuidChecks) == 0 {
		return cfg, errors.New("--setuid-helper requires at least one explicit --allow-setuid-check ID")
	}
	if !cfg.SetuidHelper && len(cfg.AllowedSetuidChecks) > 0 {
		return cfg, errors.New("--allow-setuid-check is only valid with --setuid-helper")
	}
	return cfg, nil
}

// SelectSocket chooses the default tight socket or, strictly for a single
// explicitly allowed setuid check, the separate scoped setuid socket.
func SelectSocket(policy *kukupolicy.CheckUserPolicy, checkIDs []string) (socketPath string, setuidRequested bool, err error) {
	if policy == nil {
		return "", false, errors.New("check_user policy is nil")
	}
	if err := policy.Validate(false); err != nil {
		return "", false, err
	}
	if len(checkIDs) == 0 {
		return "", false, errors.New("check selection is empty")
	}
	setuidCount := 0
	for _, id := range checkIDs {
		if policy.AllowsSetuidCheck(id) {
			setuidCount++
		}
	}
	if setuidCount == 0 {
		if strings.TrimSpace(policy.Socket) == "" {
			return "", false, errors.New("check_user.socket is not configured")
		}
		return policy.Socket, false, nil
	}
	if len(checkIDs) != 1 {
		return "", false, errors.New("CHECK_USER_SETUID_MIXED_BATCH: setuid checks must run alone in their own unit, never combined with other checks")
	}
	if strings.TrimSpace(policy.SetuidSocket) == "" {
		return "", false, fmt.Errorf("CHECK_USER_SETUID_SOCKET_MISSING: check %q requires check_user.setuid_socket", checkIDs[0])
	}
	return policy.SetuidSocket, true, nil
}

// ReconcileCheckUser merges a committed .kuku/policy.json check_user policy
// (portable: user/group/setuid_checks) with a local profile's check_user policy
// (which supplies machine-local socket paths). It fails closed with
// CHECK_USER_UNAVAILABLE whenever check_user is requested without a compatible
// configured local socket so execution never silently downgrades to caller UID.
func ReconcileCheckUser(committed, local *kukupolicy.CheckUserPolicy) (*kukupolicy.CheckUserPolicy, error) {
	if committed == nil && local == nil {
		return nil, nil
	}
	if local == nil {
		return nil, &kukupolicy.Error{
			Code:    "CHECK_USER_UNAVAILABLE",
			Message: "check_user is not available in this release without a configured local profile socket (" + committed.Describe() + "); refusing to run checks as the caller UID",
			Fix:     "configure check_user with a dedicated socket in the selected profile, or remove check_user from .kuku/policy.json",
		}
	}
	if err := local.Validate(false); err != nil {
		return nil, &kukupolicy.Error{
			Code:    "CHECK_USER_UNAVAILABLE",
			Message: "invalid check_user in selected profile (" + err.Error() + "); refusing to run checks as the caller UID",
			Fix:     "fix or remove check_user in the selected profile",
		}
	}
	if strings.TrimSpace(local.Socket) == "" {
		desc := local.Describe()
		if committed != nil {
			desc = committed.Describe()
		}
		return nil, &kukupolicy.Error{
			Code:    "CHECK_USER_UNAVAILABLE",
			Message: "check_user is not available in this release without check_user.socket (" + desc + "); refusing to run checks as the caller UID",
			Fix:     "configure check_user.socket in the selected profile (or remove [check_user] from kuku.toml and re-run kuku init)",
		}
	}
	if committed != nil {
		if err := committed.Validate(true); err != nil {
			return nil, &kukupolicy.Error{
				Code:    "CHECK_USER_UNAVAILABLE",
				Message: "invalid committed check_user (" + err.Error() + "); refusing to run checks as the caller UID",
				Fix:     "fix check_user in .kuku/policy.json",
			}
		}
		if local.User != committed.User || local.EffectiveGroup() != committed.EffectiveGroup() {
			return nil, &kukupolicy.Error{
				Code:    "CHECK_USER_UNAVAILABLE",
				Message: fmt.Sprintf("committed check_user (%s) does not match selected profile check_user (%s); refusing to run checks as the caller UID", committed.Describe(), local.Describe()),
				Fix:     "align the selected profile's check_user account and socket with .kuku/policy.json",
			}
		}
		for _, id := range committed.SetuidChecks {
			if !local.AllowsSetuidCheck(id) {
				return nil, &kukupolicy.Error{
					Code:    "CHECK_USER_UNAVAILABLE",
					Message: fmt.Sprintf("committed check_user (%s) requests setuid exception %q not consented in selected profile; refusing to run checks as the caller UID", committed.Describe(), id),
					Fix:     "explicitly consent to the setuid check and bind check_user.setuid_socket in the selected profile",
				}
			}
		}
	}
	if len(local.SetuidChecks) > 0 && strings.TrimSpace(local.SetuidSocket) == "" {
		return nil, &kukupolicy.Error{
			Code:    "CHECK_USER_UNAVAILABLE",
			Message: "dedicated check_user (" + local.Describe() + ") names setuid_checks without check_user.setuid_socket; refusing to run checks as the caller UID",
			Fix:     "configure check_user.setuid_socket in the selected profile for the consented setuid checks",
		}
	}
	return local.Clone(), nil
}

func verifyProductionPublicWorker(cfg PublicWorkerConfig) error {
	lookup := DefaultSystemLookup()
	if lookup == nil {
		return ErrUnsupportedPlatform
	}
	rec, err := lookup.LookupUser(cfg.User)
	if err != nil {
		return fmt.Errorf("lookup check user %q: %w", cfg.User, err)
	}
	wantGID, err := lookup.LookupGroup(cfg.Group)
	if err != nil {
		return fmt.Errorf("lookup check group %q: %w", cfg.Group, err)
	}
	if rec.GID != wantGID {
		return fmt.Errorf("check user %q primary GID %d does not match group %q (%d)", cfg.User, rec.GID, cfg.Group, wantGID)
	}
	if len(rec.SupplementaryGroups) != 0 {
		return fmt.Errorf("check user %q carries supplementary groups %v; zero supplementary groups required", cfg.User, rec.SupplementaryGroups)
	}
	return VerifyWorkerProcess(rec.UID, rec.GID, -1)
}

func verifyProductionCallerPeerCred(cfg PublicWorkerConfig, stdin io.Reader) error {
	lookup := DefaultSystemLookup()
	if lookup == nil {
		return ErrUnsupportedPlatform
	}
	checkRec, err := lookup.LookupUser(cfg.User)
	if err != nil {
		return fmt.Errorf("lookup check user %q: %w", cfg.User, err)
	}
	allowedGID := 0
	if cfg.AllowedCallerGroup != "" {
		gid, err := lookup.LookupGroup(cfg.AllowedCallerGroup)
		if err != nil {
			return fmt.Errorf("lookup allowed caller group %q: %w", cfg.AllowedCallerGroup, err)
		}
		if gid <= 0 || gid == checkRec.GID {
			return fmt.Errorf("allowed caller group %q (%d) must be non-root and distinct from check group (%d)", cfg.AllowedCallerGroup, gid, checkRec.GID)
		}
		allowedGID = gid
	}
	cred, isSock, err := ReadPeerCredFromReader(stdin)
	if err != nil {
		return fmt.Errorf("read caller SO_PEERCRED: %w", err)
	}
	if !isSock {
		return errors.New("worker stdin is not a Unix domain socket; cannot verify caller SO_PEERCRED")
	}
	return VerifyCallerPeerCred(cred, checkRec.UID, cfg.AllowedCallerUIDs, allowedGID)
}

// ServePublic runs one socket-activated public check worker on stdin/stdout
// under the live Linux account, caller SO_PEERCRED, worker SCM_CREDENTIALS,
// and root-owned pinned check profile boundaries. The profile is loaded ONCE at
// worker startup before handling the request.
func ServePublic(ctx context.Context, cfg PublicWorkerConfig, stdin io.Reader, stdout io.Writer) error {
	loadedCfg, err := LoadWorkerProfileAtStartup(cfg)
	if err != nil {
		return err
	}
	return ServePublicWithHooks(ctx, loadedCfg, stdin, stdout, PublicWorkerHooks{
		VerifyIdentity: verifyProductionPublicWorker,
		VerifyCaller:   verifyProductionCallerPeerCred,
	})
}

// createPrivateWorkerRunDir creates an isolated 0700 per-instance runtime dir
// (inside workRoot or RUNTIME_DIRECTORY when configured, else a private 0700
// container directory) and a 0700 work directory inside it so extracted trees
// never live directly in a shared /tmp directory.
func createPrivateWorkerRunDir(workRoot string) (runDir, workDir string, cleanup func(), err error) {
	base := strings.TrimSpace(workRoot)
	if base == "" {
		base = strings.TrimSpace(os.Getenv("RUNTIME_DIRECTORY"))
	}
	if base != "" {
		if !filepath.IsAbs(base) || filepath.Clean(base) != base {
			return "", "", nil, fmt.Errorf("worker work_root %q must be a clean absolute path", base)
		}
		if info, statErr := os.Lstat(base); statErr == nil {
			if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
				return "", "", nil, fmt.Errorf("worker work_root %q must be a real directory, not a symlink", base)
			}
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return "", "", nil, statErr
		} else if err := os.MkdirAll(base, 0o700); err != nil {
			return "", "", nil, err
		}
		if err := os.Chmod(base, 0o700); err != nil {
			return "", "", nil, err
		}
		workDir, err = os.MkdirTemp(base, "kuku-check-user-*")
		if err != nil {
			return "", "", nil, err
		}
		if err := os.Chmod(workDir, 0o700); err != nil {
			_ = qualification.RemoveScratch(workDir)
			return "", "", nil, err
		}
		workDir, err = filepath.EvalSymlinks(workDir)
		if err != nil {
			return "", "", nil, err
		}
		return base, workDir, func() { _ = qualification.RemoveScratch(workDir) }, nil
	}

	runDir, err = os.MkdirTemp("", "kuku-check-user-rt-*")
	if err != nil {
		return "", "", nil, err
	}
	if err := os.Chmod(runDir, 0o700); err != nil {
		_ = qualification.RemoveScratch(runDir)
		return "", "", nil, err
	}
	workDir, err = os.MkdirTemp(runDir, "work-*")
	if err != nil {
		_ = qualification.RemoveScratch(runDir)
		return "", "", nil, err
	}
	if err := os.Chmod(workDir, 0o700); err != nil {
		_ = qualification.RemoveScratch(runDir)
		return "", "", nil, err
	}
	workDir, err = filepath.EvalSymlinks(workDir)
	if err != nil {
		_ = qualification.RemoveScratch(runDir)
		return "", "", nil, err
	}
	return runDir, workDir, func() { _ = qualification.RemoveScratch(runDir) }, nil
}

// ServePublicWithHooks serves one framed PublicCheckRequest from stdin to
// stdout: verifying worker identity, verifying caller SO_PEERCRED, sending
// kernel SCM_CREDENTIALS handshake, resolving the check strictly from the
// startup-loaded worker pinned profile map (refusing any caller-supplied
// argv/env/digest and verifying full ExpectedProfileSHA256 binding), enforcing
// setuid socket rules, extracting the committed tree into a private 0700
// runtime dir, verifying concrete tool and interpreter digests, running the
// check under isolation, verifying tracked files stayed unchanged, and cleaning
// up before writing Response.
func ServePublicWithHooks(ctx context.Context, cfg PublicWorkerConfig, stdin io.Reader, stdout io.Writer, hooks PublicWorkerHooks) error {
	writeErrResp := func(code string, cause error) error {
		resp := Response{
			Schema: TransportSchema,
			OK:     false,
			Code:   code,
			Error:  cause.Error(),
		}
		if werr := WriteResponse(stdout, resp); werr != nil {
			return errors.Join(cause, werr)
		}
		return cause
	}
	if hooks.VerifyIdentity == nil {
		return errors.New("public check-user worker identity hook is nil")
	}
	if hooks.VerifyCaller == nil {
		return errors.New("public check-user worker caller verification hook is nil")
	}
	if err := hooks.VerifyIdentity(cfg); err != nil {
		return writeErrResp("CHECK_USER_IDENTITY_REFUSED", err)
	}
	if err := hooks.VerifyCaller(cfg, stdin); err != nil {
		return writeErrResp("CHECK_USER_CALLER_REFUSED", err)
	}
	if err := SendWorkerCredHandshake(stdout); err != nil {
		return writeErrResp("CHECK_USER_HANDSHAKE_FAILED", err)
	}

	pinnedChecks := cfg.PinnedChecks
	if len(pinnedChecks) == 0 {
		return writeErrResp("CHECK_USER_PROFILE_REQUIRED", errors.New("worker has no startup-loaded pinned check profiles configured"))
	}

	env, err := ReadEnvelope(stdin, MaxArchiveBytes)
	if err != nil {
		return writeErrResp("CHECK_USER_ENVELOPE_INVALID", err)
	}
	if err := ValidateEnvelopeForWorker(env, cfg.SetuidHelper, cfg.AllowedSetuidChecks); err != nil {
		return writeErrResp("CHECK_USER_POLICY_REFUSED", err)
	}
	if state.Digest(env.RunnerRequest) != env.RequestSHA256 {
		return writeErrResp("CHECK_USER_DIGEST_MISMATCH", errors.New("runner request SHA-256 does not match envelope request_sha256"))
	}
	var req PublicCheckRequest
	if err := state.Decode(env.RunnerRequest, &req); err != nil {
		return writeErrResp("CHECK_USER_REQUEST_INVALID", err)
	}
	if code, err := validatePublicCheckRequest(req, env); err != nil {
		return writeErrResp(code, err)
	}
	pinned, ok := pinnedChecks[req.CheckID]
	if !ok {
		return writeErrResp("CHECK_USER_CHECK_UNPINNED", fmt.Errorf("check %q is not in this worker's pinned check profile", req.CheckID))
	}
	if pinned.ID == "" {
		pinned.ID = req.CheckID
	}
	if err := ValidatePinnedCheckProfile(req.CheckID, pinned); err != nil {
		return writeErrResp("CHECK_USER_PROFILE_INVALID", err)
	}
	if pinned.Mode != req.Mode {
		return writeErrResp("CHECK_USER_MODE_MISMATCH", fmt.Errorf("check %q is pinned for mode %q, not %q", req.CheckID, pinned.Mode, req.Mode))
	}
	if cfg.SetuidHelper && !pinned.Setuid {
		return writeErrResp("CHECK_USER_SETUID_REFUSED", fmt.Errorf("check %q is not marked setuid in worker profile", req.CheckID))
	}
	if !cfg.SetuidHelper && pinned.Setuid {
		return writeErrResp("CHECK_USER_SETUID_REQUIRED_ON_TIGHT_SOCKET", fmt.Errorf("check %q is marked setuid and must run on the scoped setuid-helper socket", req.CheckID))
	}
	pinnedDigest, err := pinned.BindingDigest()
	if err != nil {
		return writeErrResp("CHECK_USER_PROFILE_INVALID", err)
	}
	if req.ExpectedProfileSHA256 != pinnedDigest {
		return writeErrResp("CHECK_USER_PROFILE_MISMATCH", fmt.Errorf("expected profile digest %s does not match worker pinned profile %s for check %q", req.ExpectedProfileSHA256, pinnedDigest, req.CheckID))
	}

	_, workDir, cleanupWork, err := createPrivateWorkerRunDir(cfg.WorkRoot)
	if err != nil {
		return writeErrResp("CHECK_USER_SCRATCH_UNAVAILABLE", err)
	}
	defer cleanupWork()

	tree := filepath.Join(workDir, "tree")
	if err := bundle.ExtractPortableForRunner(ctx, bytes.NewReader(env.Archive), tree, env.Manifest); err != nil {
		return writeErrResp("CHECK_USER_BUNDLE_INVALID", err)
	}
	home := filepath.Join(workDir, "home")
	tmp := filepath.Join(workDir, "tmp")
	for _, dir := range []string{home, tmp} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			return writeErrResp("CHECK_USER_SCRATCH_UNAVAILABLE", err)
		}
	}

	res, errCode, err := executePublicCheck(ctx, req.CheckID, pinned, pinnedDigest, workDir, tree, home, tmp, env.Manifest)
	cleanupWork()
	if err != nil {
		if errCode == "" {
			errCode = "CHECK_USER_EXECUTION_FAILED"
		}
		return writeErrResp(errCode, err)
	}
	rawResult, err := json.Marshal(res)
	if err != nil {
		return writeErrResp("CHECK_USER_RESULT_ENCODE_FAILED", err)
	}
	return WriteResponse(stdout, Response{
		Schema:    TransportSchema,
		OK:        true,
		ResultRaw: rawResult,
	})
}

func validatePublicCheckRequest(req PublicCheckRequest, env Envelope) (string, error) {
	if req.Schema != PublicRequestSchema {
		return "CHECK_USER_REQUEST_INVALID", fmt.Errorf("unsupported public check-user request schema %q", req.Schema)
	}
	if req.Mode != "advice" && req.Mode != "local" {
		return "CHECK_USER_REQUEST_INVALID", fmt.Errorf("unsupported public check-user mode %q", req.Mode)
	}
	if req.CheckID == "" || len(env.CheckIDs) != 1 || env.CheckIDs[0] != req.CheckID {
		return "CHECK_USER_REQUEST_INVALID", errors.New("public check-user request check_id must match singleton envelope check_ids")
	}
	if !state.Hex(req.ManifestSHA256, 64) || state.Digest(env.Manifest) != req.ManifestSHA256 {
		return "CHECK_USER_REQUEST_INVALID", errors.New("manifest SHA-256 does not match public check-user request")
	}
	if len(req.Argv) != 0 ||
		req.TreeTool != "" ||
		len(req.EnvOverrides) != 0 ||
		req.PathValue != "" ||
		req.Dir != "" ||
		req.ToolSHA256 != "" ||
		req.InterpreterPath != "" ||
		req.InterpreterSHA256 != "" ||
		req.OutputBytes != 0 ||
		req.TimeoutSeconds != 0 ||
		req.Isolation != nil {
		return "CHECK_USER_CALLER_OVERRIDE_REFUSED", errors.New("caller-supplied argv, env_overrides, tool_sha256, or execution overrides are refused; worker executes only pinned check profiles")
	}
	if !state.Hex(req.ExpectedProfileSHA256, 64) {
		return "CHECK_USER_PROFILE_MISMATCH", errors.New("expected_profile_sha256 must be 64 lowercase hex characters binding the full check profile")
	}
	return "", nil
}

func executePublicCheck(ctx context.Context, checkID string, pinned PinnedCheckProfile, pinnedDigest, workDir, tree, home, tmp string, manifest []byte) (PublicCheckResult, string, error) {
	relDir := pinned.Dir
	if relDir == "" {
		relDir = "."
	}
	dir, err := filepath.EvalSymlinks(filepath.Join(tree, filepath.FromSlash(relDir)))
	if err != nil || !pathWithinRoot(tree, dir) {
		return PublicCheckResult{}, "CHECK_DIRECTORY_INVALID", errors.New("working directory must exist inside the clean tree")
	}

	var envList []string
	var argv []string
	if pinned.Mode == "local" {
		envList = kukupolicy.ExecutionEnvironment(kukupolicy.LocalLandEnvDefaults(), pinned.PathValue, home, tmp)
		var cerr error
		argv, envList, cerr = kukupolicy.CheckCommand(pinned.Argv, envList)
		if cerr != nil {
			return PublicCheckResult{}, "TOOL_UNAVAILABLE", cerr
		}
	} else {
		envList = kukupolicy.ExecutionEnvironment(pinned.EnvOverrides, pinned.PathValue, home, tmp)
		argv = append([]string(nil), pinned.Argv...)
	}

	if pinned.TreeTool != "" {
		resolved, err := filepath.EvalSymlinks(filepath.Join(tree, filepath.FromSlash(pinned.TreeTool)))
		if err != nil || !pathWithinRoot(tree, resolved) {
			return PublicCheckResult{}, "TOOL_UNAVAILABLE", errors.New("tree tool escapes clean root or is unavailable")
		}
		if len(argv) == 0 {
			argv = []string{resolved}
		} else {
			argv[0] = resolved
		}
	}
	if len(argv) == 0 || !filepath.IsAbs(argv[0]) || filepath.Clean(argv[0]) != argv[0] {
		return PublicCheckResult{}, "TOOL_UNAVAILABLE", errors.New("check executable must be a clean absolute path")
	}
	if err := verifyConcreteExecutable(argv[0]); err != nil {
		return PublicCheckResult{}, "TOOL_UNAVAILABLE", err
	}
	actualToolSHA, err := qualification.ExecutableDigest(argv[0])
	if err != nil {
		return PublicCheckResult{}, "TOOL_UNAVAILABLE", err
	}
	if actualToolSHA != pinned.ToolSHA256 {
		return PublicCheckResult{}, "TOOL_PIN_MISMATCH", fmt.Errorf("worker measured tool digest %s != pinned %s", actualToolSHA, pinned.ToolSHA256)
	}
	if pinned.InterpreterPath != "" {
		_, interp, code := qualification.AdviceCommand(argv)
		if code != "" || interp != pinned.InterpreterPath {
			return PublicCheckResult{}, "TOOL_PIN_MISMATCH", errors.New("worker measured interpreter path differs from pin")
		}
		if err := verifyConcreteExecutable(interp); err != nil {
			return PublicCheckResult{}, "INTERPRETER_UNAVAILABLE", err
		}
		actualInterpSHA, err := qualification.ExecutableDigest(interp)
		if err != nil || actualInterpSHA != pinned.InterpreterSHA256 {
			return PublicCheckResult{}, "TOOL_PIN_MISMATCH", errors.New("worker measured interpreter bytes differ from pin")
		}
	}

	runCtx := ctx
	if pinned.Isolation != nil && pinned.Isolation.Mode != kukupolicy.IsolationOff {
		runCtx = qualification.WithCheckIsolation(runCtx, *pinned.Isolation)
	}
	checks := []qualification.AdviceCheck{{
		ID:     checkID,
		Argv:   argv,
		Env:    envList,
		Dir:    dir,
		SHA256: pinned.ToolSHA256,
	}}
	limits := qualification.AdviceLimits{
		OutputBytes: pinned.OutputBytes,
		Timeout:     time.Duration(pinned.TimeoutSeconds) * time.Second,
	}

	var results []qualification.AdviceResult
	if pinned.Mode == "local" {
		runCtx, err = qualification.WithOffPrivateCheckWorld(runCtx, workDir)
		if err != nil {
			return PublicCheckResult{}, "CHECK_RUNNER_FAILED", err
		}
		results, err = qualification.RunFreshCommands(runCtx, checks, limits)
	} else {
		results, err = qualification.RunAdvice(runCtx, checks, limits)
	}
	if err != nil {
		if errors.Is(err, qualification.ErrCheckIsolationUnavailable) {
			return PublicCheckResult{}, "CHECK_ISOLATION_UNAVAILABLE", err
		}
		return PublicCheckResult{}, "CHECK_RUNNER_FAILED", err
	}
	if len(results) != 1 {
		return PublicCheckResult{}, "CHECK_RUNNER_FAILED", errors.New("worker runner did not return exactly one check result")
	}
	executedIso := ""
	if pinned.Isolation != nil && pinned.Isolation.Mode != "" && pinned.Isolation.Mode != kukupolicy.IsolationOff {
		executedIso = pinned.Isolation.Describe()
	}
	r := results[0]
	out := PublicCheckResult{
		ID:                    r.ID,
		ExecutedProfileSHA256: pinnedDigest,
		ExecutedIsolation:     executedIso,
		Argv:                  r.Argv,
		ExecutedArgv:          r.ExecutedArgv,
		Env:                   r.Env,
		Dir:                   r.Dir,
		SHA256:                r.SHA256,
		InterpreterPath:       r.InterpreterPath,
		InterpreterSHA256:     r.InterpreterSHA256,
		RC:                    r.RC,
		Code:                  r.Code,
		Output:                r.Output,
		OutputSHA256:          r.OutputSHA256,
		OutputBytes:           r.OutputBytes,
		Truncated:             r.Truncated,
		DurationMillis:        r.DurationMillis,
	}
	if ctx.Err() == nil {
		if verr := bundle.VerifyManifestTree(ctx, tree, manifest); verr != nil {
			out.TreeChanged = true
			out.TreeChangedError = verr.Error()
		}
	}
	return out, "", nil
}

func verifyConcreteExecutable(p string) error {
	info, err := os.Lstat(p)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		return fmt.Errorf("check executable %q must be a regular executable file, not a symlink", p)
	}
	return nil
}

func pathWithinRoot(root, p string) bool {
	rel, err := filepath.Rel(root, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

// RunPublicCheck streams one PublicCheckRequest plus immutable tree manifest and
// tar archive to the dedicated check user's Unix socket, authenticating the peer
// via kernel SO_PEERCRED (or test-only ClientHooks attached via WithClientHooks).
func RunPublicCheck(ctx context.Context, policy *kukupolicy.CheckUserPolicy, req PublicCheckRequest, manifest, archive []byte) (PublicCheckResult, error) {
	if policy == nil {
		return PublicCheckResult{}, &kukupolicy.Error{
			Code:    "CHECK_USER_UNAVAILABLE",
			Message: "dedicated check_user policy is missing",
			Fix:     "configure check_user in the selected profile",
		}
	}
	hooks, hasHooks := ClientHooksFrom(ctx)
	lookup := DefaultSystemLookup()
	if hasHooks && hooks.Lookup != nil {
		lookup = hooks.Lookup
	}
	if lookup == nil {
		return PublicCheckResult{}, &kukupolicy.Error{
			Code:    "CHECK_USER_UNAVAILABLE",
			Message: ErrUnsupportedPlatform.Error(),
			Fix:     "run dedicated check_user checks on Linux or disable check_user in the selected profile",
		}
	}

	sock, setuid, err := SelectSocket(policy, []string{req.CheckID})
	if err != nil {
		return PublicCheckResult{}, &kukupolicy.Error{
			Code:    "CHECK_USER_UNAVAILABLE",
			Message: err.Error(),
			Fix:     "configure check_user.socket (and check_user.setuid_socket for consented setuid_checks) in the selected profile",
		}
	}
	callerUID, _, _, err := lookup.CurrentUser()
	if err != nil {
		return PublicCheckResult{}, &kukupolicy.Error{
			Code:    "CHECK_USER_UNAVAILABLE",
			Message: "inspect caller user: " + err.Error(),
			Fix:     "verify the current OS user and dedicated check account",
		}
	}
	rec, err := lookup.LookupUser(policy.User)
	if err != nil {
		return PublicCheckResult{}, &kukupolicy.Error{
			Code:    "CHECK_USER_UNAVAILABLE",
			Message: fmt.Sprintf("lookup dedicated check user %q: %v", policy.User, err),
			Fix:     "create and audit the dedicated check user (`kuku check-user audit --user " + policy.User + "`)",
		}
	}
	wantGID, err := lookup.LookupGroup(policy.EffectiveGroup())
	if err != nil {
		return PublicCheckResult{}, &kukupolicy.Error{
			Code:    "CHECK_USER_UNAVAILABLE",
			Message: fmt.Sprintf("lookup dedicated check group %q: %v", policy.EffectiveGroup(), err),
			Fix:     "create and audit the dedicated check group (`kuku check-user audit --user " + policy.User + "`)",
		}
	}
	if rec.UID <= 0 || rec.GID <= 0 || rec.GID != wantGID || rec.UID == callerUID || len(rec.SupplementaryGroups) != 0 {
		return PublicCheckResult{}, &kukupolicy.Error{
			Code:    "CHECK_USER_UNAVAILABLE",
			Message: fmt.Sprintf("dedicated check user %q (uid=%d gid=%d supp=%v) failed account separation check against caller uid=%d", policy.User, rec.UID, rec.GID, rec.SupplementaryGroups, callerUID),
			Fix:     "run `kuku check-user audit --user " + policy.User + "` and fix the account before retrying",
		}
	}

	if req.Schema == "" {
		req.Schema = PublicRequestSchema
	}
	rawReq, err := state.Encode(req)
	if err != nil {
		return PublicCheckResult{}, err
	}
	env := Envelope{
		RequestSHA256:   state.Digest(rawReq),
		CheckIDs:        []string{req.CheckID},
		SetuidRequested: setuid,
		RunnerRequest:   rawReq,
		Manifest:        manifest,
		Archive:         archive,
	}
	dialOpts := DialOptions{
		SocketPath:  sock,
		ExpectedUID: rec.UID,
		ExpectedGID: rec.GID,
		CallerUID:   callerUID,
	}
	if hasHooks {
		dialOpts.VerifyPeer = hooks.VerifyPeer
		dialOpts.VerifyWorkerCred = hooks.VerifyWorkerCred
	}
	resp, err := SendOverSocket(ctx, dialOpts, env)
	if err != nil {
		return PublicCheckResult{}, &kukupolicy.Error{
			Code:    "CHECK_USER_UNAVAILABLE",
			Message: err.Error(),
			Fix:     "ensure the dedicated check-user socket service is running and matches `kuku check-user audit --user " + policy.User + "`",
		}
	}
	if !resp.OK {
		code := resp.Code
		if code == "" {
			code = "CHECK_USER_EXECUTION_FAILED"
		}
		return PublicCheckResult{}, &kukupolicy.Error{
			Code:    code,
			Message: resp.Error,
			Fix:     "inspect the dedicated check-user worker error and rerun",
		}
	}
	var result PublicCheckResult
	if err := json.Unmarshal(resp.ResultRaw, &result); err != nil {
		return PublicCheckResult{}, fmt.Errorf("decode public check-user result: %w", err)
	}
	return result, nil
}
