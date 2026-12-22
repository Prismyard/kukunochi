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
	"strings"

	"github.com/prismyard/kukunochi/internal/state"
)

const (
	TransportSchema = "kuku.check-user-transport.v1"

	MaxMetaBytes     = 1 << 20
	MaxRequestBytes  = 4 << 20
	MaxManifestBytes = 4 << 20
	MaxArchiveBytes  = 128 << 20
	MaxResponseBytes = 16 << 20
)

var wireMagic = []byte{'K', 'U', 'K', 'U', 'C', 'U', '0', '1'}

type EnvelopeMeta struct {
	Schema             string   `json:"schema"`
	RequestSHA256      string   `json:"request_sha256"`
	CheckIDs           []string `json:"check_ids"`
	SetuidRequested    bool     `json:"setuid_requested,omitempty"`
	RunnerRequestBytes int      `json:"runner_request_bytes"`
	ManifestBytes      int      `json:"manifest_bytes"`
	ArchiveBytes       int      `json:"archive_bytes"`
}

type Envelope struct {
	RequestSHA256   string
	CheckIDs        []string
	SetuidRequested bool
	RunnerRequest   []byte
	Manifest        []byte
	Archive         []byte
}

type Response struct {
	Schema    string `json:"schema"`
	OK        bool   `json:"ok"`
	Code      string `json:"code,omitempty"`
	Error     string `json:"error,omitempty"`
	ResultRaw []byte `json:"result_raw,omitempty"`
}

type PeerCred struct {
	PID int
	UID int
	GID int
}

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

func ReadResponse(r io.Reader) (Response, error) {
	magic := make([]byte, len(wireMagic))
	if _, err := io.ReadFull(r, magic); err != nil {
		return Response{}, fmt.Errorf("read response header: %w", err)
	}
	if !bytes.Equal(magic, wireMagic) {
		return Response{}, errors.New("invalid check-user response magic")
	}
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

type DialOptions struct {
	SocketPath  string
	ExpectedUID int
	ExpectedGID int
	CallerUID   int

	VerifyPeer func(*net.UnixConn) error
}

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

	if opts.VerifyPeer != nil {
		if err := opts.VerifyPeer(conn); err != nil {
			return Response{}, err
		}
	} else {
		cred, err := ReadPeerCred(conn)
		if err != nil {
			return Response{}, fmt.Errorf("read check-user peer credentials: %w", err)
		}
		if err := VerifyPeerCred(cred, opts.ExpectedUID, opts.ExpectedGID, opts.CallerUID); err != nil {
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

