// Package bundle binds every tracked candidate byte before qualification transport.
// It reads Git objects, never a working copy, and never omits a denied path.
package bundle

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/gitobject"
	"github.com/prismyard/kukunochi/internal/readwork"
	"github.com/prismyard/kukunochi/internal/timing"
)

const (
	Schema           = "bifrost.guard-bundle-manifest.v1"
	MaxPaths         = 250000
	MaxManifestBytes = 64 << 20
	MaxPathBytes     = 4096
	maxTreeRecord    = MaxPathBytes + 256
)

var ErrBundle = errors.New("qualification bundle refused")

type DeniedPathError struct{ Paths []string }

func (e *DeniedPathError) Error() string { return "QUALIFY_DENY_PATH: " + strings.Join(e.Paths, ", ") }

type Entry struct {
	Path   string `json:"path"`
	Mode   string `json:"mode"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}

type Manifest struct {
	Schema  string  `json:"schema"`
	Commit  string  `json:"commit"`
	Tree    string  `json:"tree"`
	Paths   int     `json:"paths"`
	Bytes   int64   `json:"bytes"`
	Entries []Entry `json:"entries"`
}

type objectEntry struct {
	Entry
	object string
}

// Bundle has no mutable exported state. Its manifest commits to the complete
// ls-tree result; source object IDs are retained only for a verified export.
type Bundle struct {
	gitDir    string
	env       []string
	commit    string
	tree      string
	entries   []objectEntry
	canonical string
	digest    string
	byteCount int64
}

func (b *Bundle) Digest() string {
	if b == nil {
		return ""
	}
	return b.digest
}
func (b *Bundle) Commit() string {
	if b == nil {
		return ""
	}
	return b.commit
}
func (b *Bundle) Tree() string {
	if b == nil {
		return ""
	}
	return b.tree
}
func (b *Bundle) PathCount() int {
	if b == nil {
		return 0
	}
	return len(b.entries)
}
func (b *Bundle) ByteCount() int64 {
	if b == nil {
		return 0
	}
	return b.byteCount
}
func (b *Bundle) CanonicalManifest() []byte {
	if b == nil {
		return nil
	}
	return []byte(b.canonical)
}

func hexID(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, c := range []byte(s) {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func safePath(s string) bool {
	if s == "" || len(s) > MaxPathBytes || !utf8.ValidString(s) || strings.ContainsRune(s, 0) || strings.HasPrefix(s, "/") {
		return false
	}
	for _, part := range strings.Split(s, "/") {
		if part == "" || part == "." || part == ".." || part == ".git" || part == ".jj" {
			return false
		}
	}
	return path.Clean(s) == s
}

// PublisherNamePolicyRevision identifies the inherited hard-denial name rule.
// Evidence is ordinary source. The four supported configuration locations also
// require the shared content policy; a manifest alone cannot prove their bytes.
const PublisherNamePolicyRevision = "c2d75cd345fa2d7ea65256632a76ff332826f7c4"

// DeniedPath translates exclude_reasons in the pinned publisher. Unlike that
// mirror's exclusion, a hit refuses this whole-tree bundle; no byte is omitted.
func DeniedPath(p string) bool {
	parts := strings.Split(p, "/")
	for _, part := range parts[:len(parts)-1] {
		switch strings.ToLower(part) {
		case ".cargo", ".vscode":
			if selectedConfiguration(p) == "" {
				return true
			}
		case ".jj", ".git", "target", "cargo-target", ".fingerprint", ".claude":
			return true
		}
	}
	base := strings.ToLower(parts[len(parts)-1])
	for _, suffix := range []string{".gguf", ".safetensors", ".ggml", ".onnx"} {
		if strings.HasSuffix(base, suffix) {
			return true
		}
	}
	if base == "openclaw.json" || base == ".mcp.json" && selectedConfiguration(p) == "" {
		return true
	}
	if !strings.HasSuffix(base, ".example") && !strings.HasSuffix(base, ".sample") {
		switch base {
		case "id_rsa", "id_ecdsa", "id_ed25519", "id_dsa", ".env", ".netrc", "_netrc", ".pgpass", ".git-credentials", ".htpasswd", "credentials.json":
			return true
		}
		if strings.HasPrefix(base, "id_") && strings.HasSuffix(base, "_sk") || strings.HasPrefix(base, ".env.") {
			return true
		}
		for _, suffix := range []string{".pem", ".key", ".p12", ".pfx", ".keystore", ".jks", ".ppk", ".kdbx"} {
			if strings.HasSuffix(base, suffix) {
				return true
			}
		}
	}
	lower := strings.ToLower(p)
	for _, tail := range []string{".aws/credentials", ".docker/config.json", ".kube/config"} {
		if lower == tail || strings.HasSuffix(lower, "/"+tail) {
			return true
		}
	}
	return false
}

func gitEnvironment(env []string) []string {

	out := []string{}
	for _, s := range env {
		key, _, _ := strings.Cut(s, "=")
		if !strings.HasPrefix(key, "GIT_") {
			out = append(out, s)
		}
	}
	return append(out, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_NO_REPLACE_OBJECTS=1", "GIT_OPTIONAL_LOCKS=0", "LC_ALL=C")
}

func Build(ctx context.Context, gitDir, commit string, env []string) (result *Bundle, resultErr error) {
	defer timing.Start(ctx, "qualification.bundle")()
	if !filepath.IsAbs(gitDir) || !hexID(commit, 40) {
		return nil, fmt.Errorf("%w: exact Git directory and commit required", ErrBundle)
	}
	store, err := gitobject.Open(gitDir)
	if err != nil {
		return nil, fmt.Errorf("%w: object store: %v", ErrBundle, err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			result = nil
			resultErr = errors.Join(resultErr, fmt.Errorf("%w: object store: %v", ErrBundle, err))
		}
	}()
	candidate, err := store.Commit(ctx, commit)
	if err != nil {
		return nil, fmt.Errorf("%w: candidate is not a commit: %v", ErrBundle, err)
	}
	tree := candidate.Tree
	entries, err := store.Entries(ctx, tree)
	if err != nil {
		return nil, fmt.Errorf("%w: candidate tree unavailable: %v", ErrBundle, err)
	}
	rows := make([]objectEntry, 0, len(entries))
	for _, entry := range entries {
		if !safePath(entry.Path) || entry.Kind != "blob" || entry.Mode != "100644" && entry.Mode != "100755" && entry.Mode != "120000" {
			return nil, fmt.Errorf("%w: unsupported tracked entry %q", ErrBundle, entry.Path)
		}
		rows = append(rows, objectEntry{Entry: Entry{Path: entry.Path, Mode: entry.Mode}, object: entry.ID})
	}
	denied := []string{}
	for _, row := range rows {
		if DeniedPath(row.Path) {
			denied = append(denied, row.Path)
		}
	}
	if len(denied) != 0 {
		return nil, &DeniedPathError{Paths: denied}
	}
	m := Manifest{Schema: Schema, Commit: commit, Tree: tree, Paths: len(rows), Entries: make([]Entry, 0, len(rows))}
	// Read Git objects serially, then scan bounded batches concurrently. A
	// single object may exceed the batch budget, but at most one such object
	// is held alongside the preceding batch; we never multiply the object
	// store's per-object memory bound by the worker count.
	const batchBytes = 32 << 20
	const batchEntries = 256
	type pendingBlob struct {
		index int
		data  []byte
	}
	pending := make([]pendingBlob, 0, batchEntries)
	pendingBytes := 0
	flush := func() error {
		err := readwork.Each(ctx, readwork.MaxWorkers, len(pending), func(ctx context.Context, i int) (Entry, error) {
			blob := pending[i]
			entry := rows[blob.index].Entry
			if _, err := validateContentBytes(ctx, entry, blob.data); err != nil {
				return Entry{}, err
			}
			entry.Bytes = int64(len(blob.data))
			sum := sha256.Sum256(blob.data)
			entry.SHA256 = hex.EncodeToString(sum[:])
			return entry, nil
		}, func(i int, entry Entry) error {
			if entry.Bytes > math.MaxInt64-m.Bytes {
				return fmt.Errorf("%w: byte total overflow", ErrBundle)
			}
			rows[pending[i].index].Entry = entry
			m.Bytes += entry.Bytes
			m.Entries = append(m.Entries, entry)
			return nil
		})
		clear(pending)
		pending = pending[:0]
		pendingBytes = 0
		return err
	}
	for i := range rows {
		object, err := store.Read(ctx, rows[i].object)
		if err != nil || object.Kind != "blob" {
			if err := flush(); err != nil {
				return nil, err
			}
			return nil, fmt.Errorf("%w: tracked blob unavailable", ErrBundle)
		}
		if len(pending) != 0 && len(object.Data) > batchBytes-pendingBytes {
			if err := flush(); err != nil {
				return nil, err
			}
		}
		pending = append(pending, pendingBlob{index: i, data: object.Data})
		pendingBytes += len(object.Data)
		if len(pending) == batchEntries || pendingBytes >= batchBytes {
			if err := flush(); err != nil {
				return nil, err
			}
		}
	}
	if err := flush(); err != nil {
		return nil, err
	}
	raw, err := canonicalManifest(m)
	if err != nil {
		return nil, err
	}
	d := sha256.Sum256(raw)
	return &Bundle{gitDir: gitDir, env: append([]string{}, env...), commit: commit, tree: tree, entries: rows, canonical: string(raw), digest: hex.EncodeToString(d[:]), byteCount: m.Bytes}, nil
}

func readTree(r *bufio.Reader) ([]objectEntry, error) {
	rows := []objectEntry{}
	for {
		raw, err := r.ReadSlice(0)
		if err == io.EOF && len(raw) == 0 {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%w: oversized or incomplete ls-tree row", ErrBundle)
		}
		header, name, ok := bytes.Cut(raw[:len(raw)-1], []byte{'\t'})
		fields := strings.Fields(string(header))
		if !ok || len(fields) != 4 || !safePath(string(name)) || !hexID(fields[2], 40) {
			return nil, fmt.Errorf("%w: malformed ls-tree row %q", ErrBundle, name)
		}
		if fields[1] != "blob" || fields[0] != "100644" && fields[0] != "100755" && fields[0] != "120000" {
			return nil, fmt.Errorf("%w: unsupported tracked entry %q", ErrBundle, name)
		}
		n, err := strconv.ParseInt(fields[3], 10, 64)
		if err != nil || n < 0 || strconv.FormatInt(n, 10) != fields[3] {
			return nil, fmt.Errorf("%w: invalid blob length", ErrBundle)
		}
		rows = append(rows, objectEntry{Entry: Entry{Path: string(name), Mode: fields[0], Bytes: n}, object: fields[2]})
		if len(rows) > MaxPaths {
			return nil, fmt.Errorf("%w: tracked path limit", ErrBundle)
		}
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Path < rows[j].Path })
	seen := map[string]bool{}
	for _, r := range rows {
		if seen[r.Path] {
			return nil, fmt.Errorf("%w: duplicate tracked path", ErrBundle)
		}
		for dir := path.Dir(r.Path); dir != "."; dir = path.Dir(dir) {
			if seen[dir] {
				return nil, fmt.Errorf("%w: tracked file-directory collision", ErrBundle)
			}
		}
		seen[r.Path] = true
	}
	return rows, nil
}

func canonicalManifest(m Manifest) ([]byte, error) {
	if m.Schema != Schema || !hexID(m.Commit, 40) || !hexID(m.Tree, 40) || m.Paths != len(m.Entries) || len(m.Entries) > MaxPaths || m.Entries == nil {
		return nil, fmt.Errorf("%w: manifest identity or path count", ErrBundle)
	}
	var total int64
	seen := map[string]bool{}
	for i, r := range m.Entries {
		if !safePath(r.Path) || DeniedPath(r.Path) || !hexID(r.SHA256, 64) || r.Bytes < 0 || r.Bytes > math.MaxInt64-total || i > 0 && m.Entries[i-1].Path >= r.Path || r.Mode != "100644" && r.Mode != "100755" && r.Mode != "120000" {
			return nil, fmt.Errorf("%w: invalid manifest entry %q", ErrBundle, r.Path)
		}
		if selectedConfiguration(r.Path) != "" && r.Mode != "100644" {
			return nil, fmt.Errorf("%w: configuration mode %q", ErrBundle, r.Path)
		}
		for d := path.Dir(r.Path); d != "."; d = path.Dir(d) {
			if seen[d] {
				return nil, fmt.Errorf("%w: manifest path collision", ErrBundle)
			}
		}
		seen[r.Path] = true
		total += r.Bytes
	}
	if total != m.Bytes {
		return nil, fmt.Errorf("%w: manifest byte count", ErrBundle)
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	raw = append(raw, '\n')
	if len(raw) > MaxManifestBytes {
		return nil, fmt.Errorf("%w: manifest byte bound", ErrBundle)
	}
	return raw, nil
}

func DecodeManifest(raw []byte) (Manifest, error) {
	var m Manifest
	if len(raw) > MaxManifestBytes {
		return m, fmt.Errorf("%w: manifest byte bound", ErrBundle)
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&m); err != nil {
		return m, fmt.Errorf("%w: manifest decode: %v", ErrBundle, err)
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		return m, fmt.Errorf("%w: manifest trailing data", ErrBundle)
	}
	canon, err := canonicalManifest(m)
	if err != nil {
		return m, err
	}
	if !bytes.Equal(canon, raw) {
		return m, fmt.Errorf("%w: noncanonical manifest", ErrBundle)
	}
	return m, nil
}

type blobStream struct {
	store  *gitobject.Store
	ctx    context.Context
	closed bool
}

func openBlobs(ctx context.Context, gitDir string, env []string) (*blobStream, error) {
	store, err := gitobject.Open(gitDir)
	if err != nil {
		return nil, err
	}
	return &blobStream{store: store, ctx: ctx}, nil
}
func (s *blobStream) copy(id string, n int64, out io.Writer) error {
	object, err := s.store.Read(s.ctx, id)
	if err != nil || object.Kind != "blob" || int64(len(object.Data)) != n {
		return fmt.Errorf("%w: blob header mismatch", ErrBundle)
	}
	wrote, err := io.Copy(out, contextBlobReader{s.ctx, bytes.NewReader(object.Data)})
	if err != nil || wrote != n {
		return fmt.Errorf("%w: incomplete blob: %v", ErrBundle, err)
	}
	return nil
}

type contextBlobReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r contextBlobReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(p)
}

func (s *blobStream) close() error {
	if s.closed {
		return nil
	}
	s.closed = true
	if err := s.store.Close(); err != nil {
		return fmt.Errorf("%w: blob reader: %v", ErrBundle, err)
	}
	return nil
}

func (b *Bundle) WriteArchive(ctx context.Context, w io.Writer) (resultErr error) {
	if b == nil {
		return ErrBundle
	}
	s, err := openBlobs(ctx, b.gitDir, b.env)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, s.close()) }()
	t := tar.NewWriter(w)
	const maxPrefetchBlob = 8 << 20
	workers := min(runtime.GOMAXPROCS(0), 8)
	err = readwork.Each(ctx, workers, len(b.entries), func(ctx context.Context, i int) ([]byte, error) {
		r := b.entries[i]
		if r.Bytes > maxPrefetchBlob {
			return nil, nil
		}
		object, err := s.store.Read(ctx, r.object)
		if err != nil || object.Kind != "blob" || int64(len(object.Data)) != r.Bytes {
			return nil, fmt.Errorf("%w: blob header mismatch", ErrBundle)
		}
		sum := sha256.Sum256(object.Data)
		if hex.EncodeToString(sum[:]) != r.SHA256 {
			return nil, fmt.Errorf("%w: export blob changed %q", ErrBundle, r.Path)
		}
		return object.Data, nil
	}, func(i int, data []byte) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		r := b.entries[i]
		h := &tar.Header{Name: r.Path, Mode: 0644, Size: r.Bytes, Typeflag: tar.TypeReg, ModTime: time.Unix(0, 0), Format: tar.FormatPAX}
		if r.Mode == "100755" {
			h.Mode = 0755
		}

		if r.Mode == "120000" {
			h.Mode = 0777
		}
		if err := t.WriteHeader(h); err != nil {
			return err
		}
		if data != nil {
			n, err := t.Write(data)
			if err != nil || int64(n) != r.Bytes {
				return fmt.Errorf("%w: incomplete blob: %v", ErrBundle, err)
			}
			return nil
		}
		sum := sha256.New()
		if err := s.copy(r.object, r.Bytes, io.MultiWriter(t, sum)); err != nil {
			return err
		}
		if hex.EncodeToString(sum.Sum(nil)) != r.SHA256 {
			return fmt.Errorf("%w: export blob changed %q", ErrBundle, r.Path)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if err := t.Close(); err != nil {
		return err
	}
	return s.close()
}

type Exported struct {
	ArchivePath  string
	ManifestPath string
}

func (b *Bundle) Export(ctx context.Context, directory string) (Exported, error) {
	var result Exported
	if b == nil || !filepath.IsAbs(directory) {
		return result, ErrBundle
	}
	if err := os.MkdirAll(directory, 0700); err != nil {
		return result, err
	}
	result = Exported{ArchivePath: filepath.Join(directory, b.digest+".tar"), ManifestPath: filepath.Join(directory, b.digest+".manifest.json")}
	if err := publish(ctx, directory, result.ManifestPath, func(w io.Writer) error { _, err := w.Write([]byte(b.canonical)); return err }); err != nil {
		return Exported{}, err
	}
	if err := publish(ctx, directory, result.ArchivePath, func(w io.Writer) error { return b.WriteArchive(ctx, w) }); err != nil {
		return Exported{}, err
	}
	return result, nil
}

func publish(ctx context.Context, directory, final string, write func(io.Writer) error) error {
	f, err := os.CreateTemp(directory, ".bundle-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err := write(f); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Chmod(0444); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Link(f.Name(), final); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return err
		}
		if err := sameRegularFile(f.Name(), final); err != nil {
			return err
		}
	}
	d, err := os.Open(directory)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
func sameRegularFile(a, b string) error {
	info, err := os.Lstat(b)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0444 {
		return fmt.Errorf("%w: immutable export collision", ErrBundle)
	}
	left, err := os.Open(a)
	if err != nil {
		return err
	}
	defer left.Close()
	right, err := os.OpenFile(b, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer right.Close()
	opened, err := right.Stat()
	if err != nil || !opened.Mode().IsRegular() || opened.Mode().Perm() != 0444 {
		return fmt.Errorf("%w: immutable export type changed", ErrBundle)
	}
	la, lb := sha256.New(), sha256.New()
	na, ea := io.Copy(la, left)
	nb, eb := io.Copy(lb, right)
	if ea != nil || eb != nil || na != nb || !bytes.Equal(la.Sum(nil), lb.Sum(nil)) {
		return fmt.Errorf("%w: immutable export content collision", ErrBundle)
	}
	return nil
}

type limitedWriter struct {
	writer    io.Writer
	remaining int64
}

func (w *limitedWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > w.remaining {
		return 0, fmt.Errorf("%w: bounded Git result", ErrBundle)
	}
	n, err := w.writer.Write(p)
	w.remaining -= int64(n)
	return n, err
}
