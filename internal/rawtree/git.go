package rawtree

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"strings"

	"github.com/prismyard/kukunochi/internal/gitobject"
)

const (
	chunkSize = 64 << 10
)

type gitReader struct{ options Options }

// ResolveTree reads an exact immutable commit without consulting Git tooling.
func ResolveTree(ctx context.Context, directory, commit string) (string, error) {
	return gitobject.ResolveTree(ctx, directory, commit)
}

// ReadCommit preserves the stored tree and ordered parent identities.
func ReadCommit(ctx context.Context, directory, commit string) (gitobject.Commit, error) {
	store, err := gitobject.Open(directory)
	if err != nil {
		return gitobject.Commit{}, err
	}
	facts, err := store.Commit(ctx, commit)
	err = errors.Join(err, store.Close())
	if err != nil {
		return gitobject.Commit{}, err
	}
	return facts, nil
}

func fullCommit(value string) bool {
	return len(value) == 40 && strings.Trim(value, "0123456789abcdef") == ""
}

func (reader gitReader) tree(ctx context.Context, excluded map[string]bool) (result map[string]treeEntry, resultDirectories map[string]bool, resultErr error) {
	if !fullCommit(reader.options.Commit) {
		return nil, nil, refuse("expected commit is not a full lowercase hexadecimal Git ID")
	}
	store, err := gitobject.Open(reader.options.GitDir)
	if err != nil {
		return nil, nil, refuse("could not read the expected raw Git object tree")
	}
	defer func() {
		if err := store.Close(); err != nil {
			result, resultDirectories = nil, nil
			resultErr = errors.Join(resultErr, refuse("could not read the expected raw Git object tree: %v", err))
		}
	}()
	return reader.treeWithStore(ctx, store, excluded)
}

func (reader gitReader) treeWithStore(ctx context.Context, store *gitobject.Store, excluded map[string]bool) (map[string]treeEntry, map[string]bool, error) {
	if !fullCommit(reader.options.Commit) {
		return nil, nil, refuse("expected commit is not a full lowercase hexadecimal Git ID")
	}
	commit, err := store.Commit(ctx, reader.options.Commit)
	if err != nil {
		return nil, nil, refuse("could not read the expected raw Git object tree")
	}
	rows, err := store.Entries(ctx, commit.Tree)
	if err != nil {
		return nil, nil, refuse("could not read the expected raw Git object tree")
	}
	entries := make(map[string]treeEntry, len(rows))
	directories := make(map[string]bool)
	for _, row := range rows {
		name := row.Path
		parts := strings.Split(name, "/")
		valid := name != "" && !excluded[parts[0]]
		for _, part := range parts {
			valid = valid && part != "" && part != "." && part != ".."
		}
		if !valid {
			return nil, nil, refuse("expected tree names a reserved or invalid path: %s", bytesRepr(name))
		}
		if row.Kind != "blob" || row.Mode != "100644" && row.Mode != "100755" && row.Mode != "120000" {
			return nil, nil, refuse("expected tree has an unsupported entry: mode=%s type=%s path=%s", bytesRepr(row.Mode), bytesRepr(row.Kind), bytesRepr(name))
		}
		if _, present := entries[name]; present {
			return nil, nil, refuse("expected tree repeats a path: %s", bytesRepr(name))
		}
		entries[name] = treeEntry{mode: row.Mode, id: row.ID}
		for depth := 1; depth < len(parts); depth++ {
			directories[strings.Join(parts[:depth], "/")] = true
		}
	}
	for directory := range directories {
		if _, collision := entries[directory]; collision {
			return nil, nil, refuse("expected tree contains a file-directory path collision")
		}
	}
	return entries, directories, nil
}

type blobReader struct {
	store  *gitobject.Store
	ctx    context.Context
	actual []byte
	owned  bool
	closed bool
}

func newBlobReader(ctx context.Context, store *gitobject.Store) *blobReader {
	return &blobReader{store: store, ctx: ctx, actual: make([]byte, chunkSize)}
}

func (reader gitReader) blobs(ctx context.Context) (*blobReader, error) {
	store, err := gitobject.Open(reader.options.GitDir)
	if err != nil {
		return nil, refuse("raw Git object reader is unavailable")
	}
	return &blobReader{store: store, ctx: ctx, actual: make([]byte, chunkSize), owned: true}, nil
}

func (reader *blobReader) begin(id string) (int64, error) {
	data, err := reader.readBlob(id)
	if err != nil {
		return 0, err
	}
	return int64(len(data)), nil
}

func (reader *blobReader) close(abort bool) error {
	if !reader.owned || reader.closed {
		return nil
	}
	reader.closed = true
	err := reader.store.Close()
	if !abort && (err != nil || reader.ctx.Err() != nil) {
		return refuse("raw Git object reader failed")
	}
	return nil
}

func (reader *blobReader) readBlob(id string) ([]byte, error) {
	object, err := reader.store.Read(reader.ctx, id)
	if err != nil || object.Kind != "blob" {
		return nil, refuse("raw Git object reader did not return the expected blob")
	}
	return object.Data, nil
}

func (reader *blobReader) compareFile(id string, file *os.File, relative string) (uint64, error) {
	expected, err := reader.readBlob(id)
	if err != nil {
		return 0, err
	}
	for offset := 0; offset < len(expected); {
		if reader.ctx.Err() != nil {
			return 0, refuse("raw Git object reader failed")
		}
		length := min(chunkSize, len(expected)-offset)
		if _, err := io.ReadFull(file, reader.actual[:length]); err != nil || !bytes.Equal(expected[offset:offset+length], reader.actual[:length]) {
			return 0, refuse("raw bytes differ: %s", bytesRepr(relative))
		}
		offset += length
	}
	count, readErr := file.Read(reader.actual[:1])
	if count != 0 {
		return 0, refuse("regular file is longer than its raw blob: %s", bytesRepr(relative))
	}
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return 0, refuse("raw bytes differ: %s", bytesRepr(relative))
	}
	if err := reader.ctx.Err(); err != nil {
		return 0, err
	}
	return uint64(len(expected)), nil
}
