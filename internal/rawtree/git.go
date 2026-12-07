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

func ResolveTree(ctx context.Context, directory, commit string) (string, error) {
	return gitobject.ResolveTree(ctx, directory, commit)
}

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
	commit, err := store.Commit(ctx, reader.options.Commit)
	if err != nil {
		return nil, nil, refuse("could not read the expected raw Git object tree")
	}
	rows, err := store.Entries(ctx, commit.Tree)
	if err != nil {
		return nil, nil, refuse("could not read the expected raw Git object tree")
	}
	entries := make(map[string]treeEntry)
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
	store            *gitobject.Store
	ctx              context.Context
	stdout           *bytes.Reader
	expected, actual []byte
	closed           bool
}

func (reader gitReader) blobs(ctx context.Context) (*blobReader, error) {
	store, err := gitobject.Open(reader.options.GitDir)
	if err != nil {
		return nil, refuse("raw Git object reader is unavailable")
	}
	return &blobReader{store: store, ctx: ctx, expected: make([]byte, chunkSize), actual: make([]byte, chunkSize)}, nil
}

func (reader *blobReader) begin(id string) (int64, error) {
	object, err := reader.store.Read(reader.ctx, id)
	if err != nil || object.Kind != "blob" {
		return 0, refuse("raw Git object reader did not return the expected blob")
	}
	reader.stdout = bytes.NewReader(object.Data)
	return int64(len(object.Data)), nil
}

func (reader *blobReader) finish() error {
	if reader.stdout == nil || reader.stdout.Len() != 0 {
		return refuse("raw Git object stream ended unexpectedly")
	}
	return reader.ctx.Err()
}

func (reader *blobReader) compareFile(id string, file *os.File, relative string) (uint64, error) {
	size, err := reader.begin(id)
	if err != nil {
		return 0, err
	}
	for remaining := size; remaining != 0; {
		if reader.ctx.Err() != nil {
			return 0, refuse("raw Git object reader failed")
		}
		length := int(min(int64(chunkSize), remaining))
		if _, err := io.ReadFull(reader.stdout, reader.expected[:length]); err != nil {
			return 0, refuse("raw Git object stream ended unexpectedly")
		}
		if _, err := io.ReadFull(file, reader.actual[:length]); err != nil || !bytes.Equal(reader.expected[:length], reader.actual[:length]) {
			return 0, refuse("raw bytes differ: %s", bytesRepr(relative))
		}
		remaining -= int64(length)
	}
	count, readErr := file.Read(reader.actual[:1])
	if count != 0 {
		return 0, refuse("regular file is longer than its raw blob: %s", bytesRepr(relative))
	}
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return 0, refuse("raw bytes differ: %s", bytesRepr(relative))
	}
	if err := reader.finish(); err != nil {
		return 0, err
	}
	return uint64(size), nil
}

func (reader *blobReader) close(abort bool) error {
	if reader.closed {
		return nil
	}
	reader.closed = true
	err := reader.store.Close()
	if !abort && (err != nil || reader.ctx.Err() != nil) {
		return refuse("raw Git object reader failed")
	}
	return nil
}

