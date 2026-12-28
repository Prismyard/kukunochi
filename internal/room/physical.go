package room

import (
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"github.com/prismyard/kukunochi/internal/state"
	"github.com/prismyard/kukunochi/internal/sysport"
)

// Reclaim deliberately rejects gitlinks. Landing's rawtree checker has a
// different contract and is not changed by reclaim's payload-removal rules.
type Tracked struct {
	Mode string `json:"mode"`
	Blob string `json:"blob"`
}
type Physical struct {
	Kind        string `json:"kind"`
	Fingerprint string `json:"fingerprint"`
	Entries     int    `json:"entries"`
	Bytes       int64  `json:"bytes"`
}

func blobID(data []byte) string {
	h := sha1.New()
	fmt.Fprintf(h, "blob %d\x00", len(data))
	h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}
func physicalRoot(path string) (*os.Root, os.FileInfo, error) {
	if len(path) > 4096 || !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, nil, errors.New("noncanonical room root")
	}
	return state.OpenReadRoot(path)
}

func validateTracked(expected map[string]Tracked) error {
	if len(expected) > 1_000_000 {
		return errors.New("tracked entry bound")
	}
	for p, v := range expected {
		if len(p) == 0 || len(p) > 4096 || p == "." || p == ".." || strings.ContainsRune(p, 0) || filepath.Clean(p) != p || filepath.IsAbs(p) || strings.HasPrefix(p, "../") || p == ".jj" || strings.HasPrefix(p, ".jj/") || !state.Hex(v.Blob, 40) {
			return errors.New("unsafe tracked path")
		}
		components := strings.Split(p, "/")
		if len(components) > 128 {
			return errors.New("tracked depth bound")
		}
		for _, component := range components {
			if component == ".." || len(component) > 255 {
				return errors.New("unsafe tracked component")
			}
		}
		switch v.Mode {
		case "100644", "100755", "120000":
		case "160000":
			return errors.New("STRONGER_GO_GITLINK_HOLD")
		default:
			return errors.New("unsupported tracked mode")
		}
	}
	return nil
}

// sameMetadata includes ctime so restored mtime and inode-preserving metadata
// rewrites do not pass a sampled identity check. No stat result replaces bytes.
func sameMetadata(a, b os.FileInfo) bool {
	if a == nil || b == nil || !os.SameFile(a, b) || a.Size() != b.Size() || a.Mode() != b.Mode() || !a.ModTime().Equal(b.ModTime()) {
		return false
	}
	x, xok := a.Sys().(*syscall.Stat_t)
	y, yok := b.Sys().(*syscall.Stat_t)
	return xok && yok && x.Uid == y.Uid && x.Gid == y.Gid && x.Nlink == y.Nlink && sysport.Ctim(x) == sysport.Ctim(y) && sysport.Mtim(x) == sysport.Mtim(y)
}
func InspectPhysical(path string, expected map[string]Tracked, bare bool) (Physical, error) {
	if err := validateTracked(expected); err != nil {
		return Physical{}, err
	}
	root, before, e := physicalRoot(path)
	if e != nil {
		return Physical{}, e
	}
	defer root.Close()
	directories := map[string]bool{}
	for p, v := range expected {
		_ = v
		for d := filepath.Dir(p); d != "."; d = filepath.Dir(d) {
			directories[d] = true
		}
	}
	seen := map[string]bool{}
	directorySamples := map[string]os.FileInfo{}
	var wrapper os.FileInfo
	rows := []string{}
	result := Physical{}
	e = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if p == "." {
			return nil
		}
		if p == ".jj" {
			info, e := root.Lstat(p)
			if e != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
				return errors.New("invalid .jj wrapper")
			}
			wrapper = info
			return fs.SkipDir
		}
		info, e := root.Lstat(p)
		if e != nil {
			return e
		}
		if info.IsDir() {
			if bare || !directories[p] {
				return fmt.Errorf("extra directory %s", p)
			}
			rows = append(rows, p+"\x00dir")
			directorySamples[p] = info
			return nil
		}
		tracked, ok := expected[p]
		if bare || !ok {
			return fmt.Errorf("extra payload %s", p)
		}
		seen[p] = true
		var raw []byte
		switch tracked.Mode {
		case "120000":
			if info.Mode()&os.ModeSymlink == 0 {
				return fmt.Errorf("symlink type mismatch %s", p)
			}
			target, e := root.Readlink(p)
			if e != nil {
				return e
			}
			raw = []byte(target)
		case "100644", "100755":
			if !info.Mode().IsRegular() {
				return fmt.Errorf("special or mismatching entry %s", p)
			}
			if (info.Mode().Perm()&0111 != 0) != (tracked.Mode == "100755") {
				return fmt.Errorf("mode mismatch %s", p)
			}
			file, e := root.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
			if e != nil {
				return e
			}
			opened, se := file.Stat()
			if se != nil || !sameMetadata(info, opened) {
				file.Close()
				return errors.New("file swapped before read")
			}
			h := sha1.New()
			fmt.Fprintf(h, "blob %d\x00", opened.Size())
			n, re := io.Copy(h, file)
			after, ae := file.Stat()
			ce := file.Close()
			named, ne := root.Lstat(p)
			if re != nil || ae != nil || ce != nil || ne != nil || !sameMetadata(info, after) || !sameMetadata(after, named) || n != info.Size() {
				return errors.New("tracked entry changed during comparison")
			}
			if hex.EncodeToString(h.Sum(nil)) != tracked.Blob {
				return fmt.Errorf("byte mismatch %s", p)
			}
			result.Bytes += n
			rows = append(rows, p+"\x00"+tracked.Mode+"\x00"+tracked.Blob)
			result.Entries++
			return nil
		default:
			return errors.New("unsupported tracked mode")
		}
		after, e := root.Lstat(p)
		if e != nil || !sameMetadata(info, after) || blobID(raw) != tracked.Blob {
			return fmt.Errorf("symlink bytes mismatch %s", p)
		}
		result.Bytes += int64(len(raw))
		result.Entries++
		rows = append(rows, p+"\x00"+tracked.Mode+"\x00"+tracked.Blob)
		return nil
	})
	if e != nil {
		return Physical{}, e
	}
	if !bare && len(seen) != len(expected) {
		return Physical{}, errors.New("missing tracked payload")
	}
	currentWrapper, wrapperErr := root.Lstat(".jj")
	if wrapper == nil || wrapperErr != nil || !sameMetadata(wrapper, currentWrapper) {
		return Physical{}, errors.New("missing or changed .jj wrapper")
	}
	for name, sample := range directorySamples {
		named, err := root.Lstat(name)
		if err != nil || !sameMetadata(sample, named) {
			return Physical{}, errors.New("directory identity or metadata changed")
		}
	}
	checkRoot, named, e := state.OpenReadRoot(path)
	if e == nil {
		checkRoot.Close()
	}
	opened, oe := root.Stat(".")
	if e != nil || oe != nil || !sameMetadata(before, named) || !sameMetadata(named, opened) {
		return Physical{}, errors.New("root changed during walk")
	}
	sort.Strings(rows)
	result.Fingerprint = state.Digest([]byte(strings.Join(rows, "\n")))
	result.Kind = "TREE_MATCH"
	if bare {
		result.Kind = "ONLY_JJ"
	}
	return result, nil
}

// PhysicalInventory is read-only and bounded; exceeding either bound yields
// UNKNOWN, never a truncated or zero inventory. Ignored/special entries remain
// visible evidence. No sparse operation or automatic snapshot is reachable.
func PhysicalInventory(path string, maxEntries int, maxBytes int64) (string, error) {
	root, before, err := physicalRoot(path)
	if err != nil {
		return "", err
	}
	defer root.Close()
	rows := []string{}
	entries := 0
	var bytesRead int64
	err = fs.WalkDir(root.FS(), ".", func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if name == ".jj" {
			return fs.SkipDir
		}
		info, err := root.Lstat(name)
		if err != nil {
			return err
		}
		identity, err := fileIdentity(info)
		if err != nil {
			return err
		}
		encoded, err := state.Encode(identity)
		if err != nil {
			return err
		}
		entries++
		if entries > maxEntries {
			return errors.New("inventory entry bound")
		}
		row := name + "\x00" + string(encoded)
		if info.Mode().IsRegular() {
			raw, _, err := readBoundRegular(root, name, maxBytes-bytesRead)
			if err != nil {
				return err
			}
			bytesRead += int64(len(raw))
			row += state.Digest(raw)
		} else if info.Mode()&os.ModeSymlink != 0 {
			target, err := root.Readlink(name)
			if err != nil {
				return err
			}
			row += target
		} else if !info.IsDir() {
			return errors.New("special inventory entry")
		}
		rows = append(rows, row)
		return nil
	})
	if err != nil {
		return "", err
	}
	after, err := root.Stat(".")
	if err != nil || !sameMetadata(before, after) {
		return "", errors.New("inventory root changed")
	}
	sort.Strings(rows)
	return state.Digest([]byte(strings.Join(rows, "\n"))), nil
}
