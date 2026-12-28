package qualification

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/prismyard/kukunochi/internal/plan"
)

// CargoToolchain describes a local Rust installation. Only the executable
// trees are in scope. The registry, host linker and build inputs are separate.
type CargoToolchain struct {
	Schema        string `json:"schema"`
	ProxySHA256   string `json:"proxy_sha256"`
	ClosureSHA256 string `json:"closure_sha256"`
	Files         int    `json:"files"`
}

func cargoProxy() (string, error) {
	path, err := filepath.EvalSymlinks("/usr/bin/cargo")
	if err != nil {
		return "", err
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		return "", ErrRecord
	}
	return ExecutableDigest(path)
}

// InspectCargo hashes the same sorted, relative-name tree used at both
// execution edges. No executable is launched and no environment is read.
func InspectCargo(ctx context.Context, root string) (CargoToolchain, error) {
	proxy, err := cargoProxy()
	if err != nil {
		return CargoToolchain{}, fmt.Errorf("%w: CARGO_PROXY_UNAVAILABLE", ErrTransport)
	}
	return cargoClosure(ctx, root, proxy)
}

func cargoClosure(ctx context.Context, root, proxy string) (CargoToolchain, error) {
	var zero CargoToolchain
	physical, err := filepath.EvalSymlinks(root)
	if err != nil || root == "/" || !filepath.IsAbs(root) || physical != root || strings.ContainsAny(root, ":\n\r\x00") {
		return zero, fmt.Errorf("%w: CARGO_ROOT_INVALID", ErrTransport)
	}
	r := CargoToolchain{Schema: "kuku.cargo-toolchain.v1", ProxySHA256: proxy}
	h := sha256.New()
	fmt.Fprintln(h, r.Schema)
	keys := map[string]bool{"bin/cargo": false, "bin/rustc": false, "bin/rustdoc": false}
	remaining := 32768
	var bytes int64
	var walk func(string, int) error
	walk = func(rel string, depth int) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		remaining--
		if remaining < 0 || depth > 32 {
			return ErrRecord
		}
		path := filepath.Join(root, rel)
		st, err := os.Lstat(path)
		if err != nil {
			return err
		}
		fmt.Fprintf(h, "%q %o ", rel, st.Mode())
		if st.IsDir() {
			fmt.Fprintln(h, "dir")
			dir, e := os.Open(path)
			if e != nil {
				return e
			}
			names, e := dir.Readdirnames(remaining + 1)
			closeErr := dir.Close()
			if (e != nil && e != io.EOF) || closeErr != nil || len(names) > remaining {
				return ErrRecord
			}
			sort.Strings(names)
			for _, name := range names {
				if err := walk(filepath.Join(rel, name), depth+1); err != nil {
					return err
				}
			}
		} else {
			if depth == 0 || !st.Mode().IsRegular() || st.Size() < 0 || st.Size() > 256<<20 {
				return ErrRecord
			}
			bytes += st.Size()
			if bytes > 8<<30 {
				return ErrRecord
			}
			digest := runnerDigest(nil)
			if st.Size() != 0 {
				digest, err = ExecutableDigest(path)
				if err != nil {
					return err
				}
			}
			if _, tool := keys[rel]; tool {
				if st.Size() == 0 || st.Mode().Perm()&0111 == 0 || digest == proxy {
					return ErrRecord
				}
				keys[rel] = true
			}
			fmt.Fprintln(h, digest)
			r.Files++
		}
		after, e := os.Lstat(path)
		if e != nil || !os.SameFile(st, after) || st.Mode() != after.Mode() || st.Size() != after.Size() || !st.ModTime().Equal(after.ModTime()) || executableCTime(st) != executableCTime(after) {
			return ErrRecord
		}
		return nil
	}
	for _, dir := range []string{"bin", "lib", "libexec"} {
		if dir == "libexec" {
			if _, err := os.Lstat(filepath.Join(root, dir)); os.IsNotExist(err) {
				continue
			}
		}
		if err := walk(dir, 0); err != nil {
			return zero, fmt.Errorf("%w: CARGO_CLOSURE_UNAVAILABLE: %w", ErrTransport, err)
		}
	}
	if !keys["bin/cargo"] || !keys["bin/rustc"] || !keys["bin/rustdoc"] {
		return zero, fmt.Errorf("%w: CARGO_TOOLS_INCOMPLETE", ErrTransport)
	}
	r.ClosureSHA256 = hex.EncodeToString(h.Sum(nil))
	return r, nil
}

type cargoBinding struct{ proxy, root, closure string }

func (b cargoBinding) verify(ctx context.Context) error {
	if b.proxy == "" {
		return nil
	}
	got, err := cargoProxy()
	if err != nil || got != b.proxy {
		return fmt.Errorf("%w: CARGO_PROXY_DRIFT", ErrTransport)
	}
	if b.root == "" {
		return nil
	}
	tree, err := cargoClosure(ctx, b.root, got)
	if err != nil {
		return err
	}
	if tree.ClosureSHA256 != b.closure {
		return fmt.Errorf("%w: CARGO_CLOSURE_DRIFT", ErrTransport)
	}
	return nil
}

// RequiresFreshCargo excludes selected Rust closures from proxy-only reuse.
// Reserve markers even in malformed env vectors so they cannot silently opt out.
func RequiresFreshCargo(checks []plan.RequiredCheck) bool {
	for _, c := range checks {
		if rustMarker(c.Argv) {
			return true
		}
	}
	return false
}
func rustMarker(args []string) bool {
	for _, word := range args {
		if strings.Contains(word, "KUKU_RUST_") {
			return true
		}
	}
	return false
}

// Keep the original profile argv in the receipt. The private launcher resolves
// an explicitly pinned toolchain only for the registered direct Cargo vector.
// Older vectors bind the proxy alone and cannot claim a compiler closure.
func bindCargo(ctx context.Context, argv []string, proxy string) ([]string, cargoBinding, error) {
	var none cargoBinding
	invalid := fmt.Errorf("%w: CARGO_SELECTION_INVALID", ErrTransport)
	if len(argv) == 0 {
		return nil, none, invalid
	}
	i := 0
	vars := map[string]string{}
	if argv[0] == "/usr/bin/env" {
		i++
		for ; i < len(argv); i++ {
			k, v, ok := strings.Cut(argv[i], "=")
			if !ok || strings.HasPrefix(k, "-") {
				break
			}
			if _, seen := vars[k]; seen && strings.HasPrefix(k, "KUKU_RUST_") {
				return nil, none, invalid
			}
			vars[k] = v
		}
	}
	root, hasRoot := vars["KUKU_RUST_ROOT"]
	closure, hasDigest := vars["KUKU_RUST_SHA256"]
	if rustMarker(argv) && (!hasRoot || !hasDigest || rustMarker(argv[i:])) {
		return nil, none, invalid
	}
	if i >= len(argv) || argv[i] != "/usr/bin/cargo" {
		if hasRoot || hasDigest {
			return nil, none, invalid
		}
		return argv, none, nil
	}
	if !runnerHex(proxy, 64) || hasRoot != hasDigest {
		return nil, none, invalid
	}
	b := cargoBinding{proxy, root, closure}
	if !hasRoot {
		if err := b.verify(ctx); err != nil {
			return nil, none, err
		}
		return argv, b, nil
	}
	if !runnerHex(closure, 64) || root == "" || i+1 >= len(argv) || (argv[i+1] != "test" && argv[i+1] != "check") || vars["CARGO_NET_OFFLINE"] != "true" || plan.ValidateExecutionPath(filepath.Join(root, "bin")+":"+vars["PATH"]) != nil {
		return nil, none, invalid
	}
	for _, arg := range argv[i+2:] {
		if arg == "--config" || strings.HasPrefix(arg, "--config=") {
			return nil, none, invalid
		}
	}
	bin := filepath.Join(root, "bin")
	bound := []string{argv[0]}
	seen := map[string]bool{}
	for _, word := range argv[1:i] {
		key, _, _ := strings.Cut(word, "=")
		if seen[key] {
			return nil, none, invalid
		}
		seen[key] = true
		switch key {
		case "KUKU_RUST_ROOT", "KUKU_RUST_SHA256":
			continue
		case "PATH":
			word = "PATH=" + bin + ":" + vars[key]
		case "HOME", "CARGO_HOME", "CARGO_INCREMENTAL", "CARGO_NET_OFFLINE", "CARGO_TARGET_DIR", "RUST_TEST_THREADS", "FORGE_TEST_REQUIRE_WASM_TARGET", "WALL_MODE", "WALL_SYNC":
		default:
			return nil, none, invalid
		}
		bound = append(bound, word)
	}
	if err := b.verify(ctx); err != nil {
		return nil, none, err
	}
	bound = append(bound, "RUSTUP_AUTO_INSTALL=0", "RUSTC="+filepath.Join(bin, "rustc"), "RUSTDOC="+filepath.Join(bin, "rustdoc"), "RUSTC_WRAPPER=", "RUSTC_WORKSPACE_WRAPPER=", filepath.Join(bin, "cargo"))
	return append(bound, argv[i+1:]...), b, nil
}
