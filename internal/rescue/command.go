// Package rescue implements an explicit private copy of a single regular file.
// It is independent of landing, settlement and workspace repair.
package rescue

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/prismyard/kukunochi/internal/rescue/capture"
	"github.com/prismyard/kukunochi/internal/rescue/decision"
)

// Context is supplied by the admitted profile and backend, never command-line
// identifiers. The directory pin comes from the verified state directory.
type Context struct {
	View                                         decision.View
	State                                        string
	StateDevice, StateInode                      uint64
	Receipts, Boughs, Workspaces, Install, Plans string
}

// Acquire must take the generation lock without waiting and hold the private
// namespace and that lock until Close. Read must return fresh facts or fail. No fallback
// guesses the base from HEAD, cwd, a diagnostic or process environment.
type Acquire func(context.Context) (Lease, error)
type Lease interface {
	Read(context.Context) (Context, error)
	// Admission is tied to the selected comparison. Every call must use
	// fresh root/queue data and scope and ignore rules from the binding's
	// expected tree, including when verifying or copying an earlier pin.
	Admission(context.Context, capture.Binding) (decision.Admission, error)
	Close() error
}

const Usage = `kuku rescue capture PATH
kuku rescue verify PIN [--json]
kuku rescue copy-out PIN --name NAME [--json]
kuku rescue erase PIN --confirm PIN [--json]

Capture one present regular file up to 64 MiB relative to the checkout.
Keep the returned pin to verify or copy out the saved file. Copy-out creates
a new private folder under rescue/export-NAME/files in the profile state.
Erase removes only the named capture. Exported copies remain. Erase cannot
securely wipe storage. The checkout and holds stay unchanged.
If you see RESCUE_RECHECK_REQUIRED, keep the pin and check the saved state
before retrying. An operation may already have taken effect.
`

type request struct {
	verb, arg, name string
	json            bool
}

func validPin(p string) bool {
	return len(p) == 64 && strings.Trim(p, "0123456789abcdef") == ""
}

func parse(args []string) (r request, ok bool) {
	if len(args) < 2 || args[0] != "rescue" {
		return
	}
	if args[len(args)-1] == "--json" {
		r.json = true
		args = args[:len(args)-1]
	}
	if len(args) < 3 {
		return
	}
	r.verb, r.arg = args[1], args[2]
	switch r.verb {
	case "capture":
		ok = !r.json && len(args) == 3 && r.arg != "" && !strings.HasPrefix(r.arg, "-")
	case "verify":
		ok = len(args) == 3 && validPin(r.arg)
	case "copy-out":
		if len(args) == 5 && validPin(r.arg) && args[3] == "--name" {
			r.name = args[4]
			ok = len(r.name) > 0 && len(r.name) <= 64 && strings.Trim(r.name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") == "" && !strings.HasPrefix(r.name, "-")
		}
	case "erase":
		ok = len(args) == 5 && validPin(r.arg) && args[3] == "--confirm" && args[4] == r.arg
	}
	return
}

// Result carries no file data, raw error, repository path or user-supplied name.
type Result struct {
	Code string `json:"code"`
	Pin  string `json:"-"`
}

func Run(ctx context.Context, acquire Acquire, args []string, out, diag io.Writer) int {
	if len(args) == 2 && args[0] == "rescue" && (args[1] == "--help" || args[1] == "-h") {
		if _, err := io.WriteString(out, Usage); err != nil {
			return 1
		}
		return 0
	}
	r, ok := parse(args)
	result, rc := Result{Code: "RESCUE_USAGE"}, 2
	if ok {
		result, rc = dispatch(ctx, acquire, r)
	}
	var err error
	if r.json {
		err = json.NewEncoder(out).Encode(result)
	} else {
		dst := out
		if rc != 0 {
			dst = diag
		}
		text := result.Code
		if result.Pin != "" {
			text += " " + result.Pin
		}
		if rc == 2 {
			text += "\n" + Usage
		}
		_, err = fmt.Fprintln(dst, text)
	}
	if err != nil {
		return 1
	}
	return rc
}

func refused(code string) (Result, int) { return Result{Code: code}, 1 }

func dispatch(ctx context.Context, acquire Acquire, r request) (result Result, rc int) {
	if runtime.GOOS != "linux" {
		return refused("RESCUE_UNSUPPORTED")
	}
	if ctx == nil || ctx.Err() != nil || acquire == nil {
		return refused("RESCUE_CONTEXT_UNAVAILABLE")
	}
	held, err := acquire(ctx)
	if err != nil || held == nil {
		return refused("RESCUE_CONTEXT_UNAVAILABLE")
	}
	defer func() {
		if held.Close() != nil {
			result.Code = "RESCUE_RECHECK_REQUIRED"
			rc = 1
		}
	}()
	c, err := held.Read(ctx)
	if err != nil || ctx.Err() != nil || !eligible(c) {
		return refused("RESCUE_CONTEXT_UNAVAILABLE")
	}
	var want capture.Binding
	var dir string
	var info os.FileInfo
	if r.verb == "capture" {
		want, err = decision.Resolve(ctx, c.View, r.arg)
		if err != nil {
			return refused("RESCUE_SELECTION_REFUSED")
		}
	} else {
		dir, info, err = c.store(false)
		if err != nil {
			return refused("RESCUE_STORE_REFUSED")
		}
		want, err = capture.SavedBinding(dir, r.arg)

		if errors.Is(err, capture.ErrEraseUncertain) {
			return refused("RESCUE_RECHECK_REQUIRED")
		}
		if err != nil || want.RepoID != c.View.RepoID || want.Generation != c.View.Generation {
			return refused("RESCUE_CAPTURE_UNVERIFIED")
		}
	}
	allowed := func() bool {
		if ctx.Err() != nil {
			return false
		}
		if r.verb == "erase" {
			return true
		}
		gate, e := held.Admission(ctx, want)
		return e == nil && gate.CanCapture() && ctx.Err() == nil
	}
	stable := func() bool {
		fresh, e := held.Read(ctx)
		if e != nil || fresh != c || ctx.Err() != nil {
			return false
		}
		if info != nil {
			p, after, e := fresh.store(false)
			if e != nil || p != dir || !os.SameFile(info, after) {
				return false
			}
		}
		return allowed()
	}
	if !allowed() {
		return refused("RESCUE_HOLD")
	}

	if !stable() {
		return refused("RESCUE_CONTEXT_CHANGED")
	}
	if r.verb == "capture" {
		dir, info, err = c.store(true)
		if err != nil {
			return refused("RESCUE_STORE_REFUSED")
		}
		if ctx.Err() != nil {
			return refused("RESCUE_CONTEXT_CHANGED")
		}
	}

	switch r.verb {
	case "capture":
		result.Code = "RESCUE_CAPTURED"
		result.Pin, err = capture.Capture(c.View.Checkout, dir, want)
	case "verify":
		result.Code = "RESCUE_VERIFIED"
		_, _, err = capture.Verify(dir, r.arg, want)
	case "copy-out":
		result.Code = "RESCUE_EXPORTED"
		_, err = capture.Export(dir, r.arg, want, r.name)
	case "erase":
		result.Code = "RESCUE_ERASED"
		err = capture.Erase(dir, r.arg, want)
	default:
		return refused("RESCUE_USAGE")
	}
	if !stable() || errors.Is(err, capture.ErrPublished) || errors.Is(err, capture.ErrEraseUncertain) || errors.Is(err, capture.ErrStageUncertain) {

		if !validPin(result.Pin) {
			result.Pin = ""
		}
		result.Code = "RESCUE_RECHECK_REQUIRED"
		return result, 1
	}
	if err != nil {
		if r.verb == "copy-out" {
			return refused("RESCUE_EXPORT_REFUSED")
		}
		return refused("RESCUE_" + strings.ToUpper(r.verb) + "_REFUSED")
	}
	return result, 0
}

func overlaps(p, q string) bool {
	return p == q || strings.HasPrefix(p, q+"/") || strings.HasPrefix(q, p+"/")
}

func eligible(c Context) bool {
	if c.View.RepoID == "" || c.View.Generation == "" || c.StateDevice == 0 || c.StateInode == 0 || !absolute(c.State) {
		return false
	}
	for _, p := range []string{c.View.Checkout, c.View.GitDir, c.Receipts, c.Boughs, c.Workspaces, c.Install} {
		if !absolute(p) || overlaps(c.State, p) {
			return false
		}
	}

	return absolute(c.Plans) && !overlaps(filepath.Join(c.State, "rescue"), c.Plans)
}
func absolute(p string) bool {
	return filepath.IsAbs(p) && p != "/" && p == filepath.Clean(p) && !strings.ContainsRune(p, 0)
}
