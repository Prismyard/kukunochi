package rescue

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"runtime"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/state"
)

// RunLocal is the public command adapter. The profile suffix is mandatory,
// including for history and erase. Never infer a profile from the caller's
// current directory. Validate the complete verb before opening anything.
func RunLocal(ctx context.Context, args []string, out, diag io.Writer) int {
	return runLocal(ctx, args, out, diag, LocalJJ)
}

func runLocal(ctx context.Context, args []string, out, diag io.Writer, local func(string) Acquire) int {
	end := len(args)
	machine := end > 0 && args[end-1] == "--json"
	if machine {
		end--
	}
	refuse := func(code string, rc int) int {
		var err error
		if machine {
			err = json.NewEncoder(out).Encode(Result{Code: code})
		} else {
			if rc == 64 {
				code += "\nRun kuku help rescue for the required arguments."
			}
			_, err = fmt.Fprintln(diag, code)
		}
		if err != nil {
			return 1
		}
		return rc
	}
	if end < 5 || args[end-2] != "--profile" || args[end-3] == "--json" {
		return refuse("RESCUE_USAGE", 64)
	}
	ref := args[end-1]
	if _, err := state.ParseReference(ref); err != nil || !utf8.ValidString(ref) || strings.IndexFunc(ref, unicode.IsControl) >= 0 {
		return refuse("RESCUE_USAGE", 64)
	}

	a := append([]string(nil), args[:end-2]...)
	a = append(a, args[end:]...)
	run := Run
	if _, ok := parse(a); !ok {
		if _, ok := parseRecovery(a); !ok {
			return refuse("RESCUE_USAGE", 64)
		}
		run = RunRecovery
	}
	if runtime.GOOS != "linux" {
		return refuse("RESCUE_UNSUPPORTED", 4)
	}
	acquire := local(ref)

	switch a[1] {
	case "open-leaf", "verify", "copy-out", "erase", "history":
		base := acquire
		acquire = func(ctx context.Context) (Lease, error) {
			h, err := base(ctx)
			if l, ok := h.(interface{ selectLeaf(string) }); ok && err == nil {
				l.selectLeaf(a[2])
			}
			return h, err
		}
	}
	return run(ctx, acquire, a, out, diag)
}
