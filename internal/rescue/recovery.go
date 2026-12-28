package rescue

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

const RecoveryUsage = `kuku rescue open-leaf PIN --from-export NAME --name LEAF --accept-jj-retention PIN [--json]
kuku rescue request PIN
kuku rescue repair PIN --grant SHA256 --confirm PIN [--json]
kuku rescue history PIN [--json]

Opening a fresh leaf requires an unchanged copy-out. JJ may retain the bytes
permanently. Erasing a capture does not remove the leaf, its history or exports.
Repair requires independent operator authorization. It restores the selected
committed file or removes the captured extra. It cannot restore a missing file.
On RESCUE_RECHECK_REQUIRED keep the private records and inspect the result.
Do not repeat the command. History reports linked records only.
`

type recoveryRequest struct {
	verb, pin, grant, export, leaf string
	json                           bool
}

func leafNameOK(s string) bool {
	return leafPattern.MatchString(s) && s != "default" && !strings.HasSuffix(s, ".") && !strings.Contains(s, "..")
}
func exportNameOK(s string) bool {
	return len(s) > 0 && len(s) <= 64 && !strings.HasPrefix(s, "-") && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") == ""
}
func parseRecovery(a []string) (r recoveryRequest, ok bool) {
	if len(a) > 0 && a[len(a)-1] == "--json" {
		r.json = true
		a = a[:len(a)-1]
	}
	if len(a) < 3 || a[0] != "rescue" || !validPin(a[2]) {
		return
	}
	r.verb, r.pin = a[1], a[2]
	switch r.verb {
	case "request":
		ok = len(a) == 3 && !r.json
	case "history":
		ok = len(a) == 3
	case "open-leaf":
		if len(a) == 9 && a[3] == "--from-export" && a[5] == "--name" && a[7] == "--accept-jj-retention" && a[8] == r.pin {
			r.export, r.leaf = a[4], a[6]
			ok = exportNameOK(r.export) && leafNameOK(r.leaf)
		}
	case "repair":
		if len(a) == 7 && a[3] == "--grant" && validPin(a[4]) && a[5] == "--confirm" && a[6] == r.pin {
			r.grant = a[4]
			ok = true
		}
	}
	return
}

func RunRecovery(ctx context.Context, acquire Acquire, args []string, out, diag io.Writer) int {
	return runRecovery(ctx, acquire, args, out, diag, VisibilityPolicy.Observe)
}
func runRecovery(ctx context.Context, acquire Acquire, args []string, out, diag io.Writer, observe func(VisibilityPolicy, context.Context, string) (VisibilityProof, error)) int {
	r, ok := parseRecovery(args)
	code, rc := "RESCUE_USAGE", 2
	if ok {
		if r.verb == "open-leaf" {
			if _, e := fmt.Fprintln(diag, "RESCUE_JJ_RETENTION: JJ may retain these bytes permanently."); e != nil {
				return 1
			}
		}
		code, rc = dispatchRecovery(ctx, acquire, r, observe)
	}
	var err error
	if r.json {
		err = json.NewEncoder(out).Encode(Result{Code: code})
	} else {
		dst := out
		if rc != 0 {
			dst = diag
		}
		if rc == 2 {
			code += "\n" + RecoveryUsage
		}
		_, err = fmt.Fprintln(dst, code)
	}
	if err != nil {
		return 1
	}
	return rc
}
