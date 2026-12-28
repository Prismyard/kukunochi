package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/prismyard/kukunochi/internal/kukuhost"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/state"
)

const localGitGuide = `
Run inside a physical Git checkout. Use a separate local bare authority with
the same initial commit. Use full lowercase SHA-1 IDs and absolute paths.
Private setup and receipt inputs must be 0600 files in 0700 directories.
Keep setup outside the checkout, authority and private generation home.
Example setup using a reviewed local check (replace paths and initial ID):
{"home":"/private/gen","git":"/usr/bin/git","authority":"/private/line.git",
 "line":"main","initial":"FULL_ID","checks":[{"id":"suite","argv":["/opt/check"],
 "timeout_seconds":60,"output_limit":65536}]}
Create an empty 0700 home with empty 0700 journal, receipts and stage folders.
Review the setup and executable digests before init. Checks execute as you.
Keep the returned profile pin independently. Never take it from a candidate.
Actor and operator are local labels. Check may import objects. Land advances only the bare line by one direct
child. For rollback supply a new child restoring an earlier approved tree.
Output is JSON. Save receipt stdout exactly. Verify checks unsigned evidence
against this generation, your expected inputs and the local journal.
Git cannot prove that a tip never moved away and back. If output is lost,
inspect status before proceeding. Reconcile only an exact unresolved ID.
Supply --abandon only at the expected tip. Reconciliation never issues a receipt.
`

// Literal per-verb options. No abbreviation, repeat, unused option, ambient
// configuration or fallback to the guarded Git wrapper or jj.
func localGitOptions(args []string) (map[string]string, error) {
	if len(args) == 0 {
		return nil, errors.New("local-git requires a verb")
	}
	const change = "profile actor expected candidate"
	required := map[string]string{
		"review": "setup", "init": "setup git-sha256 generation", "status": "profile",
		"check": change, "land": change, "rollback": change + " restore",
		"receipt": "profile request", "verify": change + " receipt tree", "reconcile": "profile request operator",
	}
	verb := args[0]
	names, ok := required[verb]
	if !ok {
		return nil, errors.New("unknown local-git verb")
	}
	opts := make(map[string]string)
	for _, name := range strings.Fields(names) {
		opts["--"+name] = ""
	}
	for i := 1; i < len(args); i++ {
		key := args[i]
		if key == "--abandon" && verb == "reconcile" && opts[key] == "" {
			opts[key] = "true"
			continue
		}
		value, known := opts[key]
		optional := key == "--restore" && (verb == "check" || verb == "verify")
		i++
		if (!known && !optional) || value != "" || i == len(args) || args[i] == "" || strings.HasPrefix(args[i], "--") {
			return nil, errors.New("unknown, repeated or incomplete local-git option")
		}
		opts[key] = args[i]
	}
	for _, name := range strings.Fields(names) {
		if opts["--"+name] == "" {
			return nil, fmt.Errorf("missing --%s", name)
		}
	}
	return opts, nil
}

func runLocalGit(ctx context.Context, args []string, out, diag io.Writer) int {
	const guide = "run kuku help local-git"
	opts, err := localGitOptions(args)
	if err != nil {
		return usageRefusal(diag, err.Error(), guide)
	}
	fail := func(err error) int {
		code := writeRefusal(diag, "LOCAL_GIT_REFUSED", err, guide+" and inspect the pinned generation before retrying")
		if code == 4 {
			return code
		}
		var deferred *kukuhost.ReconcileDeferred
		switch {
		case errors.As(err, &deferred):
			return 4
		case errors.Is(err, kukuhost.ErrLineHeld), errors.Is(err, receipt.ErrLockHeld):
			return 2
		}
		return code
	}
	emit := func(value any, code int) int {
		if err := json.NewEncoder(out).Encode(value); err != nil {
			return reportWriteFailure(diag, err)
		}
		return code
	}
	cwd, err := os.Getwd()
	if err != nil {
		return fail(err)
	}
	verb := args[0]
	if pin := opts["--setup"]; pin != "" {
		ref, err := state.ParseReference(pin)
		if err != nil {
			return fail(err)
		}
		setup, err := kukuhost.ReadLocalGitSetup(cwd, ref)
		if err != nil {
			return fail(err)
		}
		if verb == "review" {
			git, generation, err := kukuhost.ReviewLocalGit(ctx, cwd, setup)
			if err != nil {
				return fail(err)
			}
			return emit(map[string]any{"setup": setup, "git_sha256": git, "generation": generation}, 0)
		}
		profile, err := kukuhost.InitLocalGit(ctx, cwd, setup, opts["--git-sha256"], opts["--generation"])
		if err != nil {
			return fail(err)
		}
		return emit(profile, 0)
	}
	ref, err := state.ParseReference(opts["--profile"])
	if err != nil {
		return fail(err)
	}
	p, err := kukuhost.OpenLocalGit(ctx, cwd, ref)
	if err != nil {
		return fail(err)
	}
	want := kukuhost.LocalGitRequest{Actor: opts["--actor"], Expected: opts["--expected"], Candidate: opts["--candidate"], Restore: opts["--restore"]}
	switch verb {
	case "status":
		status, err := p.Status(ctx)
		if err != nil {
			return fail(err)
		}
		if len(status.Unresolved) > 0 {
			return emit(status, 2)
		}
		return emit(status, 0)
	case "check":
		if err := p.Check(ctx, want); err != nil {
			return fail(err)
		}
		return emit(map[string]string{"state": "CHECKED", "candidate": want.Candidate, "generation": ref.SHA256}, 0)
	case "land", "rollback":
		r, err := p.Land(ctx, want)
		if err != nil && r.Submission.RequestID == "" {
			return fail(err)
		}
		if err != nil || r.State == kukuhost.Uncertain {
			state := "UNCERTAIN"
			if err != nil {
				state = "RECHECK_REQUIRED"
			}
			if _, e := fmt.Fprintln(diag, "Inspect local-git status and the request ID before any further move."); e != nil {
				return reportWriteFailure(diag, e)
			}
			return emit(map[string]string{"state": state, "request_id": r.Submission.RequestID}, 4)
		}
		switch r.State {
		case kukuhost.Landed:
			return emit(r, 0)
		case kukuhost.Refused:
			return emit(r, 1)
		case kukuhost.Reconciled:
			return emit(r, 3)
		default:
			return emit(r, 4)
		}
	case "receipt":
		r, err := p.Receipt(ctx, opts["--request"])
		if err != nil {
			return fail(err)
		}
		raw, err := r.Encode()
		if err != nil {
			return fail(err)
		}
		n, err := out.Write(raw)
		if err == nil && n != len(raw) {
			err = io.ErrShortWrite
		}
		if err != nil {
			return reportWriteFailure(diag, err)
		}
		return 0
	case "verify":
		pin, err := state.ParseReference(opts["--receipt"])
		if err != nil {
			return fail(err)
		}
		raw, err := state.ReadPrivate(filepath.Dir(pin.Path), filepath.Base(pin.Path), kukuhost.MaxConfigSize)
		if err != nil || state.Digest(raw) != pin.SHA256 {
			return fail(errors.Join(errors.New("private Git receipt digest mismatch"), err))
		}
		if err := p.VerifyReceipt(ctx, raw, want, opts["--tree"]); err != nil {
			return fail(err)
		}
		return emit(map[string]string{"state": "VERIFIED", "trust": "unsigned-local", "sha256": pin.SHA256}, 0)
	case "reconcile":
		r, err := p.Reconcile(ctx, opts["--request"], opts["--operator"], opts["--abandon"] != "")
		if err != nil {
			return fail(err)
		}
		return emit(r, 3)
	}
	return usageRefusal(diag, "unknown local-git verb", guide)
}
