package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/prismyard/kukunochi/internal/kukunext"
)

// The experiment is deliberately outside config/profile discovery and the
// scheduler. Every byte used by a command has to be named by the caller.
type nextOptions map[string]string

func parseNext(verb string, args []string) (nextOptions, bool) {
	var required, optional string
	switch verb {
	case "example":
	case "capture":
		required = "queue plans qualifications"
		optional = "include-paths last train"
	case "explain":
		optional = "input queue plan qualification last train json"
	case "stack":
		required = "input"
		optional = "before json"
	case "isolate":
		required = "input"
		optional = "trials max-trials budget-ms json"
	case "simulate":
		required = "input"
		optional = "widths summary json"
	case "attest":
		required = "artifact manifest recipe"
	case "verify":
		required = "artifact manifest recipe statement"
		optional = "json"
	case "compare":
		required = "left right"
		optional = "json"
	default:
		return nil, false
	}
	opts := nextOptions{}
	keys := strings.Fields(required + " " + optional)
	for len(args) > 0 {
		raw, ok := strings.CutPrefix(args[0], "--")
		name, value, inline := strings.Cut(raw, "=")
		if !ok || !slices.Contains(keys, name) || opts[name] != "" {
			return nil, false
		}
		args = args[1:]
		if name == "json" || name == "include-paths" || name == "summary" {
			if inline {
				return nil, false
			}
			opts[name] = "true"
			continue
		}
		if inline {
			if value == "" {
				return nil, false
			}
			opts[name] = value
			continue
		}
		if len(args) == 0 || args[0] == "" || strings.HasPrefix(args[0], "--") {
			return nil, false
		}
		opts[name] = args[0]
		args = args[1:]
	}
	for _, k := range strings.Fields(required) {
		if opts[k] == "" {
			return nil, false
		}
	}
	if verb == "explain" {
		if (opts["input"] == "") == (opts["queue"] == "") || opts["plan"] != "" && opts["queue"] == "" || opts["qualification"] != "" && opts["plan"] == "" {
			return nil, false
		}
	}
	if opts["last"] != "" || opts["train"] != "" {
		if opts["queue"] == "" || opts["last"] != "" && opts["train"] != "" {
			return nil, false
		}
		if opts["last"] != "" && opts.integer("last", 0) < 1 {
			return nil, false
		}
	}
	return opts, true
}

func (o nextOptions) integer(key string, fallback int) int {
	if o[key] == "" {
		return fallback
	}
	n, err := strconv.Atoi(o[key])
	if err != nil || strconv.Itoa(n) != o[key] {
		return -1
	}
	return n
}

// nextConsume releases a result only after a complete read of the same
// regular file. Holding the descriptor does not freeze its contents.
func nextConsume(ctx context.Context, name, path string, limit int64, use func(io.Reader, int64) error) error {
	bad := fmt.Errorf("--%s requires a stable regular file of 1 to %d bytes", name, limit)
	if ctx.Err() != nil {
		return errors.New("observation cancelled")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > limit {
		return bad
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return bad
	}
	defer f.Close()
	stable := func(fi os.FileInfo, err error) bool {
		return err == nil && os.SameFile(info, fi) && info.Mode() == fi.Mode() && info.Size() == fi.Size() && info.ModTime().Equal(fi.ModTime())
	}
	if !stable(f.Stat()) {
		return bad
	}
	src := &io.LimitedReader{R: f, N: info.Size()}
	err = use(src, info.Size())
	if ctx.Err() != nil {
		return errors.New("observation cancelled")
	}
	if err != nil {
		return err
	}
	var one [1]byte
	if n, e := f.Read(one[:]); src.N != 0 || n != 0 || e != io.EOF || !stable(f.Stat()) || !stable(os.Lstat(path)) {
		return bad
	}
	return nil
}

func (o nextOptions) inputs(ctx context.Context) (map[string][]byte, error) {
	in := map[string][]byte{}

	for _, k := range []string{"recipe", "statement", "left", "right", "input", "before", "trials", "plan", "qualification", "manifest"} {
		if o[k] == "" {
			continue
		}
		var limit int64 = 64 << 10
		switch k {
		case "input", "before":
			limit = kukunext.MaxSnapshotBytes
		case "trials":
			limit = 256 << 10
		case "plan", "qualification":
			limit = 1 << 20
		case "manifest":
			limit = 16 << 20
		}
		err := nextConsume(ctx, k, o[k], limit, func(r io.Reader, size int64) error {
			in[k] = make([]byte, int(size))
			if _, err := io.ReadFull(r, in[k]); err != nil {
				return fmt.Errorf("--%s could not be read in full", k)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return in, nil
}

type nextReport struct {
	Schema    string `json:"schema"`
	Command   string `json:"command"`
	Authority bool   `json:"authority"`
	Snapshot  string `json:"snapshot_sha256,omitempty"`
	Report    any    `json:"report,omitempty"`
	Refusal   string `json:"refusal,omitempty"`
}

func runNext(ctx context.Context, args []string, out, diag io.Writer) int {
	if len(args) == 0 {
		return usageRefusal(diag, "next requires a subcommand", "see kuku next --help")
	}
	verb := args[0]
	opts, ok := parseNext(verb, args[1:])
	if !ok {
		return usageRefusal(diag, "invalid next command or options", "use distinct named options as shown in kuku next --help")
	}
	write := func(v any) int {
		e := json.NewEncoder(out)
		e.SetIndent("", "  ")
		if err := e.Encode(v); err != nil {
			return reportWriteFailure(diag, err)
		}
		return 0
	}
	r := nextReport{Schema: "kuku.next.report.v1", Command: verb}
	fail := func(err error) int {
		if opts["json"] != "" {
			r.Report = nil
			r.Refusal = err.Error()
			if n := write(r); n != 0 {
				return n
			}
		} else {
			if _, writeErr := fmt.Fprintf(diag, "kuku next %s refused · %s\n", verb, err); writeErr != nil {
				return reportWriteFailure(diag, writeErr)
			}
		}
		return 1
	}
	if verb == "example" {
		return write(nextExample())
	}
	selection := kukunext.QueueSelection{Last: opts.integer("last", 0), Train: opts["train"]}
	if verb == "capture" {
		s, err := kukunext.CaptureSelected(ctx, opts["queue"], opts["plans"], opts["qualifications"], opts["include-paths"] != "", selection)
		if err != nil {
			return fail(err)
		}
		data, e := json.MarshalIndent(s, "", "  ")
		if e != nil || len(data)+1 > kukunext.MaxSnapshotBytes {
			return fail(errors.New("capture exceeds the snapshot byte limit"))
		}
		if _, err = out.Write(append(data, '\n')); err != nil {
			return reportWriteFailure(diag, err)
		}
		return 0
	}
	in, err := opts.inputs(ctx)
	if err != nil {
		return fail(err)
	}
	var s kukunext.Snapshot

	if in["input"] != nil {
		s, err = kukunext.DecodeSnapshot(in["input"])
		if err != nil {
			return fail(err)
		}
		r.Snapshot = s.Digest()
	}
	var text string
	code := 0
	switch verb {
	case "explain":
		if opts["queue"] != "" {
			r.Report, err = kukunext.ExplainSelected(ctx, opts["queue"], in["plan"], in["qualification"], selection)
		} else {
			r.Report, err = kukunext.Explain(s)
		}
	case "stack":
		var current, prior kukunext.StackReport
		current, err = kukunext.Stack(s)
		if err == nil && in["before"] != nil {
			before, e := kukunext.DecodeSnapshot(in["before"])
			if e != nil {
				return fail(fmt.Errorf("earlier snapshot · %w", e))
			}
			prior, err = kukunext.Stack(before)
			if err == nil {
				current = current.ComparedWith(prior)
			}
		}
		r.Report = current
	case "simulate":
		widths := []int{1, 2, 4}
		if opts["widths"] != "" {
			widths = nil
			for _, word := range strings.Split(opts["widths"], ",") {
				w, e := strconv.Atoi(word)
				if e != nil || strconv.Itoa(w) != word {
					return fail(errors.New("use comma-separated decimal widths"))
				}
				widths = append(widths, w)
			}
		}
		if opts["summary"] != "" || opts["json"] == "" {
			r.Report, err = kukunext.SimulateSummary(s, widths)
		} else {
			r.Report, err = kukunext.Simulate(s, widths)
		}
	case "isolate":
		log := kukunext.TrialLog{Schema: kukunext.TrialsSchema}
		if in["trials"] != nil {
			log, err = kukunext.DecodeTrials(in["trials"])
			if err != nil {
				return fail(err)
			}
		}
		r.Report, err = kukunext.Isolate(s, log, opts.integer("max-trials", 16), int64(opts.integer("budget-ms", 600000)))
	case "attest", "verify":
		var statement kukunext.Attestation
		err = nextConsume(ctx, "artifact", opts["artifact"], 512<<20, func(r io.Reader, _ int64) error {
			if verb == "verify" {
				return kukunext.VerifyAttestationReader(in["statement"], r, in["manifest"], in["recipe"])
			}
			var readErr error
			statement, readErr = kukunext.AttestReader(r, in["manifest"], in["recipe"])
			return readErr
		})
		if err != nil {
			return fail(err)
		}
		if verb == "attest" {
			return write(statement)
		}
		r.Report = struct {
			Match         bool   `json:"match"`
			Authenticated bool   `json:"authenticated"`
			Scope         string `json:"scope"`
		}{true, false, kukunext.AttestationScope}
		text = kukunext.AttestationScope + "\n"
	case "compare":
		cmp, e := kukunext.CompareAttestations(in["left"], in["right"])
		if e != nil {
			return fail(e)
		}
		r.Report = cmp
		text = fmt.Sprintf("Unsigned claims · same artifact digest %t · same build inputs %t\n", cmp.SameArtifactDigest, cmp.SameBuildInputs)
		if !cmp.Match {
			code = 1
			text += "Differences · " + strings.Join(cmp.Differences, ", ") + "\n"
		} else {
			text += "All claims match.\n"
		}
	}
	if err != nil {
		return fail(err)
	}
	if opts["json"] != "" {
		if n := write(r); n != 0 {
			return n
		}
		return code
	}
	if t, ok := r.Report.(interface{ Text() string }); ok {
		text = t.Text()
	}
	if _, err := fmt.Fprint(out, text); err != nil {
		return reportWriteFailure(diag, err)
	}
	return code
}

// Fabricated pins and line numbers make a portable, directly editable input.
func nextExample() kukunext.Snapshot {
	pin := strings.Repeat
	s := kukunext.Snapshot{Schema: kukunext.SnapshotSchema, Base: pin("a", 40), Operation: pin("b", 128), ProfileSHA256: pin("c", 64), ToolchainSHA256: pin("d", 64)}
	for i, id := range []string{"parser", "formatter", "manual", "preview"} {
		k := strconv.Itoa(i + 1)
		item := kukunext.Item{ID: id, Head: pin(k, 40), Tree: pin(k+"a", 20), PlanSHA256: pin(k+"b", 32), QualificationSHA256: pin(k+"c", 32), Revision: 1, State: "GREEN", CostMS: int64(1500 + 500*i), Requirements: []kukunext.Requirement{{Name: "unit", Status: "SATISFIED", EvidenceSHA256: pin(k+"d", 32)}}}
		switch i {
		case 0:
			item.Changes = []kukunext.Change{{Path: "syntax.go", Kind: "edit", Start: 10, End: 30}}
		case 1:
			item.Changes = []kukunext.Change{{Path: "syntax.go", Kind: "edit", Start: 24, End: 37}}
			item.State = "RED"
			item.Requirements[0].Status = "FAILED"
		case 2:
			item.Changes = []kukunext.Change{{Path: "guide.md", Kind: "add"}}
		case 3:
			item.Changes = []kukunext.Change{{Path: "syntax.go", Kind: "edit", Start: 83, End: 89}}
			item.Parents = []string{"parser"}
			item.DependsOn = []string{"formatter"}
		}
		s.Items = append(s.Items, item)
	}
	return s
}
