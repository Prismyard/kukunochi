package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/prismyard/kukunochi/internal/kukulocal"
	"github.com/prismyard/kukunochi/internal/kukutrain"
	"github.com/prismyard/kukunochi/internal/state"
)

const trainHeld = "Keep the ticket and original receipts. Inspect the same ticket with kuku train status. A completed first landing stands. Do not replay an uncertain effect."

func runTrainCommand(ctx context.Context, args []string, out, diag io.Writer) int {
	if len(args) == 0 {
		return usageRefusal(diag, "missing operation", "run kuku help train")
	}
	command := args[0]
	bad := func() int {
		return usageRefusal(diag, "use one exact local request with full IDs", "run kuku help "+command)
	}
	verb := command
	args = args[1:]
	if verb == "train" && len(args) > 0 && (args[0] == "status" || args[0] == "export" || args[0] == "recover") {
		verb = args[0]
		args = args[1:]
	}
	opts := map[string]string{}
	var inputs []string
	for len(args) > 0 {
		a := args[0]
		args = args[1:]
		if state.Hex(a, 40) && verb == "train" {
			inputs = append(inputs, a)
			continue
		}
		if len(args) == 0 || opts[a] != "" || args[0] == "" || strings.HasPrefix(args[0], "-") {
			return bad()
		}
		switch a {
		case "--profile":
		case "--ticket":
			if verb != "status" && verb != "export" && verb != "recover" {
				return bad()
			}
		case "--head":
			if verb != "recover" {
				return bad()
			}
		case "--transaction", "--intent-sha", "--terminal-sha":
			if verb != "settle" {
				return bad()
			}
		case "--expected", "--key", "--actor", "--width", "--copy-second-onto":
			if verb != "train" {
				return bad()
			}
		default:
			return bad()
		}
		opts[a], args = args[0], args[1:]
	}
	ref := opts["--profile"]
	if _, e := state.ParseReference(ref); e != nil {
		return bad()
	}
	if verb == "settle" {
		tx := opts["--transaction"]
		if !strings.HasPrefix(tx, "kuku-local-ref-") || !state.Hex(strings.TrimPrefix(tx, "kuku-local-ref-"), 32) || !state.Hex(opts["--intent-sha"], 64) || !state.Hex(opts["--terminal-sha"], 64) {
			return bad()
		}
		file, e := kukulocal.SettleLocal(ctx, ref, tx, opts["--intent-sha"], opts["--terminal-sha"])
		if e != nil {
			return writeRefusal(diag, "SETTLEMENT_HOLD", e, "inspect both original files and any linked settlement before proceeding; never replay the move")
		}
		if _, e = fmt.Fprintln(out, "REOBSERVED", file); e != nil {
			return reportWriteFailure(diag, e)
		}
		return 0
	}
	if verb != "train" {
		if !state.Hex(opts["--ticket"], 64) {
			return bad()
		}
		if verb == "recover" {
			if !state.Hex(opts["--head"], 64) {
				return bad()
			}
			s, e := kukutrain.Recover(ctx, ref, opts["--ticket"], opts["--head"])
			if e != nil {
				return writeRefusal(diag, "TRAIN_RECOVERY_HOLD", e, trainHeld)
			}
			if e = json.NewEncoder(out).Encode(s); e != nil {
				return reportWriteFailure(diag, e)
			}
			return 0
		}
		s, data, e := kukutrain.Read(ctx, ref, opts["--ticket"], verb == "export")
		if e != nil {
			return writeRefusal(diag, "TRAIN_UNAVAILABLE", e, trainHeld)
		}
		if verb == "export" {
			if n, e := out.Write(data); e != nil || n != len(data) {
				return reportWriteFailure(diag, io.ErrShortWrite)
			}
		} else if e = json.NewEncoder(out).Encode(s); e != nil {
			return reportWriteFailure(diag, e)
		}
		if verb == "status" && (s.State == "PLANNED" || s.State == "HOLD" || s.State == "QUEUED") {
			fmt.Fprintln(diag, trainHeld)
		}
		return 0
	}
	if w := opts["--width"]; w != "" && w != "1" {
		return usageRefusal(diag, kukutrain.ErrWidth.Error(), "use --width 1")
	}
	if len(inputs) < 1 || len(inputs) > 2 || opts["--key"] == "" || !state.Hex(opts["--expected"], 40) {
		return bad()
	}
	ticket := kukutrain.Ticket{Key: opts["--key"], Inputs: inputs, Expected: opts["--expected"], Actor: opts["--actor"]}
	if ticket.Actor == "" {
		ticket.Actor = "local"
	}
	if consent := opts["--copy-second-onto"]; consent != "" {
		if len(inputs) != 2 || consent != inputs[0] {
			return bad()
		}
		ticket.CopyConsent = kukutrain.Consent(ticket.Expected, inputs[0], inputs[1])
	}
	s, e := kukutrain.Run(ctx, ref, ticket, 1, diag)
	if s.ID != "" {
		if err := json.NewEncoder(out).Encode(s); err != nil {
			return reportWriteFailure(diag, err)
		}
	}
	if e != nil {
		return writeRefusal(diag, "TRAIN_STOPPED", e, trainHeld)
	}
	if s.State != "LANDED" {
		fmt.Fprintln(diag, trainHeld)
		return 1
	}
	return 0
}
