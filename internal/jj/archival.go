package jj

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/prismyard/kukunochi/internal/helpers"
	"github.com/prismyard/kukunochi/internal/state"
	"strings"
	"time"
)

type HistoricalOperation struct {
	Literal     string          `json:"literal"`
	ID          *string         `json:"id"`
	Status      string          `json:"status"`
	Parents     []string        `json:"parents" nullable:"true"`
	Time        json.RawMessage `json:"time"`
	Description *string         `json:"description"`
	ViewID      *string         `json:"view_id"`
	Raw         []byte          `json:"raw"`
	Diagnostics []byte          `json:"diagnostics"`
	Exit        *int            `json:"exit"`
	From        time.Time       `json:"observed_from"`
	To          time.Time       `json:"observed_to"`
	Error       *string         `json:"error"`
}

// Archival reads deliberately bypass QueryFailure's guard presentation: both
// failed stdout and stderr are retained. Resolution is NOT qualification and
// never traverses or translates the guard's bounded admission window.
func (r Reader) ResolveHistoricalOperation(ctx context.Context, root, literal string) (HistoricalOperation, error) {
	result := HistoricalOperation{Literal: literal, Status: "UNRESOLVED", Raw: []byte{}, Diagnostics: []byte{}, From: time.Now().UTC()}
	finish := func(err error) (HistoricalOperation, error) {
		result.To = time.Now().UTC()
		if err != nil {
			message := err.Error()
			result.Error = &message
		}
		return result, err
	}
	if r.Dir != root || len(literal) < 4 || len(literal) > 128 || !state.Hex(literal, len(literal)) {
		return finish(errors.New("archival operation/root binding invalid"))
	}
	bounded, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	args := []string{"-R", root, "--at-operation", literal, "--ignore-working-copy", "op", "log", "--no-graph", "-n", "1", "-T", `"{\"id\":" ++ json(id) ++ ",\"parents\":" ++ json(parents.map(|p| p.id())) ++ ",\"description\":" ++ json(description) ++ ",\"time\":" ++ json(time) ++ "}\n"`}
	child := helpers.RunProcess(bounded, helpers.ProcessSpec{Path: r.Executable, Args: args, Dir: r.Dir, Env: r.Env, OutputLimit: 1 << 20})
	result.Raw = append([]byte{}, child.Stdout...)
	result.Diagnostics = append([]byte{}, child.Stderr...)
	result.Exit = &child.Exit
	if child.Err != nil || child.Exit != 0 || len(child.Stderr) > 0 {
		if strings.Contains(strings.ToLower(string(child.Stderr)), "ambiguous") {
			result.Status = "AMBIGUOUS"
		}
		return finish(errors.Join(child.Err, errors.New("archival resolver failure/diagnostics")))
	}
	var row struct {
		ID          string          `json:"id"`
		Parents     []string        `json:"parents"`
		Description string          `json:"description"`
		Time        json.RawMessage `json:"time"`
	}
	if err := state.Decode(child.Stdout, &row); err != nil {
		return finish(err)
	}
	if !state.Hex(row.ID, 128) || !strings.HasPrefix(row.ID, literal) || row.Parents == nil {
		return finish(errors.New("archival resolver substituted/unestablished id"))
	}
	for _, p := range row.Parents {
		if !state.Hex(p, 128) {
			return finish(errors.New("archival parent malformed"))
		}
	}
	result.ID = &row.ID
	result.Status = "RESOLVED"
	result.Parents = row.Parents
	result.Description = &row.Description
	result.Time = row.Time

	return finish(nil)
}
