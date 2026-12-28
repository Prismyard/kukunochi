package kukulocal

import (
	"context"
	"errors"

	"github.com/prismyard/kukunochi/internal/land"
	"github.com/prismyard/kukunochi/internal/plan"
	"github.com/prismyard/kukunochi/internal/qualification"
	"github.com/prismyard/kukunochi/internal/settings"
)

// A nil map is the legacy profile contract. New profiles bind the interpreter
// selected during consent, not whatever interpreter happens to exist at run.
func verifyCheckInterpreters(ctx context.Context, d settings.DTO, selected []land.LocalCheckSpec, results []land.LocalCheckResult) error {
	if d.CheckInterpreters == nil {
		return nil
	}
	path, err := plan.ExecutionPath(d.Qualification)
	if err != nil {
		return err
	}
	if selected == nil {
		for _, set := range d.Qualification.CheckSets {
			for _, check := range set.Checks {
				selected = append(selected, land.LocalCheckSpec{ID: check.ID, Argv: check.Argv, SHA256: check.SHA256})
			}
		}
	}
	for index, check := range selected {
		pin, pinned := d.CheckInterpreters[check.ID]
		if !pinned {
			continue
		}
		argv, _, err := CheckCommand(check.Argv, []string{"PATH=" + path})
		if err != nil {
			return untrustedToolError{err}
		}
		_, interpreter, code := qualification.AdviceCommand(argv)
		if code != "" || interpreter != pin.Path {
			return untrustedToolError{errors.New("consented check interpreter path changed: " + code)}
		}
		if err := toolDigestsFrom(ctx).verify([]string{pin.Path}, pin.SHA256); err != nil {
			return err
		}
		if len(results) != 0 && (index >= len(results) || results[index].InterpreterPath != pin.Path || results[index].InterpreterSHA256 != pin.SHA256) {
			return untrustedToolError{errors.New("check outcome differs from the consented interpreter")}
		}
	}
	return nil
}
