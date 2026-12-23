package kukucheck

import (
	"fmt"
	"io"
	"strconv"
	"strings"
)

func WriteText(w io.Writer, r Report) error {
	if _, err := fmt.Fprintf(w, "kuku check: %s (advice only)\n", r.Outcome); err != nil {
		return err
	}
	if r.Commit != "" {
		if _, err := fmt.Fprintf(w, "commit: %s\nbase:   %s\n", r.Commit, r.Base); err != nil {
			return err
		}
	}
	if r.PolicySource != "" {
		if _, err := fmt.Fprintf(w, "policy: %s\n", r.PolicySource); err != nil {
			return err
		}
	}
	if r.ProfileReference != "" {
		if _, err := fmt.Fprintf(w, "profile: %s\n", r.ProfileReference); err != nil {
			return err
		}
	}
	primaryInIssues := false
	for _, issue := range r.Issues {
		primaryInIssues = primaryInIssues || issue.Code == r.Code && issue.Message == r.Message
	}
	if !primaryInIssues {
		if _, err := fmt.Fprintf(w, "%s: %s\n", r.Code, strconv.QuoteToGraphic(r.Message)); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(w, "isolation: %s\n", r.Isolation); err != nil {
		return err
	}
	if len(r.Checks) != 0 {
		if _, err := fmt.Fprintf(w, "tools: %s\n", r.ToolClaim); err != nil {
			return err
		}
	}
	for _, check := range r.Checks {
		code := check.Code
		if code == "" {
			code = "CHECK_PASSED"
		}
		if _, err := fmt.Fprintf(w, "%s: %s rc=%d duration=%dms\n", check.ID, code, check.RC, check.DurationMillis); err != nil {
			return err
		}
		if check.RC != 0 || code != "CHECK_PASSED" {
			if check.OutputBase64 != "" {
				if _, err := fmt.Fprintln(w, "  output: binary retained output is available with --json"); err != nil {
					return err
				}
				continue
			}
			lines := strings.Split(strings.TrimSuffix(check.Output, "\n"), "\n")
			if len(lines) > 40 {
				lines = lines[len(lines)-40:]
			}
			if _, err := fmt.Fprintf(w, "  output: %s\n", strconv.QuoteToGraphic(strings.Join(lines, "\n"))); err != nil {
				return err
			}
		}
	}
	for _, issue := range r.Issues {
		if _, err := fmt.Fprintf(w, "%s: %s\nfix: %s\n", issue.Code, strconv.QuoteToGraphic(issue.Message), strconv.QuoteToGraphic(issue.Fix)); err != nil {
			return err
		}
	}
	if r.Note != "" {
		if _, err := fmt.Fprintf(w, "note: %s\n", r.Note); err != nil {
			return err
		}
	}
	_, err := fmt.Fprintln(w, "No line was moved. This report is not a qualification receipt.")
	return err
}
