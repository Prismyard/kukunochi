package plan

import (
	"encoding/json"
	"fmt"
	"strings"
)

// RenderJSON is the machine output envelope. CanonicalJSON remains the exact
// committed plan payload; this envelope is presentation, not another digest.
func RenderJSON(p *Plan) ([]byte, error) {
	if p == nil || p.digest == "" {
		return nil, invalid("missing plan")
	}
	raw, err := json.Marshal(struct {
		PlanSHA256 string          `json:"plan_sha256"`
		Plan       json.RawMessage `json:"plan"`
	}{PlanSHA256: p.Digest(), Plan: json.RawMessage(p.CanonicalJSON())})
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// RenderScreen has a fixed line count, independent of the number of paths.
// Counts are summaries; the committed JSON retains every row without elision.
func RenderScreen(p *Plan) ([]byte, error) {
	if p == nil || p.digest == "" {
		return nil, invalid("missing plan")
	}
	v := p.View()
	var output strings.Builder
	fmt.Fprintf(&output, "PLAN_SHA256=%s\n", p.Digest())
	fmt.Fprintf(&output, "candidate %s  base %s\n", v.Candidate, v.Expected.Trunk)
	fmt.Fprintf(&output, "trees candidate=%s base=%s\n", v.CandidateTree, v.BaseTree)
	fmt.Fprintf(&output, "caller %s  actor %s (declared)\n", clipped(v.CallerRoot, 64), clipped(v.Actor, 48))
	fmt.Fprintf(&output, "paths %d  scopes %d  hashes %d  deletes %d\n", len(v.ChangedPaths), len(v.Scopes), len(v.SHA256Rows), len(v.Deletes))
	fmt.Fprintf(&output, "artifacts %d  resolves %d  admits %d  admit-merges %d (%s)\n", len(v.Artifacts), len(v.Resolutions), len(v.Admits), len(v.AdmitMerges), v.AdmissionOrigin)
	classes := []string{}
	for _, path := range v.PathClasses {
		classes = append(classes, path.Classes...)
	}
	fmt.Fprintf(&output, "classes %s\n", clipped(strings.Join(uniqueSorted(classes), ", "), 100))
	sets := []string{}
	for _, set := range v.CheckSets {
		sets = append(sets, set.Name+" ("+set.Execution+")")
	}
	fmt.Fprintf(&output, "check sets %s\n", clipped(strings.Join(sets, ", "), 100))
	fmt.Fprintf(&output, "declared checks %d; check-set metadata only, no checks executed\n", len(v.Checks))
	output.WriteString("ENFORCEMENT=cooperative AUTHORITY=false\n")
	return []byte(output.String()), nil
}

func clipped(value string, limit int) string {
	runes := []rune(value)
	if len(runes) <= limit {
		return value
	}
	return string(runes[:limit-3]) + "..."
}
