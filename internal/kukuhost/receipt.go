package kukuhost

import (
	"errors"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/state"
)

// Receipt records the host's exact successful move and post-update observation.
// The fingerprint binds the actor and the bytes submitted as well as the tips,
// and PolicyDigest/CheckIDs bind the verified host check configuration and tools.
type Receipt struct {
	RequestID    string   `json:"request_id"`
	Fingerprint  string   `json:"fingerprint"`
	PolicyDigest string   `json:"policy_digest,omitempty"`
	CheckIDs     []string `json:"check_ids,omitempty"`
	Repository   string   `json:"repository"`
	Line         string   `json:"line"`
	Expected     string   `json:"expected"`
	Candidate    string   `json:"candidate"`
	Observed     string   `json:"observed"`
}

func landingReceipt(s Submission, observed, policyDigest string, checkIDs []string) Receipt {
	return Receipt{
		RequestID: s.RequestID, Fingerprint: s.Fingerprint(),
		PolicyDigest: policyDigest, CheckIDs: slices.Clone(checkIDs),
		Repository: s.Repository, Line: s.Line, Expected: s.Expected, Candidate: s.Candidate, Observed: observed,
	}
}

func receiptsEqual(a, b Receipt) bool {
	return a.RequestID == b.RequestID &&
		a.Fingerprint == b.Fingerprint &&
		a.PolicyDigest == b.PolicyDigest &&
		slices.Equal(a.CheckIDs, b.CheckIDs) &&
		a.Repository == b.Repository &&
		a.Line == b.Line &&
		a.Expected == b.Expected &&
		a.Candidate == b.Candidate &&
		a.Observed == b.Observed
}

func validPolicyBinding(policyDigest string, checkIDs []string) error {
	if policyDigest == "" {
		if len(checkIDs) != 0 {
			return errors.New("host check IDs require a host policy digest")
		}
		return nil
	}
	if !state.Hex(policyDigest, 64) {
		return errors.New("invalid host policy digest")
	}
	if len(checkIDs) == 0 || len(checkIDs) > 64 {
		return errors.New("host policy binding requires one to 64 check IDs")
	}
	seen := make(map[string]bool, len(checkIDs))
	for _, id := range checkIDs {
		if !portableToken(id, 128) || seen[id] {
			return errors.New("invalid or duplicate host check ID")
		}
		seen[id] = true
	}
	return nil
}

// Validate checks the complete binding before a result is stored or returned.
func (r Result) Validate() error {
	if err := r.Submission.Validate(); err != nil {
		return err
	}
	if r.Fingerprint != r.Submission.Fingerprint() {
		return errors.New("host result has a different input fingerprint")
	}
	if err := validPolicyBinding(r.PolicyDigest, r.CheckIDs); err != nil {
		return err
	}
	if len(r.Detail) > 1024 || !utf8.ValidString(r.Detail) || strings.ContainsAny(r.Detail, "\x00\r\n") {
		return errors.New("invalid host result detail")
	}
	if r.State != Reconciled && r.Recovery != nil {
		return errors.New("only a reconciled result can carry recovery evidence")
	}
	switch r.State {
	case Reconciled:
		if r.Receipt != nil {
			return errors.New("a reconciled result cannot carry a landing receipt")
		}
		if err := r.Recovery.validateFor(r.Submission); err != nil {
			return err
		}
	case Landed:
		want := landingReceipt(r.Submission, r.Submission.Candidate, r.PolicyDigest, r.CheckIDs)
		if r.Receipt == nil || !receiptsEqual(*r.Receipt, want) {
			return errors.New("landed result lacks exact terminal evidence")
		}
	case Received:
		if r.Receipt != nil || r.PolicyDigest != "" || len(r.CheckIDs) != 0 {
			return errors.New("received state cannot carry terminal or policy evidence")
		}
	case Admitted, Refused, Uncertain:
		if r.Receipt != nil {
			return errors.New("only a landed result can carry a landing receipt")
		}
	default:
		return errors.New("unknown host result state")
	}
	return nil
}

// validateFor binds the evidence to the request's own tips: the observed tip is the candidate for
// CONTAINS_CANDIDATE and the expected tip for AT_EXPECTED_ABANDONED. Nothing here can name a landing.
func (r *Recovery) validateFor(s Submission) error {
	if r == nil {
		return errors.New("reconciled result lacks recovery evidence")
	}
	switch r.Basis {
	case ContainsCandidate:
		if r.Observed != s.Candidate {
			return errors.New("recovery evidence does not show the candidate current")
		}
	case AtExpectedAbandoned:
		if r.Observed != s.Expected {
			return errors.New("recovery evidence does not show the expected tip current")
		}
	default:
		return errors.New("unknown recovery basis")
	}
	return nil
}
