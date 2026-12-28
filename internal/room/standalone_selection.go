package room

import (
	"errors"
	"path/filepath"
	"strings"
	"time"

	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/state"
)

const MaxReleaseInputs = 16

type releaseInput struct {
	reference state.Reference
	release   Release
	raw       []byte
}

// ReleaseSet preserves exact input references. Duplicate room entries hold that
// room only; neither file order nor the last name mentioned selects a release.
type ReleaseSet struct {
	inputs []releaseInput
}

func ReadReleaseSet(refs []state.Reference, now time.Time) (ReleaseSet, error) {
	set := ReleaseSet{}
	if len(refs) == 0 || len(refs) > MaxReleaseInputs {
		return set, errors.New("release input count must be between one and sixteen")
	}
	seen := map[string]bool{}
	for _, ref := range refs {
		if !canonicalPath(ref.Path) || !state.Hex(ref.SHA256, 64) || seen[ref.Path] {
			return ReleaseSet{}, errors.New("invalid or repeated release input")
		}
		seen[ref.Path] = true
		raw, err := ref.Read(1 << 20)
		if err != nil {
			return ReleaseSet{}, err
		}
		release, err := ParseRelease(raw, now)
		if err != nil {
			return ReleaseSet{}, err
		}
		set.inputs = append(set.inputs, releaseInput{reference: ref, release: release, raw: raw})
	}
	return set, nil
}

// Reference selects only the sole declaration for a room. Exact target and card
// checks still run in Select and in Engine's complete observation gate (no owner
// check: any hand may release a room).
func (s ReleaseSet) Reference(workspace string) (state.Reference, error) {
	var selected state.Reference
	count := 0
	for _, input := range s.inputs {
		for _, entry := range input.release.Workspaces {
			if entry.Workspace == workspace {
				selected = input.reference
				count++
			}
		}
	}
	if count != 1 {
		return state.Reference{}, errors.New("room release missing or duplicated across inputs")
	}
	return selected, nil
}

func (s ReleaseSet) Select(workspace, target, cardSHA string, card Card) (state.Reference, error) {
	selected, err := s.Reference(workspace)
	if err != nil {
		return state.Reference{}, err
	}
	for _, input := range s.inputs {
		if input.reference == selected {
			if _, err := input.release.Admit(workspace, target, cardSHA, card); err != nil {
				return state.Reference{}, err
			}
			return selected, nil
		}
	}
	return state.Reference{}, errors.New("selected release unavailable")
}

func (s ReleaseSet) current(now time.Time) error {
	for _, input := range s.inputs {
		if _, err := ParseRelease(input.raw, now); err != nil {
			return err
		}
	}
	return nil
}

func readRequestRelease(r Request, now time.Time) (Release, []byte, ReleaseSet, error) {
	refs := r.ReleaseInputs
	if len(refs) == 0 {
		refs = []state.Reference{r.Release}
	}
	set, err := ReadReleaseSet(refs, now)
	if err != nil {
		return Release{}, nil, ReleaseSet{}, err
	}
	selected, err := set.Reference(r.Workspace)
	if err != nil || selected != r.Release {
		return Release{}, nil, ReleaseSet{}, errors.Join(err, errors.New("selected release does not match request"))
	}
	for _, input := range set.inputs {
		if input.reference == selected {
			return input.release, input.raw, set, nil
		}
	}
	return Release{}, nil, ReleaseSet{}, errors.New("selected release unavailable")
}

// StandaloneTransactions is an index over one fully validated snapshot. Its
// observations are not authority and never replace Engine's under-lock rescan.
type StandaloneTransactions struct {
	landed map[string][]LandedEvidence
}

func standaloneKey(workspace, target, candidate string) string {
	return workspace + "\x00" + target + "\x00" + candidate
}

func (s StandaloneTransactions) Find(workspace, target, candidate string) (LandedEvidence, error) {
	if !ValidName(workspace) || workspace == "default" || !state.Hex(target, 40) || !state.Hex(candidate, 40) {
		return LandedEvidence{}, errors.New("standalone transaction selection binding unavailable")
	}
	rows := s.landed[standaloneKey(workspace, target, candidate)]
	if len(rows) != 1 {
		return LandedEvidence{}, errors.New("standalone LANDED transaction missing or ambiguous")
	}
	return rows[0], nil
}

// ReadStandaloneTransactions performs full receipt validation once for a rooms
// report, then indexes exact single-head evidence. Train annex membership is a
// separate W7b consumer and is never guessed from a room's name.
func ReadStandaloneTransactions(snapshot receipt.RootSnapshot, policy receipt.ValidationPolicy) (StandaloneTransactions, error) {
	if !canonicalPath(snapshot.Root) {
		return StandaloneTransactions{}, errors.New("standalone receipt root unavailable")
	}
	policy.ReceiptRoot = snapshot.Root
	report := receipt.ValidateSnapshot(snapshot, policy)
	if report.Err != nil || report.PairState != receipt.PairClear {
		return StandaloneTransactions{}, errors.Join(report.Err, errors.New("standalone receipt hold scan not clear"))
	}
	rows := map[string][]byte{}
	for _, row := range snapshot.Records {
		if _, exists := rows[row.Name]; exists {
			return StandaloneTransactions{}, errors.New("duplicate receipt snapshot row")
		}
		rows[row.Name] = row.Raw
	}
	index := StandaloneTransactions{landed: map[string][]LandedEvidence{}}
	for _, pair := range report.Pairs {
		if pair.Family != receipt.FamilyTrunkGeneration || pair.TerminalState != "LANDED" {
			continue
		}
		intent := rows[pair.Transaction+".intent.json"]
		terminal := rows[pair.Transaction+".terminal.json"]
		projection, err := receipt.ProjectTerminal(intent, terminal)
		if err != nil {
			return StandaloneTransactions{}, err
		}
		if projection.State != "LANDED" || projection.TransactionID != pair.Transaction || projection.SchemaVersion != pair.SchemaVersion || !state.Hex(projection.QualifiedOperation, 128) || !state.Hex(projection.FinalOperation, 128) {
			return StandaloneTransactions{}, errors.New("standalone LANDED projection inconsistent")
		}
		for _, bookmark := range projection.CandidateBookmarks {
			workspace, ok := strings.CutPrefix(bookmark, "candidate/")
			if !ok || !ValidName(workspace) || workspace == "default" {
				continue
			}
			selected := LandedEvidence{Workspace: workspace, CarrierBookmark: bookmark, CallerTarget: projection.Expected.CallerTarget, TransactionID: pair.Transaction, Candidate: projection.Candidate, Intent: state.Reference{Path: filepath.Join(snapshot.Root, pair.Transaction+".intent.json"), SHA256: state.Digest(intent)}, Terminal: state.Reference{Path: filepath.Join(snapshot.Root, pair.Transaction+".terminal.json"), SHA256: state.Digest(terminal)}, SchemaVersion: projection.SchemaVersion, QualifiedOperation: projection.QualifiedOperation, FinalOperation: projection.FinalOperation}
			key := standaloneKey(workspace, projection.Expected.CallerTarget, projection.Candidate)
			index.landed[key] = append(index.landed[key], selected)
		}
	}
	return index, nil
}

// DiscoverStandaloneTransaction selects exactly one single-head LANDED pair for
// an observed empty target and its sole parent, never a caller-selected tx id.
func DiscoverStandaloneTransaction(snapshot receipt.RootSnapshot, policy receipt.ValidationPolicy, workspace, target, candidate string) (LandedEvidence, error) {
	index, err := ReadStandaloneTransactions(snapshot, policy)
	if err != nil {
		return LandedEvidence{}, err
	}
	return index.Find(workspace, target, candidate)
}
