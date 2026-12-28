package receipt

import (
	"github.com/prismyard/kukunochi/internal/state"
	"strings"
)

// CommitReferences projects commit-valued fields only after full family
// validation. Tree digests and arbitrary strings never become commit evidence.
func CommitReferences(snapshot RootSnapshot, policy ValidationPolicy) (map[string]bool, error) {
	report := ValidateSnapshot(snapshot, policy)
	if report.PairState != PairClear && report.PairState != PairNoLocalEvidence {
		if report.Err != nil {
			return nil, report.Err
		}
		return nil, ErrReceiptValidation
	}
	refs := map[string]bool{}
	add := func(ids ...string) {
		for _, id := range ids {
			if state.Hex(id, 40) {
				refs[id] = true
			}
		}
	}
	for _, pair := range report.Pairs {
		p := pair.projection
		add(p.candidate, p.localTrunk, p.gitTrunk, p.aliasTarget, p.defaultTarget, p.defaultParent)
	}
	pairs, err := ClassifyPairs(snapshot)
	if err != nil {
		return nil, err
	}
	for _, pair := range pairs {
		if pair.Family != FamilyLocalRef {
			for _, record := range []RootRecord{pair.Intent, pair.Terminal} {
				raw, err := (jqSubstrate{}).decode(record.Raw, true)
				if err != nil {
					return nil, err
				}
				v := jsonView{ops: jqSubstrate{}, raw: raw}
				for _, path := range [][]string{
					{"candidate"}, {"expected", "local_trunk"}, {"expected", "git_trunk"}, {"expected", "default_target"}, {"expected", "default_parent"}, {"expected", "caller_target"}, {"expected", "historical_main"}, {"expected", "prior_default_target"},
					{"protected_carrier", "commit_id"}, {"protected_carrier", "parent"}, {"protected_carrier", "recovery_bookmark_target"}, {"protected_parent", "commit_id"}, {"protected_parent", "retained_bookmark_target_before"}, {"protected_parent", "retained_bookmark_target_after"},
					{"default_target", "before"}, {"default_target", "after"}, {"default_target", "parent_after"}, {"historical_main", "before"}, {"historical_main", "after"}, {"historical_main", "commit_id"},
					{"observed_before", "default_target"}, {"observed_before", "default_parent"}, {"observed_before", "trunk_alias_target"}, {"observed_after", "default_target"}, {"observed_after", "default_parent"}, {"observed_after", "trunk_alias_target"},
					{"merge_admission", "canonical_parent"}, {"merge_admission", "top_head"},
				} {
					s, _ := fieldString(v, path...)
					add(s)
				}
				for _, path := range [][]string{{"expected", "default_parents"}, {"default_target", "parents_before"}} {
					s, _ := fieldString(v, path...)
					add(strings.Split(s, ",")...)
				}
				parents, _ := fieldArray(v, "candidate_parents")
				for _, p := range parents {
					s, _ := p.string()
					add(s)
				}
				closure, _ := fieldArray(v, "merge_admission", "closure")
				for _, c := range closure {
					s, _ := fieldString(c, "commit_id")
					add(s)
					parents, _ := fieldArray(c, "parents")
					for _, p := range parents {
						s, _ := p.string()
						add(s)
					}
				}
			}
			continue
		}
		i, t, err := resolvedLocalPair(pair, policy)
		if err != nil {
			return nil, err
		}
		if pair.Settlement.Name != "" {
			var linked LocalSettlement
			if e := canonicalLocal(pair.Settlement.Raw, &linked); e != nil {
				return nil, e
			}
			for _, w := range linked.BeforeMove {
				add(w.Target)
			}
			for _, w := range linked.Current.WorkspaceTargets {
				add(w.Target)
			}
		}
		add(i.Expected, i.Candidate, i.RollbackOf, i.PolicyBase, i.Qualified.Primary, i.Qualified.Git)
		add(i.Qualified.CandidateParents...)
		add(i.Qualified.RangeMerges...)
		for _, w := range i.Qualified.WorkspaceTargets {
			add(w.Target)
		}
		if t.Observed != nil {
			add(t.Observed.Primary, t.Observed.Git)
			add(t.Observed.CandidateParents...)
			for _, w := range t.Observed.WorkspaceTargets {
				add(w.Target)
			}
		}
	}
	return refs, nil
}
