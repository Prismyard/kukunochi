package receipt

import (
	"fmt"
	"strings"
)

func validateDefaultDetach(pair Pair, policy ValidationPolicy, ops jsonOps) (ValidatedPair, error) {
	intent, terminal, err := decodePair(pair, ops, false)
	if err != nil {
		return ValidatedPair{}, err
	}
	if err := requirePairEnvelope(pair, intent, terminal, policy,
		defaultDetachIntentSchema, defaultDetachTerminalSchema, "default-detach-"); err != nil {
		return ValidatedPair{}, err
	}
	parents, ok := fieldString(intent, "expected", "default_parents")
	if !ok || !twoCommitIDs(parents) {
		return ValidatedPair{}, fmt.Errorf("%s intent has invalid protected parents", pair.Transaction)
	}
	parts := strings.Split(parents, ",")
	localTrunk, _ := fieldString(intent, "expected", "local_trunk")
	gitTrunk, _ := fieldString(intent, "expected", "git_trunk")
	if !isOpaque(intent, "transaction_id") || !isUTC(intent, "created_at_utc") || !isOpaque(intent, "actor", "name") ||
		!stringIs(intent, "self_declared", "actor", "attribution_status") ||
		!isOpaque(intent, "authorization", "basis") || !isOpaque(intent, "qualified_operation") ||
		!isCommit(intent, "expected", "local_trunk") || !isCommit(intent, "expected", "git_trunk") ||
		localTrunk != gitTrunk || !isCommit(intent, "expected", "default_target") ||
		parts[0] != localTrunk || !isOpaque(intent, "expected", "retained_bookmark") ||
		!isCommit(intent, "expected", "historical_main") ||
		!stringIs(intent, "create_new_empty_default_child_from_exact_trunk_without_rewriting_protected_merge", "mutation") ||
		!isOpaque(intent, "expected_terminal") {
		return ValidatedPair{}, fmt.Errorf("%s default-detach intent is malformed", pair.Transaction)
	}

	createdIntent, _ := fieldString(intent, "created_at_utc")
	createdTerminal, _ := fieldString(terminal, "created_at_utc")
	before, _ := fieldString(terminal, "default_target", "before")
	after, _ := fieldString(terminal, "default_target", "after")
	qualified, _ := fieldString(intent, "qualified_operation")
	expectedTarget, _ := fieldString(intent, "expected", "default_target")
	expectedBookmark, _ := fieldString(intent, "expected", "retained_bookmark")
	expectedMain, _ := fieldString(intent, "expected", "historical_main")
	actorName, _ := fieldString(intent, "actor", "name")
	if !stringIs(terminal, "RECOVERED", "state") || !isUTC(terminal, "created_at_utc") ||
		createdIntent > createdTerminal || !stringIs(terminal, actorName, "actor", "name") ||
		!stringIs(terminal, "self_declared", "actor", "attribution_status") ||
		!stringIs(terminal, qualified, "operation", "before") || !isOpaque(terminal, "operation", "after") ||
		!stringIs(terminal, localTrunk, "trunk", "local") || !stringIs(terminal, gitTrunk, "trunk", "git") ||
		!stringIs(terminal, localTrunk, "trunk", "alias") || !stringIs(terminal, expectedTarget, "default_target", "before") ||
		!isCommit(terminal, "default_target", "after") || after == before || after == localTrunk ||
		!stringIs(terminal, parents, "default_target", "parents_before") ||
		!stringIs(terminal, localTrunk, "default_target", "parent_after") ||
		!stringIs(terminal, "empty", "default_target", "state_after") ||
		!stringIs(terminal, "clean", "default_target", "conflict_after") ||
		!stringIs(terminal, "", "default_target", "bookmarks_after") ||
		!boolIs(terminal, true, "default_target", "filesystem_matches_trunk") ||
		!stringIs(terminal, expectedTarget, "protected_carrier", "commit_id") ||
		!stringIs(terminal, expectedBookmark, "protected_carrier", "bookmark") ||
		!boolIs(terminal, true, "protected_carrier", "unchanged") ||
		!stringIs(terminal, expectedMain, "historical_main", "commit_id") ||
		!boolIs(terminal, true, "historical_main", "unchanged") ||
		!stringIs(terminal, "created_new_empty_default child from exact trunk; no rebase, op undo, op restore, abandon, or protected-reference move", "mutation") {
		return ValidatedPair{}, fmt.Errorf("%s default-detach terminal is malformed", pair.Transaction)
	}
	return ValidatedPair{
		Family: pair.Family, Transaction: pair.Transaction, SchemaVersion: 1, TerminalState: "RECOVERED",
		projection: pairProjection{
			family: pair.Family, state: "RECOVERED", localTrunk: localTrunk, gitTrunk: gitTrunk,
			aliasTarget: localTrunk, defaultTarget: after, defaultParent: localTrunk,
			defaultState: "empty", defaultConflict: "clean", defaultBookmarks: "", physicalMatch: true,
		},
	}, nil
}

func validateDefaultRepair(pair Pair, policy ValidationPolicy, ops jsonOps) (ValidatedPair, error) {
	intent, terminal, err := decodePair(pair, ops, false)
	if err != nil {
		return ValidatedPair{}, err
	}
	if err := requirePairEnvelope(pair, intent, terminal, policy,
		defaultRepairIntentSchema, defaultRepairTerminalSchema, "default-repair-"); err != nil {
		return ValidatedPair{}, err
	}
	if !shellExtractedStringIs(intent, defaultRepairTerminalSchema, "expected_terminal", "schema") {
		return ValidatedPair{}, fmt.Errorf("%s default-repair intent names an unexpected terminal", pair.Transaction)
	}
	createdIntent, _ := fieldString(intent, "created_at_utc")
	qualifiedAt, _ := fieldString(intent, "qualified_at_utc")
	localTrunk, _ := fieldString(intent, "expected", "local_trunk")
	gitTrunk, _ := fieldString(intent, "expected", "git_trunk")
	expectedTarget, _ := fieldString(intent, "expected", "default_target")
	expectedParent, _ := fieldString(intent, "expected", "default_parent")
	leaseID, _ := shellExtractedString(intent, "maintenance_lease", "id")
	if !isUTC(intent, "created_at_utc") || !isUTC(intent, "qualified_at_utc") || qualifiedAt > createdIntent ||
		!isOpaque(intent, "qualified_operation") || !isCommit(intent, "expected", "local_trunk") ||
		!isCommit(intent, "expected", "git_trunk") || localTrunk != gitTrunk ||
		!stringIs(intent, "trunk", "expected", "trunk_alias_config") ||
		!isCommit(intent, "expected", "default_target") || !isCommit(intent, "expected", "default_parent") ||
		!isOpaque(intent, "expected", "retained_bookmark") ||
		!stringIs(intent, localTrunk, "observed_before", "local_trunk") ||
		!stringIs(intent, gitTrunk, "observed_before", "git_trunk") ||
		!stringIs(intent, localTrunk, "observed_before", "trunk_alias_target") ||
		!stringIs(intent, "trunk", "observed_before", "trunk_alias_config") ||
		!stringIs(intent, expectedTarget, "observed_before", "default_target") ||
		!stringIs(intent, expectedParent, "observed_before", "default_parent") ||
		!boolIs(intent, false, "mutation_attempted") || !hasString(intent, "expected_terminal", "path") ||
		!hasString(intent, "maintenance_lease", "id") ||
		!stringIs(intent, "DEFAULT_PROJECTION_REPAIR_ONLY", "maintenance_lease", "scope") ||
		!stringIs(intent, "self_declared", "maintenance_lease", "attribution_status") ||
		!boolIs(intent, false, "maintenance_lease", "authority") {
		return ValidatedPair{}, fmt.Errorf("%s default-repair intent is malformed", pair.Transaction)
	}

	state, ok := fieldString(terminal, "state")
	if !ok || state != "REPAIRED" && state != "ABORTED_BEFORE_MUTATION" {
		return ValidatedPair{}, fmt.Errorf("%s default-repair terminal holds future mutation", pair.Transaction)
	}
	createdTerminal, _ := fieldString(terminal, "created_at_utc")
	terminalQualifiedAt, _ := fieldString(terminal, "qualified_at_utc")
	qualifiedOperation, _ := fieldString(intent, "qualified_operation")
	before, _ := fieldString(terminal, "default_target", "before")
	after, _ := fieldString(terminal, "default_target", "after")
	if !stringIs(terminal, "QUALIFIED", "intent", "state") || !isUTC(terminal, "created_at_utc") ||
		!isUTC(terminal, "qualified_at_utc") || terminalQualifiedAt > createdTerminal || createdIntent > createdTerminal ||
		terminalQualifiedAt != qualifiedAt || !stringIs(terminal, qualifiedOperation, "qualified_operation") ||
		!isOpaque(terminal, "final_operation") || !stringIs(terminal, leaseID, "maintenance_lease", "id") ||
		!stringIs(terminal, "DEFAULT_PROJECTION_REPAIR_ONLY", "maintenance_lease", "scope") ||
		!stringIs(terminal, "self_declared", "maintenance_lease", "attribution_status") ||
		!boolIs(terminal, false, "maintenance_lease", "authority") ||
		!fieldsEqual(terminal, []string{"expected", "local_trunk"}, intent, []string{"expected", "local_trunk"}) ||
		!fieldsEqual(terminal, []string{"expected", "git_trunk"}, intent, []string{"expected", "git_trunk"}) ||
		!stringIs(terminal, "trunk", "expected", "trunk_alias_config") ||
		!fieldsEqual(terminal, []string{"expected", "default_target"}, intent, []string{"expected", "default_target"}) ||
		!fieldsEqual(terminal, []string{"expected", "default_parent"}, intent, []string{"expected", "default_parent"}) ||
		!fieldsEqual(terminal, []string{"expected", "retained_bookmark"}, intent, []string{"expected", "retained_bookmark"}) ||
		!isCommit(terminal, "default_target", "before") || !isCommit(terminal, "default_target", "after") || before != expectedTarget ||
		!isCommit(terminal, "observed_after", "local_trunk") || !isCommit(terminal, "observed_after", "git_trunk") ||
		!isCommit(terminal, "observed_after", "trunk_alias_target") ||
		!stringIs(terminal, "trunk", "observed_after", "trunk_alias_config") ||
		!isCommit(terminal, "observed_after", "default_parent") ||
		!hasString(terminal, "observed_after", "default_state") || !hasString(terminal, "observed_after", "default_conflict") ||
		!hasString(terminal, "observed_after", "default_bookmarks") || !hasString(terminal, "observed_after", "default_descendants") ||
		!hasString(terminal, "observed_after", "default_workspaces") ||
		!isCommit(terminal, "protected_parent", "commit_id") ||
		!hasArray(terminal, "protected_parent", "local_bookmarks_before") ||
		!hasArray(terminal, "protected_parent", "local_bookmarks_after") ||
		!isCommit(terminal, "protected_parent", "retained_bookmark_target_before") ||
		!isCommit(terminal, "protected_parent", "retained_bookmark_target_after") ||
		!isOptionalCommit(terminal, "historical_main", "before") || !isOptionalCommit(terminal, "historical_main", "after") ||
		!isOptionalCommit(terminal, "historical_main", "git_before") || !isOptionalCommit(terminal, "historical_main", "git_after") ||
		!repairMutationAttemptMatches(terminal, state) {
		return ValidatedPair{}, fmt.Errorf("%s default-repair terminal is malformed", pair.Transaction)
	}
	stage, _ := fieldString(terminal, "stage")
	if state == "REPAIRED" {
		if stage != state ||
			!stringIs(terminal, localTrunk, "observed_after", "local_trunk") ||
			!stringIs(terminal, gitTrunk, "observed_after", "git_trunk") ||
			!stringIs(terminal, localTrunk, "observed_after", "trunk_alias_target") ||
			!stringIs(terminal, "trunk", "observed_after", "trunk_alias_config") ||
			!stringIs(terminal, localTrunk, "observed_after", "default_parent") ||
			!stringIs(terminal, "empty", "observed_after", "default_state") ||
			!stringIs(terminal, "clean", "observed_after", "default_conflict") ||
			!stringIs(terminal, "", "observed_after", "default_bookmarks") ||
			!stringIs(terminal, "0", "observed_after", "default_descendants") ||
			!stringIs(terminal, "default", "observed_after", "default_workspaces") ||
			!stringIs(terminal, expectedParent, "protected_parent", "commit_id") ||
			!stringIs(terminal, expectedParent, "protected_parent", "retained_bookmark_target_before") ||
			!stringIs(terminal, expectedParent, "protected_parent", "retained_bookmark_target_after") ||
			!fieldsEqual(terminal, []string{"historical_main", "before"}, terminal, []string{"historical_main", "after"}) ||
			!fieldsEqual(terminal, []string{"historical_main", "git_before"}, terminal, []string{"historical_main", "git_after"}) {
			return ValidatedPair{}, fmt.Errorf("%s REPAIRED relation is malformed", pair.Transaction)
		}
	} else if stage != state || after != before ||
		!stringIs(terminal, localTrunk, "observed_after", "local_trunk") ||
		!stringIs(terminal, gitTrunk, "observed_after", "git_trunk") ||
		!stringIs(terminal, localTrunk, "observed_after", "trunk_alias_target") ||
		!stringIs(terminal, "trunk", "observed_after", "trunk_alias_config") ||
		!stringIs(terminal, expectedParent, "observed_after", "default_parent") ||
		!fieldsEqual(terminal, []string{"historical_main", "before"}, terminal, []string{"historical_main", "after"}) ||
		!fieldsEqual(terminal, []string{"historical_main", "git_before"}, terminal, []string{"historical_main", "git_after"}) {
		return ValidatedPair{}, fmt.Errorf("%s aborted repair relation is malformed", pair.Transaction)
	}
	projection := pairProjection{family: pair.Family, state: state}
	if state == "REPAIRED" {
		projection.localTrunk = localTrunk
		projection.gitTrunk = gitTrunk
		projection.aliasTarget = localTrunk
		projection.aliasConfig = "trunk"
		projection.defaultTarget = after
		projection.defaultParent = localTrunk
	}
	return ValidatedPair{Family: pair.Family, Transaction: pair.Transaction, SchemaVersion: 2, TerminalState: state, projection: projection}, nil
}

func repairMutationAttemptMatches(terminal jsonView, state string) bool {
	return boolIs(terminal, state == "REPAIRED", "mutation_attempted")
}

func twoCommitIDs(value string) bool {
	parts := strings.Split(value, ",")
	return len(parts) == 2 && parts[0] != parts[1] && jqCommitText(parts[0]) && jqCommitText(parts[1])
}

// jq's `$` anchor also matches immediately before one final LF. The source
// two_commit_ids predicate applies that regex independently to each split
// parent, unlike the generation family's explicit byte-length guards.
func jqCommitText(value string) bool {
	return exactCommitText(strings.TrimSuffix(value, "\n"))
}

func exactCommitText(value string) bool {
	if len(value) < 40 || len(value) > 128 {
		return false
	}
	for _, c := range []byte(value) {
		if c < '0' || c > '9' && c < 'a' || c > 'f' {
			return false
		}
	}
	return true
}

func hasString(value jsonView, path ...string) bool {
	_, ok := fieldString(value, path...)
	return ok
}

func hasArray(value jsonView, path ...string) bool {
	_, ok := fieldArray(value, path...)
	return ok
}
