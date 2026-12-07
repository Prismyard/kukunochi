package receipt

import "fmt"

const (
	archiveIncidentTrunk         = "d64a34fb202bdb17d8d224ef77874171803c0850"
	archiveIncidentTarget        = "da6d49178f32d73fe51ea44b20eba0e530ebfad4"
	archiveIncidentCount         = int64(114)
	archiveIncidentBytes         = int64(68552)
	archiveIncidentPathDigest    = "76ec5d3e3192ef62b21a68b7d753f69f90789c2b3a1020eb846be413ecfd52f6"
	archiveIncidentContentDigest = "16f3c9fa20e43a16e7d94775ed8ee7baded78e0147348bfcd144c1cac72b698f"
)

func validateArchiveDetach(pair Pair, policy ValidationPolicy, ops jsonOps) (ValidatedPair, error) {
	if policy.RepositoryRoot == "" || policy.CanonicalRepository == "" {
		return ValidatedPair{}, fmt.Errorf("%s archive-detach repository policy is incomplete", pair.Transaction)
	}
	intent, terminal, err := decodePair(pair, ops, true)
	if err != nil {
		return ValidatedPair{}, err
	}
	if err := requirePairEnvelope(pair, intent, terminal, policy,
		archiveDetachIntentSchema, archiveDetachTerminalSchema, "default-archive-detach-20261006-"); err != nil {
		return ValidatedPair{}, err
	}
	created, _ := fieldString(intent, "created_at_utc")
	qualified, _ := fieldString(intent, "qualified_at_utc")
	local, _ := fieldString(intent, "expected", "local_trunk")
	git, _ := fieldString(intent, "expected", "git_trunk")
	target, _ := fieldString(intent, "expected", "default_target")
	parent, _ := fieldString(intent, "expected", "default_parent")
	main, _ := fieldString(intent, "expected", "historical_main")
	bookmark, _ := fieldString(intent, "expected", "recovery_bookmark")
	tree, _ := fieldString(intent, "target", "root_tree_id")
	operation, _ := fieldString(intent, "qualified_operation")
	mutation, _ := fieldString(intent, "mutation")
	fixture, fixtureOK := fieldBool(intent, "incident", "fixture")
	locks, locksOK := fieldArray(intent, "lifecycle_locks")
	files, filesOK := fieldArray(intent, "delta", "files")
	count, countOK := intent.path("delta", "count")
	bytes, bytesOK := intent.path("delta", "total_bytes")
	if !isOpaqueStrict(intent, "transaction_id") || !isUTC(intent, "created_at_utc") ||
		!isUTC(intent, "qualified_at_utc") || qualified > created ||
		!stringIs(intent, "2026-10-06", "incident", "date") || !boolIs(intent, false, "incident", "reusable") || !fixtureOK ||
		!isOpaqueStrict(intent, "actor", "name") || !stringIs(intent, "self_declared", "actor", "attribution_status") ||
		!isOpaqueStrict(intent, "maintenance_action", "id") ||
		!stringIs(intent, "EXACT_DEFAULT_MESSAGE_ARCHIVE_DETACH_2026_10_06", "maintenance_action", "scope") ||
		!boolIs(intent, false, "maintenance_action", "authority") ||
		!stringIs(intent, "HOUSE", "release", "class") || !boolIs(intent, true, "release", "required") ||
		!isOpaqueStrict(intent, "release", "receipt_id") || !boolIs(intent, false, "release", "helper_authenticates_release") ||
		!isCommit(intent, "expected", "local_trunk") || !isCommit(intent, "expected", "git_trunk") || local != git ||
		!isCommit(intent, "expected", "default_parent") || parent != local ||
		!isCommit(intent, "expected", "default_target") || target == local || !isCommit(intent, "expected", "historical_main") ||
		!isOpaqueStrict(intent, "expected", "recovery_bookmark") || !isCommit(intent, "target", "root_tree_id") ||
		!isOpaqueStrict(intent, "qualified_operation") ||
		!stringIs(intent, local, "observed_before", "local_trunk") || !stringIs(intent, git, "observed_before", "git_trunk") ||
		!stringIs(intent, local, "observed_before", "trunk_alias_target") || !stringIs(intent, "trunk", "observed_before", "trunk_alias_config") ||
		!stringIs(intent, target, "observed_before", "default_target") || !stringIs(intent, parent, "observed_before", "default_parent") ||
		!stringIs(intent, "changes", "observed_before", "default_state") || !stringIs(intent, "clean", "observed_before", "default_conflict") ||
		!stringIs(intent, "", "observed_before", "default_bookmarks") || !stringIs(intent, "0", "observed_before", "default_descendants") ||
		!stringIs(intent, "default", "observed_before", "default_workspaces") || !stringIs(intent, "empty", "observed_before", "target_description") ||
		!locksOK || len(locks) != 2 || !archiveLock(locks[0]) || !archiveLock(locks[1]) ||
		!stringIs(intent, "bridge/receipts/message-archive/", "delta", "archive_prefix") || !countOK || !positiveIntegral(count) ||
		!bytesOK || !positiveIntegral(bytes) || !stringIs(intent, "0600", "delta", "physical_mode") ||
		!boolIs(intent, true, "delta", "physical_verified") || !stringIs(intent, "100644", "delta", "target_git_mode") ||
		!isOpaqueStrict(intent, "delta", "owner") || !isDigest(intent, "delta", "path_stream", "sha256") ||
		!isDigest(intent, "delta", "content_map", "sha256") || !filesOK || !numberEqualsLength(count, len(files)) ||
		!boolIs(intent, false, "mutation_attempted") || !isOpaqueStrict(intent, "expected_terminal", "path") ||
		!isOpaqueStrict(intent, "expected_terminal", "schema") ||
		mutation != "create_recovery_bookmark_then_new_empty_default_child_from_exact_trunk_without_rewriting_changed_carrier" ||
		!shellExtractedStringIs(intent, archiveDetachTerminalSchema, "expected_terminal", "schema") {
		return ValidatedPair{}, fmt.Errorf("%s archive-detach intent is malformed", pair.Transaction)
	}
	firstRoot, _ := fieldString(locks[0], "root")
	secondRoot, _ := fieldString(locks[1], "root")
	if firstRoot >= secondRoot {
		return ValidatedPair{}, fmt.Errorf("%s archive-detach lifecycle roots are not ordered", pair.Transaction)
	}
	if policy.RepositoryRoot == policy.CanonicalRepository {
		if policy.HistoricalMain == "" || policy.CanonicalArchiveLifecycleRoots[0] == "" ||
			policy.CanonicalArchiveLifecycleRoots[1] == "" || policy.CanonicalArchiveOwner == "" {
			return ValidatedPair{}, fmt.Errorf("%s canonical archive policy is incomplete", pair.Transaction)
		}
		if policy.ProductionFalseArchiveFixture || fixture || local != archiveIncidentTrunk || git != archiveIncidentTrunk || parent != archiveIncidentTrunk ||
			target != archiveIncidentTarget || main != policy.HistoricalMain ||
			!numberEqualsInt(count, archiveIncidentCount) || !numberEqualsInt(bytes, archiveIncidentBytes) ||
			firstRoot != policy.CanonicalArchiveLifecycleRoots[0] || secondRoot != policy.CanonicalArchiveLifecycleRoots[1] ||
			!stringIs(intent, policy.CanonicalArchiveOwner, "delta", "owner") ||
			!stringIs(intent, archiveIncidentPathDigest, "delta", "path_stream", "sha256") ||
			!stringIs(intent, archiveIncidentContentDigest, "delta", "content_map", "sha256") {
			return ValidatedPair{}, fmt.Errorf("%s does not bind the authorized archive incident", pair.Transaction)
		}
	} else {
		if !fixture && !policy.ProductionFalseArchiveFixture {
			return ValidatedPair{}, fmt.Errorf("%s noncanonical archive evidence is not marked fixture", pair.Transaction)
		}
		if firstRoot != policy.RepositoryRoot+"/bridge" || secondRoot != parentDirectory(policy.RepositoryRoot)+"/external-bridge" {
			return ValidatedPair{}, fmt.Errorf("%s fixture lifecycle roots do not bind repository", pair.Transaction)
		}
	}

	terminalCreated, _ := fieldString(terminal, "created_at_utc")
	state, stateOK := fieldString(terminal, "state")
	bookmarkCreate, _ := fieldString(terminal, "operation", "bookmark_create")
	operationBefore, _ := fieldString(terminal, "operation", "before")
	if !stateOK || !isUTC(terminal, "created_at_utc") || created > terminalCreated ||
		!fieldsEqual(terminal, []string{"actor"}, intent, []string{"actor"}) ||
		!fieldsEqual(terminal, []string{"incident"}, intent, []string{"incident"}) ||
		!fieldsEqual(terminal, []string{"maintenance_action"}, intent, []string{"maintenance_action"}) ||
		!fieldsEqual(terminal, []string{"release"}, intent, []string{"release"}) ||
		!fieldsEqual(terminal, []string{"expected"}, intent, []string{"expected"}) ||
		!fieldsEqual(terminal, []string{"lifecycle_locks"}, intent, []string{"lifecycle_locks"}) ||
		!fieldsEqual(terminal, []string{"delta"}, intent, []string{"delta"}) ||
		!stringIs(terminal, tree, "target", "root_tree_id_before") || !stringIs(terminal, "QUALIFIED", "intent", "state") ||
		!stringIs(terminal, operation, "operation", "before") || !isOpaqueStrict(terminal, "operation", "bookmark_create") ||
		!isOpaqueStrict(terminal, "operation", "after") || !isOpaqueStrict(terminal, "operation", "bookmark_create_parent") ||
		!isOpaqueStrict(terminal, "operation", "after_parent") || !stringIs(terminal, mutation, "mutation") {
		return ValidatedPair{}, fmt.Errorf("%s archive-detach terminal is malformed", pair.Transaction)
	}
	switch state {
	case "RECOVERED":
		after, _ := fieldString(terminal, "default_target", "after")
		if !stringIs(terminal, "RECOVERED", "stage") || !boolIs(terminal, true, "mutation_attempted") ||
			!isCommit(terminal, "default_target", "after") || after == target || after == local ||
			!stringIs(terminal, local, "default_target", "parent_after") || !stringIs(terminal, "empty", "default_target", "state_after") ||
			!stringIs(terminal, "clean", "default_target", "conflict_after") || !stringIs(terminal, "", "default_target", "bookmarks_after") ||
			!stringIs(terminal, "0", "default_target", "descendants_after") || !stringIs(terminal, "default", "default_target", "workspaces_after") ||
			!boolIs(terminal, true, "default_target", "empty_diff_from_trunk") || !boolIs(terminal, true, "default_target", "filesystem_matches_trunk") ||
			!stringIs(terminal, target, "protected_carrier", "commit_id") || !stringIs(terminal, parent, "protected_carrier", "parent") ||
			!stringIs(terminal, "empty", "protected_carrier", "description") || !stringIs(terminal, bookmark, "protected_carrier", "recovery_bookmark") ||
			!stringIs(terminal, target, "protected_carrier", "recovery_bookmark_target") || !stringIs(terminal, tree, "protected_carrier", "root_tree_id_after") ||
			!boolIs(terminal, true, "protected_carrier", "unchanged") || !stringIs(terminal, main, "historical_main", "before") ||
			!stringIs(terminal, main, "historical_main", "after") || !stringIs(terminal, local, "trunk", "local") ||
			!stringIs(terminal, git, "trunk", "git") || !stringIs(terminal, local, "trunk", "alias") ||
			!stringIs(terminal, "trunk", "trunk", "alias_config") || !stringIs(terminal, operationBefore, "operation", "bookmark_create_parent") ||
			!stringIs(terminal, bookmarkCreate, "operation", "after_parent") || !boolIs(terminal, true, "operation", "linear") {
			return ValidatedPair{}, fmt.Errorf("%s RECOVERED relation is malformed", pair.Transaction)
		}
		return ValidatedPair{Family: pair.Family, Transaction: pair.Transaction, SchemaVersion: 1, TerminalState: state,
			projection: pairProjection{family: pair.Family, state: state, localTrunk: local, gitTrunk: git, aliasTarget: local,
				aliasConfig: "trunk", defaultTarget: after, defaultParent: local, defaultState: "empty", defaultConflict: "clean",
				defaultBookmarks: "", defaultDescendants: "0", defaultWorkspaces: "default", emptyDiff: true,
				physicalMatch: true, carrierUnchanged: true}}, nil
	case "ABORTED_BEFORE_MUTATION":
		if !stringIs(terminal, state, "stage") || !boolIs(terminal, false, "mutation_attempted") || bookmarkCreate != operationBefore {
			return ValidatedPair{}, fmt.Errorf("%s aborted archive relation is malformed", pair.Transaction)
		}
		return ValidatedPair{Family: pair.Family, Transaction: pair.Transaction, SchemaVersion: 1, TerminalState: state,
			projection: pairProjection{family: pair.Family, state: state}}, nil
	default:
		return ValidatedPair{}, fmt.Errorf("%s archive terminal holds future mutation", pair.Transaction)
	}
}

func archiveLock(value jsonView) bool {
	root, ok := fieldString(value, "root")
	return ok && len(root) > 0 && root[0] == '/' && valuePathMatches(value, `^[0-9]+:[0-9]+$`, "device_inode")
}

func positiveIntegral(value jsonView) bool {
	comparison, ok := value.numberCompareInt(0)
	return ok && value.numberIntegral() && comparison > 0
}

func numberEqualsLength(value jsonView, length int) bool {
	return value.numberIntegral() && value.numberEqualsComputedLength(length)
}

func numberEqualsInt(value jsonView, number int64) bool {
	comparison, ok := value.numberCompareInt(number)
	return ok && value.numberIntegral() && comparison == 0
}

func valuePathMatches(value jsonView, pattern string, path ...string) bool {
	field, ok := value.path(path...)
	return ok && field.matches(pattern)
}

func parentDirectory(path string) string {
	for len(path) > 1 && path[len(path)-1] == '/' {
		path = path[:len(path)-1]
	}
	for index := len(path) - 1; index >= 0; index-- {
		if path[index] == '/' {
			if index == 0 {
				return "/"
			}
			return path[:index]
		}
	}
	return "."
}

