package receipt

import (
	"fmt"
	guardjj "github.com/prismyard/kukunochi/internal/jj"
)

const refreshScopedTerminalSchema = "bifrost.trunk-default-projection-refresh-receipt.v2"
const refreshScopedIntentSchema = "bifrost.trunk-default-projection-refresh-intent.v2"

func validateProjectionRefresh(pair Pair, all map[string]Pair, policy ValidationPolicy, ops jsonOps) (ValidatedPair, error) {
	intent, terminal, err := decodePair(pair, ops, true)
	if err != nil {
		return ValidatedPair{}, err
	}
	terminalSchema, _ := fieldString(terminal, "schema")
	scoped := terminalSchema == refreshScopedTerminalSchema
	schemaVersion := 1
	intentSchema := refreshIntentSchema
	if scoped {
		schemaVersion = 2
		if _, ok := fieldString(terminal, "governed_scope"); !ok {
			return ValidatedPair{}, fmt.Errorf("%s scoped refresh evidence is not a string", pair.Transaction)
		}
	}
	if scoped {
		intentSchema = refreshScopedIntentSchema
	}
	if !scoped && terminalSchema != refreshTerminalSchema {
		return ValidatedPair{}, fmt.Errorf("%s unknown refresh schema", pair.Transaction)
	}
	if err := requirePairEnvelope(pair, intent, terminal, policy,
		intentSchema, terminalSchema, "default-projection-refresh-"); err != nil {
		return ValidatedPair{}, err
	}
	intentKeys := []string{"actor", "created_at_utc", "expected", "expected_terminal", "maintenance_lease",
		"mutation", "mutation_attempted", "node", "observed_before", "qualified_at_utc", "qualified_operation",
		"relation", "schema", "state", "transaction_id"}
	if scoped {
		intentKeys = append(intentKeys, "governed_projection_sha256", "governed_boundary_sha256")
		if !isDigest(intent, "governed_projection_sha256") || !isDigest(intent, "governed_boundary_sha256") {
			return ValidatedPair{}, fmt.Errorf("%s scoped refresh baseline digests", pair.Transaction)
		}
	}
	if !hasExactKeys(intent, intentKeys...) ||
		!hasExactKeysAt(intent, []string{"actor"}, "attribution_status", "authority", "name") ||
		!hasExactKeysAt(intent, []string{"maintenance_lease"}, "attribution_status", "authority", "id", "scope") ||
		!hasExactKeysAt(intent, []string{"expected"}, "default_parent", "default_target", "git_trunk", "local_trunk",
			"prior_default_target", "prior_intent_sha256", "prior_terminal_sha256", "prior_transaction_id", "trunk_alias_config") ||
		!hasExactKeysAt(intent, []string{"observed_before"}, "default_conflict", "default_parent", "default_state", "default_target",
			"git_trunk", "local_trunk", "trunk_alias_config", "trunk_alias_target") ||
		!hasExactKeysAt(intent, []string{"relation"}, "current_physical_tree_matches_trunk", "current_tree_id", "empty_diff",
			"prior_parent", "prior_tree_id", "trunk_tree_id") ||
		!hasExactKeysAt(intent, []string{"expected_terminal"}, "path", "schema") {
		return ValidatedPair{}, fmt.Errorf("%s refresh intent has an invalid key set", pair.Transaction)
	}
	created, _ := fieldString(intent, "created_at_utc")
	qualified, _ := fieldString(intent, "qualified_at_utc")
	local, _ := fieldString(intent, "expected", "local_trunk")
	git, _ := fieldString(intent, "expected", "git_trunk")
	target, _ := fieldString(intent, "expected", "default_target")
	parent, _ := fieldString(intent, "expected", "default_parent")
	priorTarget, _ := fieldString(intent, "expected", "prior_default_target")
	priorTransaction, _ := fieldString(intent, "expected", "prior_transaction_id")
	currentTree, _ := fieldString(intent, "relation", "current_tree_id")
	if !isOpaque(intent, "transaction_id") || !isUTC(intent, "created_at_utc") || !isOpaque(intent, "node") ||
		!isUTC(intent, "qualified_at_utc") || qualified > created ||
		!isOpaque(intent, "qualified_operation") || !isOpaque(intent, "actor", "name") ||
		!stringIs(intent, "self_declared", "actor", "attribution_status") || !boolIs(intent, false, "actor", "authority") ||
		!isOpaque(intent, "maintenance_lease", "id") ||
		!stringIs(intent, "DEFAULT_PROJECTION_EVIDENCE_REFRESH_ONLY", "maintenance_lease", "scope") ||
		!stringIs(intent, "self_declared", "maintenance_lease", "attribution_status") || !boolIs(intent, false, "maintenance_lease", "authority") ||
		!isCommit(intent, "expected", "local_trunk") || !isCommit(intent, "expected", "git_trunk") || local != git ||
		!stringIs(intent, "trunk", "expected", "trunk_alias_config") || !isCommit(intent, "expected", "default_target") ||
		!isCommit(intent, "expected", "default_parent") || parent != local || !isCommit(intent, "expected", "prior_default_target") ||
		priorTarget == target || !isOpaque(intent, "expected", "prior_transaction_id") ||
		!isDigest(intent, "expected", "prior_intent_sha256") || !isDigest(intent, "expected", "prior_terminal_sha256") ||
		!stringIs(intent, local, "observed_before", "local_trunk") || !stringIs(intent, git, "observed_before", "git_trunk") ||
		!stringIs(intent, local, "observed_before", "trunk_alias_target") || !stringIs(intent, "trunk", "observed_before", "trunk_alias_config") ||
		!stringIs(intent, target, "observed_before", "default_target") || !stringIs(intent, parent, "observed_before", "default_parent") ||
		!stringIs(intent, "empty", "observed_before", "default_state") || !stringIs(intent, "clean", "observed_before", "default_conflict") ||
		!stringIs(intent, local, "relation", "prior_parent") || !isCommit(intent, "relation", "current_tree_id") ||
		!isCommit(intent, "relation", "prior_tree_id") || !isCommit(intent, "relation", "trunk_tree_id") ||
		!stringIs(intent, currentTree, "relation", "prior_tree_id") || !stringIs(intent, currentTree, "relation", "trunk_tree_id") ||
		!boolIs(intent, true, "relation", "empty_diff") || !boolIs(intent, true, "relation", "current_physical_tree_matches_trunk") ||
		!isOpaque(intent, "expected_terminal", "path") || !stringIs(intent, terminalSchema, "expected_terminal", "schema") ||
		!boolIs(intent, false, "mutation_attempted") ||
		!stringIs(intent, "none_evidence_only_same_parent_projection_refresh", "mutation") ||
		!isSafeTransaction(priorTransaction, "trunk-generation-") {
		return ValidatedPair{}, fmt.Errorf("%s refresh intent is malformed", pair.Transaction)
	}
	prior, ok := all[priorTransaction]
	expectedPriorIntentDigest, _ := shellExtractedString(intent, "expected", "prior_intent_sha256")
	expectedPriorTerminalDigest, _ := shellExtractedString(intent, "expected", "prior_terminal_sha256")
	if !ok || prior.Family != FamilyTrunkGeneration ||
		digest(prior.Intent.Raw) != expectedPriorIntentDigest || digest(prior.Terminal.Raw) != expectedPriorTerminalDigest {
		return ValidatedPair{}, fmt.Errorf("%s bound prior landing is unavailable or changed", pair.Transaction)
	}
	priorValidated, err := validateTrunkGeneration(prior, policy, ops)
	if err != nil || priorValidated.TerminalState != "LANDED" {
		return ValidatedPair{}, fmt.Errorf("%s prior landing is not a valid LANDED generation relation", pair.Transaction)
	}
	priorIntent, priorTerminal, err := decodePair(prior, ops, true)
	if err != nil {
		return ValidatedPair{}, fmt.Errorf("%s prior landing decode: %w", pair.Transaction, err)
	}
	priorIntentTransaction, intentTransactionOK := fieldString(priorIntent, "transaction_id")
	priorTerminalTransaction, terminalTransactionOK := fieldString(priorTerminal, "transaction_id")
	if !intentTransactionOK || !terminalTransactionOK || priorIntentTransaction != priorTransaction ||
		priorTerminalTransaction != priorTransaction {
		return ValidatedPair{}, fmt.Errorf("%s prior landing transaction does not bind exactly", pair.Transaction)
	}
	priorDeclaredTerminal, ok := fieldString(priorIntent, "expected_terminal", "path")
	if !ok || !pathBindsTransaction(priorDeclaredTerminal, priorTransaction, TerminalRecord, policy) {
		return ValidatedPair{}, fmt.Errorf("%s prior landing declared terminal does not bind exactly", pair.Transaction)
	}
	priorDeclaredSchema, ok := fieldString(priorIntent, "expected_terminal", "schema")
	if !ok || !stringIs(priorTerminal, priorDeclaredSchema, "schema") {
		return ValidatedPair{}, fmt.Errorf("%s prior landing terminal schema does not bind exactly", pair.Transaction)
	}
	if !stringIs(priorTerminal, local, "candidate") || !stringIs(priorTerminal, priorTarget, "default_target", "after") ||
		!stringIs(priorTerminal, local, "observed_after", "local_trunk") || !stringIs(priorTerminal, git, "observed_after", "git_trunk") ||
		!stringIs(priorTerminal, local, "observed_after", "trunk_alias_target") || !stringIs(priorTerminal, "trunk", "observed_after", "trunk_alias_config") ||
		!stringIs(priorTerminal, local, "observed_after", "default_parent") || !stringIs(priorTerminal, "empty", "observed_after", "default_state") ||
		!stringIs(priorTerminal, "clean", "observed_after", "default_conflict") || !stringIs(priorTerminal, "", "observed_after", "default_bookmarks") ||
		!stringIs(priorTerminal, "0", "observed_after", "default_descendants") || !stringIs(priorTerminal, "default", "observed_after", "default_workspaces") ||
		!stringIs(priorIntent, "QUALIFIED", "state") {
		return ValidatedPair{}, fmt.Errorf("%s prior landing does not bind the exact projection", pair.Transaction)
	}

	terminalKeys := []string{"actor", "created_at_utc", "expected", "final_operation", "intent", "maintenance_lease",
		"mutation", "mutation_attempted", "node", "observed_after", "prior_landing", "qualified_at_utc",
		"qualified_operation", "relation", "schema", "stage", "state", "transaction_id"}
	if scoped {
		terminalKeys = append(terminalKeys, "governed_scope")
	}
	if !hasExactKeys(terminal, terminalKeys...) ||
		!hasExactKeysAt(terminal, []string{"intent"}, "path", "sha256", "state") ||
		!hasExactKeysAt(terminal, []string{"prior_landing"}, "candidate", "intent_path", "intent_sha256", "schema", "terminal_path",
			"terminal_sha256", "transaction_id") ||
		!hasExactKeysAt(terminal, []string{"observed_after"}, "default_bookmarks", "default_conflict", "default_descendants", "default_parent",
			"default_state", "default_target", "default_workspaces", "git_trunk", "local_trunk", "trunk_alias_config", "trunk_alias_target") {
		return ValidatedPair{}, fmt.Errorf("%s refresh terminal has an invalid key set", pair.Transaction)
	}
	terminalCreated, _ := fieldString(terminal, "created_at_utc")
	state, stateOK := fieldString(terminal, "state")
	priorIntentPath, _ := fieldString(terminal, "prior_landing", "intent_path")
	priorTerminalPath, _ := fieldString(terminal, "prior_landing", "terminal_path")
	priorSchema, _ := fieldString(terminal, "prior_landing", "schema")
	if !stateOK || !isUTC(terminal, "created_at_utc") || created > terminalCreated || !isOpaque(terminal, "node") ||
		!stringIs(terminal, mustFieldString(intent, "node"), "node") || !stringIs(terminal, qualified, "qualified_at_utc") ||
		!stringIs(terminal, mustFieldString(intent, "qualified_operation"), "qualified_operation") || !isOpaque(terminal, "final_operation") ||
		!fieldsEqual(terminal, []string{"actor"}, intent, []string{"actor"}) ||
		!fieldsEqual(terminal, []string{"maintenance_lease"}, intent, []string{"maintenance_lease"}) ||
		!fieldsEqual(terminal, []string{"expected"}, intent, []string{"expected"}) ||
		!fieldsEqual(terminal, []string{"relation"}, intent, []string{"relation"}) || !stringIs(terminal, "QUALIFIED", "intent", "state") ||
		!stringIs(terminal, priorTransaction, "prior_landing", "transaction_id") ||
		!pathBindsTransaction(priorIntentPath, priorTransaction, IntentRecord, policy) ||
		!pathBindsTransaction(priorTerminalPath, priorTransaction, TerminalRecord, policy) ||
		!generationTerminalSchema(priorSchema) ||
		!stringIs(terminal, mustFieldString(intent, "expected", "prior_intent_sha256"), "prior_landing", "intent_sha256") ||
		!stringIs(terminal, mustFieldString(intent, "expected", "prior_terminal_sha256"), "prior_landing", "terminal_sha256") ||
		!stringIs(terminal, local, "prior_landing", "candidate") || !isCommit(terminal, "prior_landing", "candidate") ||
		!isDigest(terminal, "prior_landing", "intent_sha256") || !isDigest(terminal, "prior_landing", "terminal_sha256") ||
		!boolIs(terminal, false, "mutation_attempted") || !stringIs(terminal, "none_evidence_only_same_parent_projection_refresh", "mutation") {
		return ValidatedPair{}, fmt.Errorf("%s refresh terminal is malformed", pair.Transaction)
	}
	switch state {
	case "PROJECTION_REBOUND":
		operationValid := fieldsEqual(terminal, []string{"final_operation"}, terminal, []string{"qualified_operation"})
		if scoped {
			proof, ok := fieldString(terminal, "governed_scope")
			base, _ := fieldString(terminal, "qualified_operation")
			head, _ := fieldString(terminal, "final_operation")
			projection, _ := fieldString(intent, "governed_projection_sha256")
			boundary, _ := fieldString(intent, "governed_boundary_sha256")
			operationValid = ok && guardjj.ValidateAnchoredScopeProof([]byte(proof), base, head, projection, boundary) == nil
		}
		if !stringIs(terminal, state, "stage") ||
			!operationValid ||
			!stringIs(terminal, local, "observed_after", "local_trunk") || !stringIs(terminal, git, "observed_after", "git_trunk") ||
			!stringIs(terminal, local, "observed_after", "trunk_alias_target") || !stringIs(terminal, "trunk", "observed_after", "trunk_alias_config") ||
			!stringIs(terminal, target, "observed_after", "default_target") || !stringIs(terminal, parent, "observed_after", "default_parent") ||
			!stringIs(terminal, "empty", "observed_after", "default_state") || !stringIs(terminal, "clean", "observed_after", "default_conflict") ||
			!stringIs(terminal, "", "observed_after", "default_bookmarks") || !stringIs(terminal, "0", "observed_after", "default_descendants") ||
			!stringIs(terminal, "default", "observed_after", "default_workspaces") {
			return ValidatedPair{}, fmt.Errorf("%s rebound projection relation is malformed", pair.Transaction)
		}
		return ValidatedPair{Family: pair.Family, Transaction: pair.Transaction, SchemaVersion: schemaVersion, TerminalState: state,
			projection: pairProjection{family: pair.Family, state: state, localTrunk: local, gitTrunk: git, aliasTarget: local,
				aliasConfig: "trunk", defaultTarget: target, defaultParent: parent, defaultState: "empty", defaultConflict: "clean",
				defaultBookmarks: "", defaultDescendants: "0", defaultWorkspaces: "default", emptyDiff: true, physicalMatch: true}}, nil
	case "ABORTED_BEFORE_REFRESH":
		if !stringIs(terminal, state, "stage") {
			return ValidatedPair{}, fmt.Errorf("%s aborted refresh relation is malformed", pair.Transaction)
		}
		return ValidatedPair{Family: pair.Family, Transaction: pair.Transaction, SchemaVersion: schemaVersion,
			TerminalState: state, projection: pairProjection{family: pair.Family, state: state}}, nil
	default:
		return ValidatedPair{}, fmt.Errorf("%s refresh terminal holds future work", pair.Transaction)
	}
}

func hasExactKeysAt(value jsonView, path []string, keys ...string) bool {
	nested, ok := value.path(path...)
	return ok && hasExactKeys(nested, keys...)
}

func mustFieldString(value jsonView, path ...string) string {
	result, _ := fieldString(value, path...)
	return result
}

func generationTerminalSchema(schema string) bool {
	return schema == generationTerminalSchemaV2 || schema == generationTerminalSchemaV3 || schema == generationTerminalSchemaV4
}

