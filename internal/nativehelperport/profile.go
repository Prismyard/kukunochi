package nativehelperport

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

type source struct {
	layer, role, path string
	data              []byte
	record            object
}

var protectionAliases = []string{"builtin_immutable_heads()", "immutable()", "immutable_heads()", "trunk()"}

// This exact optional repo definition is the only extension of the original
// closed profile. Builtin immutable heads remain protected.
const boughImmutableHeads = `builtin_immutable_heads() | bookmarks(glob:"bough/*")`

func protectionAlias(s string) bool {
	for _, a := range protectionAliases {
		if s == a {
			return true
		}
	}
	return false
}

// Shape is checked after the owned decoder parses TOML. Documents and output
// remain bounded; arbitrary aliases never enter the protection dependency graph.
func tomlShape(v any, depth int, count *int, order *tomlOrder) error {
	*count++
	if *count > 16384 {
		return configError("TOML_LIMIT", "a config document exceeds its structural node ceiling")
	}
	if depth > 16 {
		return configError("TOML_LIMIT", "a config document exceeds its nesting ceiling")
	}
	switch x := v.(type) {
	case map[string]any:
		if order == nil || len(order.keys) != len(x) {
			return configError("TOML_INVALID", "config map insertion order could not be retained")
		}
		for _, k := range order.keys {
			if err := tomlShape(x[k], depth+1, count, order.fields[k]); err != nil {
				return err
			}
		}
	case []any:
		if order == nil || len(order.elements) != len(x) {
			return configError("TOML_INVALID", "config array insertion order could not be retained")
		}
		for i, c := range x {
			if err := tomlShape(c, depth+1, count, order.elements[i]); err != nil {
				return err
			}
		}
	}
	return nil
}

// Semantic names distinguish a quoted key containing a dot from a dotted key.
// Quote controls before diagnostics normalize whitespace; values never enter it.
func profileName(path []string) string {
	parts := make([]string, len(path))
	for i, part := range path {
		bare := part != ""
		for j := range len(part) {
			bare = bare && tomlBare(part[j])
		}
		parts[i] = part
		if !bare {
			parts[i] = strconv.QuoteToASCII(part)
		}
	}
	return strings.Join(parts, ".")
}

func profileError(s source, code string, path []string, value any, detail, remedy string) error {
	name := "key " + profileName(path)
	if _, table := value.(map[string]any); table {
		name = "table [" + profileName(path) + "]"
	}
	err := configError(code, fmt.Sprintf("source %s layer %s: %s: %s; remedy: %s", s.role, s.layer, name, detail, remedy)).(*Refusal)
	err.semanticProfile = true
	return err
}
func validateProfile(sources []source, profile string) error {
	if _, err := profileID(profile); err != nil {
		return err
	}
	trunks, boughHeads := 0, 0
	wantTrunk := "trunk"
	wantBoughHeads := boughImmutableHeads
	if ref, ok := RegistrarProfileRef(profile); ok {
		wantTrunk = `bookmarks(exact:"` + ref + `")`
	}
	if primary, prefix, ok := ProtectedProfileLines(profile); ok {
		if primary != "trunk" {
			wantTrunk = `bookmarks(exact:"` + primary + `")`
		}
		wantBoughHeads = `builtin_immutable_heads() | bookmarks(glob:"` + prefix + `*")`
	}
	physical := map[string]bool{}
	paths := map[string]bool{}
	for _, s := range sources {
		identity := fmt.Sprint(s.record["identity"])
		if paths[s.path] || physical[identity] {
			return configError("DUPLICATE_CONFIG_SOURCE", "one config file is loaded through more than one source route")
		}
		paths[s.path] = true
		physical[identity] = true
		doc, order, valid := decodeProfileTOML(s.data)
		if !utf8.Valid(s.data) || !valid {
			return configError("TOML_INVALID", s.role+" is not valid duplicate-free TOML")
		}
		n := 0
		if err := tomlShape(doc, 0, &n, order); err != nil {
			return err
		}
		allowed := map[string]map[string]bool{}
		switch s.layer {
		case "system", "user", "jj-config":
			allowed["user"] = map[string]bool{"name": true, "email": true}
		case "repo":
			allowed["snapshot"] = map[string]bool{"max-new-file-size": true}
			allowed["revset-aliases"] = map[string]bool{"trunk()": true, "immutable_heads()": true}
		}

		for _, root := range order.keys {
			value := doc[root]
			path := []string{root}
			if root == "--when" || root == "--scope" {
				return profileError(s, "CONDITIONAL_CONFIG", path, value, "conditional and --scope forms are outside the closed persistent profile", "remove conditional settings from this source")
			}
			if root == "template-aliases" {
				return profileError(s, "PROTECTION_PROFILE", path, value, "file-defined template aliases are outside the closed persistent profile", "remove file-defined template aliases from this source")
			}
			table, ok := value.(map[string]any)
			if root == "revset-aliases" && !ok {
				return profileError(s, "TOML_INVALID", path, value, "revset-aliases must be a TOML table", "restore the exact protected aliases in repo config")
			}
			if root == "revset-aliases" {
				normalizedSeen := map[string]bool{}
				for _, raw := range order.fields[root].keys {
					path := []string{root, raw}
					aliasRemedy := "restore the exact protected aliases in repo config; remove other file-defined aliases"
					if raw == "--when" || raw == "--scope" {
						return profileError(s, "CONDITIONAL_CONFIG", path, table[raw], "conditional and --scope forms are outside the closed persistent profile", aliasRemedy)
					}
					value, ok := table[raw].(string)
					if !ok {
						return profileError(s, "PROTECTION_PROFILE", path, table[raw], "revset aliases must be strings", aliasRemedy)
					}
					normalized := strings.Join(pythonFields(raw), "")
					if normalizedSeen[normalized] || raw != normalized && protectionAlias(normalized) {
						return profileError(s, "ALIAS_SPELLING_AMBIGUOUS", path, value, "a protection alias has an ambiguous spelling", aliasRemedy)
					}
					normalizedSeen[normalized] = true
					if s.layer == "repo" && raw == "trunk()" && value == wantTrunk {
						trunks++
						continue
					}
					if s.layer == "repo" && raw == "immutable_heads()" && value == wantBoughHeads {
						boughHeads++
						continue
					}
					if protectionAlias(normalized) {
						return profileError(s, "PROTECTION_PROFILE", path, value, "a protection alias has a competing file definition", aliasRemedy)
					}
					return profileError(s, "PROTECTION_DEPENDENCY", path, value, "an extra revset alias is outside the closed persistent profile", aliasRemedy)
				}
			}
			permit, present := allowed[root]
			if !ok || !present {
				remedy := "remove this setting from this source's closed persistent profile"
				if root == "user" && s.layer != "system" && s.layer != "user" && s.layer != "jj-config" {
					remedy = "move user.name and user.email to user config under config_home (config_home/.config/jj/config.toml); remove this setting from this source"
				}
				return profileError(s, "CONFIG_PROFILE", path, value, "setting is outside this source's closed persistent profile", remedy)
			}
			for _, key := range order.fields[root].keys {
				path := []string{root, key}
				value := table[key]
				if key == "--when" || key == "--scope" {
					return profileError(s, "CONDITIONAL_CONFIG", path, value, "conditional and --scope forms are outside the closed persistent profile", "remove conditional settings from this source")
				}
				if !permit[key] {
					return profileError(s, "CONFIG_PROFILE", path, value, "setting is outside this source's closed persistent profile", "remove this setting from this source")
				}
				if root == "user" {
					if _, ok := value.(string); !ok {
						return profileError(s, "CONFIG_PROFILE", path, value, "user identity must be a string", "set this identity key to a string in user config under config_home")
					}
				}
				if root == "snapshot" {
					if number, ok := value.(int64); !ok || number != 4194304 {
						return profileError(s, "CONFIG_PROFILE", path, value, "repo snapshot.max-new-file-size must be the integer 4194304", "restore the supported integer snapshot.max-new-file-size in repo config")
					}
				}
			}
		}
	}
	if trunks > 1 || (profile != "configure-bootstrap" && trunks != 1) {
		return configError("PROTECTION_PROFILE", "the exact unconditional repo-level trunk() = trunk definition is not unique")
	}
	if boughHeads > 1 {
		return configError("PROTECTION_PROFILE", "the exact repo-level immutable_heads() definition is not unique")
	}
	return nil
}
