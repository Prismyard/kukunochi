package nativehelperport

import (
	"path/filepath"
)

// ObserveConfigStrings reads selected string settings without running jj or
// applying the closed landing profile. It uses the same bounded TOML decoder
// and no-follow source readers as admission. It is diagnostic advice only:
// no capture, configuration or protection proof is published or changed.
// repository is the already-verified default workspace, with an embedded store.
func (c ConfigSource) ObserveConfigStrings(repository string, paths ...[]string) ([]string, error) {
	b := captureBuilder{locations: []object{}, records: []object{}, sources: []source{}}
	if _, err := c.locations(&b); err != nil {
		return nil, err
	}
	home, err := c.home()
	if err != nil {
		return nil, err
	}
	dot := filepath.Join(repository, ".jj")
	store := filepath.Join(dot, "repo")
	for _, entry := range []struct{ marker, role, kind, owner string }{
		{filepath.Join(store, "config-id"), "repo-config-id", "repos", store},
		{filepath.Join(dot, "workspace-config-id"), "workspace-config-id", "workspaces", dot},
	} {
		id, err := b.secureID(entry.marker, entry.role, true)
		if err != nil {
			return nil, err
		}
		if id != "" {
			if _, err = b.secureEntry(entry.kind, id, entry.owner, home); err != nil {
				return nil, err
			}
		}
	}
	values := make([]string, len(paths))
	for _, source := range b.sources {
		fields, _, valid := decodeProfileTOML(source.data)
		if !valid {
			return nil, configError("TOML_INVALID", "configuration cannot be read as bounded TOML")
		}

		_, conditional := fields["--when"]
		_, scoped := fields["--scope"]
		if conditional || scoped {
			return nil, configError("CONDITIONAL_CONFIG", "conditional configuration needs inspection in jj")
		}
		for index, path := range paths {
			var value any = fields
			for _, key := range path {
				table, _ := value.(map[string]any)
				value = table[key]
			}
			if value != nil {
				values[index], _ = value.(string)
			}
		}
	}
	return values, nil
}
