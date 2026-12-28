package nativehelperport

import "strings"

// CheckDefaultDispatch verifies the persistent configuration used for stock
// JJ dispatch. The caller supplies the child's environment and rechecks the
// observation before launch. Both captures are private to this call.
func (c ConfigSource) CheckDefaultDispatch(workspace, protectedProfile string) error {
	if _, _, ok := ProtectedProfileLines(protectedProfile); !ok {
		return configError("PROFILE_INVALID", "direct default dispatch requires a protected-line profile")
	}
	for _, entry := range c.Environment {
		key, value, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(key, "JJ_CONFIG_") && value != "" {
			return configError("JJ_CONFIG_INVALID", "unverified direct configuration override")
		}
	}
	_, err := stableCapturePair(func() (object, error) {
		return c.captureOnce(workspace, protectedProfile, true)
	})
	return err
}

func dispatchConfigMember(entries []member) (bool, error) {
	var metadata, config bool
	for _, entry := range entries {
		if kind(&entry.s) != "regular" {
			return false, configError("SOURCE_NOT_REGULAR", "secure configuration directory contains a non-regular member")
		}
		switch entry.name {
		case "metadata.binpb":
			metadata = true
		case "config.toml":
			config = true
		default:
			return false, configError("CONFIG_PROFILE", "secure configuration directory contains an unknown member")
		}
	}
	if !metadata {
		return false, configError("SECURE_OWNER_MISMATCH", "secure directory has no owner metadata")
	}
	return config, nil
}
