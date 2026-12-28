package plan

import (
	"path/filepath"
	"strings"
)

// CargoWallCheck identifies the one direct Cargo command shape supported by
// owned_wall_disk_v1. It is shared by profile validation and node execution,
// so an unsupported Cargo-shaped command cannot silently lose target binding.
// The returned false means that the argv is an ordinary non-Cargo check; it is
// not a claim that arbitrary programs cannot themselves launch Cargo.
func CargoWallCheck(argv []string) (bool, error) {
	ok, _, err := cargoWallCheck(argv)
	return ok, err
}

// CargoWallHome returns the declared account home for a valid direct Cargo
// vector. A node must independently compare this value with its real account;
// the profile value alone does not authorize access to another account.
func CargoWallHome(argv []string) (string, error) {
	ok, home, err := cargoWallCheck(argv)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", invalid("Profile check is not a supported cargo wall vector")
	}
	return home, nil
}

func cargoWallCheck(argv []string) (bool, string, error) {
	if len(argv) == 0 {
		return false, "", nil
	}
	candidate := cargoExecutable(argv[0])
	for _, arg := range argv {
		name, _, assignment := strings.Cut(arg, "=")
		if assignment && (name == "CARGO_HOME" || name == "CARGO_INCREMENTAL" ||
			name == "CARGO_TARGET_DIR" || name == "CARGO_BUILD_TARGET_DIR" || name == "CARGO_BUILD_BUILD_DIR") {
			candidate = true
		}
	}
	commandIndex := 0
	if argv[0] == "/usr/bin/env" {
		commandIndex = 1
		for commandIndex < len(argv) {
			key, _, ok := strings.Cut(argv[commandIndex], "=")
			if !ok || !cargoEnvName(key) {
				break
			}
			commandIndex++
		}
		if commandIndex < len(argv) {
			candidate = candidate || cargoExecutable(argv[commandIndex])

			if strings.HasPrefix(argv[commandIndex], "-") || strings.Contains(argv[commandIndex], "=") {
				return false, "", invalid("Profile owned cargo target refuses ambiguous env command shapes")
			}
		}
	}
	if commandIndex < len(argv) && isCargoShell(argv[commandIndex]) {
		for _, arg := range argv[commandIndex+1:] {
			if strings.Contains(arg, "cargo") || strings.Contains(arg, "CARGO_") {
				candidate = true
			}
		}
	}
	if !candidate {
		return false, "", nil
	}
	if len(argv) < 3 || argv[0] != "/usr/bin/env" {
		return false, "", invalid("Profile owned cargo target requires a direct /usr/bin/env cargo vector")
	}
	env := map[string]string{}
	command := 1
	for ; command < len(argv); command++ {
		key, value, ok := strings.Cut(argv[command], "=")
		if !ok {
			break
		}
		if !cargoEnvName(key) {
			return false, "", invalid("Profile owned cargo target has an invalid environment assignment")
		}
		if _, exists := env[key]; exists {
			return false, "", invalid("Profile owned cargo target has a duplicate environment assignment")
		}
		env[key] = value
	}
	if command >= len(argv) || argv[command] != "/usr/bin/cargo" || command+1 >= len(argv) {
		return false, "", invalid("Profile owned cargo target requires the exact cargo executable and command")
	}
	for _, key := range []string{"CARGO_TARGET_DIR", "CARGO_BUILD_TARGET_DIR", "CARGO_BUILD_BUILD_DIR"} {
		if _, exists := env[key]; exists {
			return false, "", invalid("Profile owned cargo target cannot be preselected by argv")
		}
	}
	home, hasHome := env["HOME"]
	if !hasHome || home == "/" || !absolute(home) || env["CARGO_HOME"] != filepath.Join(home, ".cargo") || env["CARGO_INCREMENTAL"] != "0" {
		return false, "", invalid("Profile owned cargo target requires absolute HOME, shared CARGO_HOME and disabled incremental compilation")
	}
	for _, arg := range argv[command+1:] {
		for _, option := range []string{"--target-dir", "--build-dir", "--config"} {
			if arg == option || strings.HasPrefix(arg, option+"=") {
				return false, "", invalid("Profile owned cargo target refuses cargo path or configuration overrides")
			}
		}
	}
	return true, home, nil
}

func cargoExecutable(argument string) bool {
	return argument == "cargo" || filepath.Base(argument) == "cargo"
}

func cargoEnvName(name string) bool {
	if name == "" {
		return false
	}
	for i, c := range name {
		if !(c == '_' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || i > 0 && c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

func isCargoShell(command string) bool {
	switch filepath.Base(command) {
	case "sh", "bash", "dash", "zsh", "busybox":
		return true
	}
	return false
}

func validateCargoWallVectors(p Profile) error {
	if p.Qualification == nil || p.Qualification.CargoTargetMode == "" {
		return nil
	}
	var selectedHome string
	for _, set := range p.CheckSets {
		for _, check := range set.Checks {
			cargo, home, err := cargoWallCheck(check.Argv)
			if err != nil {
				return err
			}
			if cargo {
				if set.Execution != "runner" || selectedHome != "" && selectedHome != home {
					return invalid("Profile owned cargo targets require one runner-side account home")
				}
				selectedHome = home
			}
		}
	}
	return nil
}
