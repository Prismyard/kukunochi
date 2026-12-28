package bundle

import (
	"bytes"
	"errors"
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/state"
)

// Source adapters may retain an existing installation's exact path policy.
var configurationOverride func(string) (string, bool)

func selectedConfiguration(name string) string {
	if configurationOverride != nil {
		if kind, selected := configurationOverride(name); selected {
			return kind
		}
	}
	return portableConfiguration(name)
}

func portableConfiguration(name string) string {
	switch name {
	case ".mcp.json":
		return "mcp"
	case ".vscode/mcp.json":
		return "vscode-mcp"
	}
	if name == ".cargo/config.toml" || strings.HasSuffix(name, "/.cargo/config.toml") {
		return "cargo"
	}
	return ""
}

type mcpConfiguration struct {
	Servers map[string]mcpServer `json:"mcpServers"`
	Inputs  []mcpInput           `json:"inputs,omitempty"`
}

type mcpServer struct {
	Command string            `json:"command"`
	Args    []string          `json:"args,omitempty"`
	Env     map[string]string `json:"env,omitempty"`
}

type mcpInput struct {
	Type        string `json:"type"`
	ID          string `json:"id"`
	Description string `json:"description"`
	Password    bool   `json:"password"`
}

var environmentName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
var executableName = regexp.MustCompile(`^[A-Za-z0-9_.+-]+$`)
var cargoTargetName = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)+$`)

func cleanConfigurationText(value string) bool {
	if !utf8.ValidString(value) {
		return false
	}
	for _, ch := range value {
		if ch < 32 || ch == 127 {
			return false
		}
	}
	return true
}

func configurationExecutable(value string) bool {
	return value != "" && cleanConfigurationText(value) && (executableName.MatchString(value) || strings.HasPrefix(value, "/") && path.Clean(value) == value)
}

func validateConfiguration(kind string, raw []byte) error {
	if len(raw) > maxConfigurationBytes || !utf8.Valid(raw) {
		return errors.New("CONFIG_ENCODING_OR_SIZE")
	}
	switch kind {
	case "mcp", "vscode-mcp":
		return validateMCP(kind, raw)
	case "cargo-env", "cargo-bpf":
		return validateCargo(kind, raw)
	case "cargo":
		if validateCargo("cargo-env", raw) == nil || validateCargo("cargo-bpf", raw) == nil {
			return nil
		}
		return errors.New("CARGO_UNSUPPORTED_STRING_PROFILE")
	}
	return errors.New("CONFIG_PROFILE_UNKNOWN")
}

func validateMCP(kind string, raw []byte) error {
	var config mcpConfiguration
	if err := state.Decode(raw, &config); err != nil {
		return errors.New("MCP_CLOSED_SCHEMA")
	}
	if len(config.Servers) == 0 || len(config.Servers) > 64 || len(config.Inputs) > 64 || kind == "mcp" && len(config.Inputs) != 0 {
		return errors.New("MCP_COLLECTION_SHAPE")
	}
	inputs := map[string]bool{}
	for _, input := range config.Inputs {
		if input.Type != "promptString" || !referenceName.MatchString(input.ID) || input.Description == "" || !cleanConfigurationText(input.Description) {
			return errors.New("MCP_INPUT_SHAPE")
		}
		if _, exists := inputs[input.ID]; exists {
			return errors.New("MCP_DUPLICATE_INPUT")
		}
		inputs[input.ID] = input.Password
	}
	for name, server := range config.Servers {
		if !referenceName.MatchString(name) || !configurationExecutable(server.Command) || len(server.Args) > 256 || len(server.Env) > 256 {
			return errors.New("MCP_SERVER_SHAPE")
		}
		for _, argument := range append([]string{server.Command}, server.Args...) {
			if !cleanConfigurationText(argument) || !validMCPReferences(argument, inputs, false) {
				return errors.New("MCP_ARGUMENT_OR_REFERENCE")
			}
			if err := scanCredentialAssignments([]byte(argument)); err != nil {
				return errors.New("MCP_INLINE_ARGUMENT_CREDENTIAL")
			}
		}
		for index, argument := range server.Args {
			name := strings.TrimLeft(argument, "-")
			if strings.HasPrefix(argument, "-") && !strings.Contains(argument, "=") && (credentialField(name) || strings.EqualFold(name, "token")) {
				if index+1 >= len(server.Args) || !credentialReference(server.Args[index+1]) || !validMCPReferences(server.Args[index+1], inputs, true) {
					return errors.New("MCP_INLINE_ARGUMENT_CREDENTIAL")
				}
			}
		}
		for key, value := range server.Env {
			if !environmentName.MatchString(key) || !cleanConfigurationText(value) || !validMCPReferences(value, inputs, credentialField(key)) {
				return errors.New("MCP_ENVIRONMENT_OR_REFERENCE")
			}
			if credentialField(key) && (value == "" || !credentialReference(value)) {
				return errors.New("MCP_INLINE_CREDENTIAL")
			}
			if err := scanCredentialAssignments([]byte(value)); err != nil {
				return errors.New("MCP_INLINE_ENVIRONMENT_CREDENTIAL")
			}
		}
	}
	return nil
}

func validMCPReferences(value string, inputs map[string]bool, sensitive bool) bool {
	if sensitive && !(strings.HasPrefix(value, "${env:") || strings.HasPrefix(value, "${input:")) {
		return false
	}
	for remaining := value; ; {
		start := strings.Index(remaining, "${")
		if start < 0 {
			return true
		}
		remaining = remaining[start+2:]
		end := strings.IndexByte(remaining, '}')
		if end < 0 {
			return false
		}
		ref := remaining[:end]
		if name, ok := strings.CutPrefix(ref, "env:"); ok {
			if !environmentName.MatchString(name) {
				return false
			}
		} else if name, ok := strings.CutPrefix(ref, "input:"); ok {
			password, exists := inputs[name]
			if !exists || sensitive && !password {
				return false
			}
		} else {
			return false
		}
		remaining = remaining[end+1:]
	}
}

// cargoStringProfile deliberately supports only single-line TOML string
// assignments and the named tables used by these two build configurations.
// It is not a general TOML parser. Other types, multiline strings, dotted keys,
// quoted table names, arrays and inline tables refuse instead of being guessed.
func cargoStringProfile(kind string, raw []byte) (map[string]string, error) {
	values := map[string]string{}
	tables := map[string]bool{}
	table := ""
	for _, line := range bytes.Split(raw, []byte{'\n'}) {
		text := strings.TrimSpace(string(line))
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		if strings.HasPrefix(text, "[") {
			close := strings.IndexByte(text, ']')
			if close <= 1 || strings.HasPrefix(text, "[[") || strings.TrimSpace(text[close+1:]) != "" && !strings.HasPrefix(strings.TrimSpace(text[close+1:]), "#") {
				return nil, errors.New("CARGO_UNSUPPORTED_TABLE")
			}
			table = text[1:close]
			if table != "env" && table != "build" && !(strings.HasPrefix(table, "target.") && cargoTargetName.MatchString(strings.TrimPrefix(table, "target."))) || tables[table] {
				return nil, errors.New("CARGO_UNKNOWN_OR_DUPLICATE_TABLE")
			}
			if kind == "cargo-env" && table != "env" || kind == "cargo-bpf" && table == "env" {
				return nil, errors.New("CARGO_TABLE_OUTSIDE_PROFILE")
			}
			tables[table] = true
			continue
		}
		key, value, ok := strings.Cut(text, "=")
		key = strings.TrimSpace(key)
		if !ok || table == "" || !environmentName.MatchString(key) {
			return nil, errors.New("CARGO_UNSUPPORTED_ASSIGNMENT")
		}
		qualified := table + "." + key
		if _, exists := values[qualified]; exists {
			return nil, errors.New("CARGO_DUPLICATE_KEY")
		}
		decoded, err := cargoString(strings.TrimSpace(value))
		if err != nil {
			return nil, err
		}
		values[qualified] = decoded
	}
	if kind == "cargo-env" && len(tables) != 1 || kind == "cargo-bpf" && len(tables) != 2 {
		return nil, errors.New("CARGO_TABLE_SET")
	}
	return values, nil
}

func cargoString(raw string) (string, error) {
	if len(raw) < 2 || raw[0] != '"' && raw[0] != '\'' || strings.HasPrefix(raw, `"""`) || strings.HasPrefix(raw, "'''") {
		return "", errors.New("CARGO_STRING_PROFILE_REQUIRED")
	}
	quote := raw[0]
	close := -1
	for i := 1; i < len(raw); i++ {
		if raw[i] == quote {
			close = i
			break
		}
		if quote == '"' && raw[i] == '\\' {
			i++
			if i >= len(raw) || !strings.ContainsRune(`btnfr"\uU`, rune(raw[i])) {
				return "", errors.New("CARGO_INVALID_STRING_ESCAPE")
			}
		}
	}
	if close < 0 || strings.TrimSpace(raw[close+1:]) != "" && !strings.HasPrefix(strings.TrimSpace(raw[close+1:]), "#") {
		return "", errors.New("CARGO_INVALID_STRING")
	}
	value := raw[1:close]
	if quote == '"' {
		var err error
		value, err = strconv.Unquote(raw[:close+1])
		if err != nil {
			return "", errors.New("CARGO_INVALID_STRING")
		}
	}
	if !cleanConfigurationText(value) {
		return "", errors.New("CARGO_CONTROL_CHARACTER")
	}
	return value, nil
}

func validateCargo(kind string, raw []byte) error {
	values, err := cargoStringProfile(kind, raw)
	if err != nil {
		return err
	}
	if kind == "cargo-env" {
		value, ok := values["env.CUDA_HOME"]
		if !ok || len(values) != 1 || !strings.HasPrefix(value, "/") || path.Clean(value) != value || value == "/" {
			return errors.New("CARGO_ENV_CLOSED_SCHEMA")
		}
		return nil
	}
	target, ok := values["build.target"]
	if !ok || !cargoTargetName.MatchString(target) || len(values) != 2 || !configurationExecutable(values["target."+target+".linker"]) {
		return errors.New("CARGO_BPF_CLOSED_SCHEMA")
	}
	return nil
}
