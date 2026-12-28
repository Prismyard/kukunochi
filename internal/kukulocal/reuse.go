package kukulocal

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"

	"github.com/prismyard/kukunochi/internal/bundle"
	"github.com/prismyard/kukunochi/internal/checkreuse"
	"github.com/prismyard/kukunochi/internal/kukupolicy"
	"github.com/prismyard/kukunochi/internal/land"
	"github.com/prismyard/kukunochi/internal/plan"
	"github.com/prismyard/kukunochi/internal/qualification"
	"github.com/prismyard/kukunochi/internal/receipt"
	guardruntime "github.com/prismyard/kukunochi/internal/runtime"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
)

const localGreenSourceSchema = "kuku.local-check-green.v1"

const (
	reuseHome = "/kuku-private/home"
	reuseTmp  = "/kuku-private/tmp"
)

type localReuseCommand struct {
	Spec land.LocalCheckSpec `json:"spec"`
	Env  []string            `json:"env"`
}

type localReuseTool struct {
	Path              string   `json:"path"`
	SHA256            string   `json:"sha256"`
	ExecutedArgv      []string `json:"executed_argv"`
	InterpreterPath   string   `json:"interpreter_path"`
	InterpreterSHA256 string   `json:"interpreter_sha256"`
}

type localGreenSource struct {
	Schema string                  `json:"schema"`
	Key    checkreuse.Key          `json:"key"`
	Checks []land.LocalCheckResult `json:"checks"`
}

// Reuse is an explicit cooperative deterministic-check contract, not a claim
// that host libraries, subprocess tools, networks or mutable data are fenced.
func localCommittedChecks(ctx context.Context, d settings.DTO, policySHA string, candidate *bundle.PortableTree, specs []land.LocalCheckSpec, streams guardruntime.Streams) ([]land.LocalCheckResult, error) {
	if d.Qualification.Qualification == nil || d.Qualification.Qualification.GreenReuse == "" {
		return runLocalCommittedChecks(ctx, d, candidate, specs, streams)
	}
	if d.Qualification.Qualification.GreenReuse != plan.GreenReuseExactContentV1 {
		return nil, errors.New("local green reuse policy is unsupported")
	}
	key, commands, tools, err := localReuseInputs(d, policySHA, candidate, specs)
	if err != nil {
		return nil, err
	}
	directory := filepath.Join(d.Roots.State, "check-reuse-local")
	sourceSHA, found, err := checkreuse.Lookup(directory, key)
	if err != nil {
		return nil, errors.Join(errors.New("local green reuse index refused"), err)
	}
	if found {
		checks, err := readLocalGreenSource(directory, sourceSHA, key, commands, tools)
		if err != nil {
			return nil, errors.Join(errors.New("local green reuse source refused"), err)
		}
		keySHA, _ := key.Digest()
		for i := range checks {
			checks[i].Reuse = &receipt.LocalCheckReuse{Schema: receipt.LocalCheckReuseSchema, KeySHA256: keySHA, SourceSHA256: sourceSHA}
			if streams.Stderr != nil {
				if _, err := fmt.Fprintf(streams.Stderr, "CHECK[%s]=GREEN reused=%s\n", checks[i].ID, sourceSHA); err != nil {
					return nil, err
				}
			}
		}
		return checks, nil
	}
	checks, err := runLocalCommittedChecks(ctx, d, candidate, specs, streams)
	if err != nil {
		return checks, err
	}

	if err := receipt.ValidateLocalChecks(specs, checks); err != nil {
		return checks, nil
	}
	after, _, _, err := localReuseInputs(d, policySHA, candidate, specs)
	if err != nil || after != key {
		return nil, errors.Join(errors.New("local green reuse inputs changed during execution"), err)
	}
	if err := validateLocalGreenChecks(checks, commands, tools); err != nil {
		return nil, err
	}
	source := localGreenSource{Schema: localGreenSourceSchema, Key: key, Checks: checks}
	raw, err := state.Encode(source)
	if err != nil {
		return nil, err
	}
	sourceSHA = state.Digest(raw)
	parent, err := state.OpenWriter(d.Roots.State, []string{d.Roots.Repository, d.Roots.Workspaces, d.Roots.Install})
	if err != nil {
		return nil, err
	}
	if err := parent.Close(); err != nil {
		return nil, err
	}
	store, err := state.OpenWriter(directory, []string{d.Roots.Repository, d.Roots.Workspaces, d.Roots.Install})
	if err != nil {
		return nil, err
	}
	err = store.PublishContent("source-"+sourceSHA+".json", raw)
	err = errors.Join(err, store.Close())
	if err != nil {
		return nil, err
	}
	if err := checkreuse.Publish(directory, key, sourceSHA); err != nil {
		return nil, err
	}
	return checks, nil
}

func localReuseInputs(d settings.DTO, policySHA string, candidate *bundle.PortableTree, specs []land.LocalCheckSpec) (checkreuse.Key, []localReuseCommand, []localReuseTool, error) {
	var key checkreuse.Key
	if candidate == nil || d.Qualification.Qualification == nil {
		return key, nil, nil, errors.New("local green reuse requires exact committed inputs")
	}
	path, err := plan.ExecutionPath(d.Qualification)
	if err != nil {
		return key, nil, nil, err
	}
	commands := make([]localReuseCommand, 0, len(specs))
	tools := make([]localReuseTool, 0, len(specs))
	for _, spec := range specs {
		argv, env, err := CheckCommand(spec.Argv, localCheckEnvironment(path, reuseHome, reuseTmp))
		if err != nil {
			return key, nil, nil, err
		}
		sha, err := qualification.ExecutableDigest(argv[0])
		if err != nil || sha != spec.SHA256 {
			return key, nil, nil, errors.Join(errors.New("local green reuse executable pin differs"), err)
		}
		info, err := os.Lstat(argv[0])
		if err != nil || info.Mode().Perm()&0111 == 0 {
			return key, nil, nil, errors.Join(errors.New("local green reuse executable is unavailable"), err)
		}
		executed, interpreter, code := qualification.AdviceCommand(argv)
		if code != "" {
			return key, nil, nil, fmt.Errorf("local green reuse command refused: %s", code)
		}
		tool := localReuseTool{Path: argv[0], SHA256: sha, ExecutedArgv: executed, InterpreterPath: interpreter}
		if interpreter != "" {
			tool.InterpreterSHA256, err = qualification.ExecutableDigest(interpreter)
			if err != nil {
				return key, nil, nil, err
			}
			info, err := os.Lstat(interpreter)
			if err != nil || info.Mode().Perm()&0111 == 0 {
				return key, nil, nil, errors.Join(errors.New("local green reuse interpreter is unavailable"), err)
			}
		}
		commands = append(commands, localReuseCommand{Spec: spec, Env: env})
		tools = append(tools, tool)
	}
	var isolation *kukupolicy.CheckIsolationPolicy
	if d.Qualification.Qualification.Isolation != nil {
		iso := d.Qualification.Qualification.Isolation.Effective()
		isolation = &iso
	}
	inputs, err := state.Encode(struct {
		Schema         string                           `json:"schema"`
		Commands       []localReuseCommand              `json:"commands"`
		OutputCapBytes int                              `json:"output_cap_bytes"`
		TimeoutSeconds int                              `json:"timeout_seconds"`
		Isolation      *kukupolicy.CheckIsolationPolicy `json:"isolation,omitempty"`
	}{"kuku.local-check-inputs.v1", commands, d.Qualification.Qualification.OutputCapBytes, 24 * 60 * 60, isolation})
	if err != nil {
		return key, nil, nil, err
	}
	toolchain, err := state.Encode(struct {
		Schema string           `json:"schema"`
		OS     string           `json:"os"`
		Arch   string           `json:"arch"`
		Tools  []localReuseTool `json:"tools"`
	}{"kuku.local-check-toolchain.v1", runtime.GOOS, runtime.GOARCH, tools})
	if err != nil {
		return key, nil, nil, err
	}
	key = checkreuse.Key{Tree: candidate.Tree(), PolicySHA256: policySHA, InputsSHA256: state.Digest(inputs), ToolchainSHA256: state.Digest(toolchain)}
	_, err = key.Digest()
	return key, commands, tools, err
}

func readLocalGreenSource(directory, sha string, key checkreuse.Key, commands []localReuseCommand, tools []localReuseTool) ([]land.LocalCheckResult, error) {
	if !state.Hex(sha, 64) {
		return nil, errors.New("local green source digest is malformed")
	}
	raw, err := state.Read(directory, "source-"+sha+".json", 16<<20)
	if err != nil || state.Digest(raw) != sha {
		return nil, errors.Join(errors.New("local green source bytes differ"), err)
	}
	var source localGreenSource
	if err := state.Decode(raw, &source); err != nil {
		return nil, err
	}
	canonical, err := state.Encode(source)
	if err != nil || !bytes.Equal(raw, canonical) || source.Schema != localGreenSourceSchema || source.Key != key {
		return nil, errors.New("local green source binding differs")
	}
	if err := validateLocalGreenChecks(source.Checks, commands, tools); err != nil {
		return nil, err
	}
	return source.Checks, nil
}

func recheckLocalReuse(d settings.DTO, policySHA string, candidate *bundle.PortableTree, specs []land.LocalCheckSpec, checks []land.LocalCheckResult) error {
	if len(checks) == 0 || checks[0].Reuse == nil {
		return nil
	}
	if d.Qualification.Qualification == nil || d.Qualification.Qualification.GreenReuse != plan.GreenReuseExactContentV1 {
		return errors.New("local green reuse is not enabled")
	}
	key, commands, tools, err := localReuseInputs(d, policySHA, candidate, specs)
	if err != nil {
		return err
	}
	keySHA, _ := key.Digest()
	provenance := checks[0].Reuse
	if provenance.KeySHA256 != keySHA {
		return errors.New("local green reuse key changed before landing")
	}
	directory := filepath.Join(d.Roots.State, "check-reuse-local")
	sourceSHA, found, err := checkreuse.Lookup(directory, key)
	if err != nil || !found || sourceSHA != provenance.SourceSHA256 {
		return errors.Join(errors.New("local green reuse locator changed before landing"), err)
	}
	origin, err := readLocalGreenSource(directory, sourceSHA, key, commands, tools)
	if err != nil {
		return err
	}
	for i := range origin {
		origin[i].Reuse = provenance
	}
	if !reflect.DeepEqual(origin, checks) {
		return errors.New("local green reuse evidence changed before landing")
	}
	return nil
}

func validateLocalGreenChecks(checks []land.LocalCheckResult, commands []localReuseCommand, tools []localReuseTool) error {
	specs := make([]land.LocalCheckSpec, len(commands))
	for i := range commands {
		specs[i] = commands[i].Spec
	}
	if err := receipt.ValidateLocalChecks(specs, checks); err != nil {
		return err
	}
	if len(tools) != len(checks) {
		return errors.New("local green source tool count differs")
	}
	for i, check := range checks {
		tool := tools[i]
		if check.Reuse != nil || !reflect.DeepEqual(check.ExecutedArgv, tool.ExecutedArgv) || check.InterpreterPath != tool.InterpreterPath || check.InterpreterSHA256 != tool.InterpreterSHA256 {
			return errors.New("local green source execution identity differs")
		}

		home := ""
		for _, entry := range check.Env {
			if strings.HasPrefix(entry, "HOME=") {
				home = strings.TrimPrefix(entry, "HOME=")
			}
		}
		if !filepath.IsAbs(home) || filepath.Clean(home) != home || filepath.Base(home) != "home" || check.Dir != filepath.Join(filepath.Dir(home), "tree") {
			return errors.New("local green source staging roles differ")
		}
		stable := append([]string{}, check.Env...)
		roles := map[string]string{
			"HOME": reuseHome, "TMPDIR": reuseTmp, "TMP": reuseTmp, "TEMP": reuseTmp,
			"XDG_CONFIG_HOME": filepath.Join(reuseHome, ".config"),
			"XDG_CACHE_HOME":  filepath.Join(reuseHome, ".cache"),
			"XDG_DATA_HOME":   filepath.Join(reuseHome, ".local", "share"),
		}
		for n, entry := range stable {
			name, value, _ := strings.Cut(entry, "=")
			if replacement, owned := roles[name]; owned {
				expected := strings.Replace(replacement, "/kuku-private", filepath.Dir(home), 1)
				if value != expected {
					return errors.New("local green source private environment differs")
				}
				stable[n] = name + "=" + replacement
			}
		}
		if !reflect.DeepEqual(stable, commands[i].Env) {
			return errors.New("local green source environment differs")
		}
	}
	return nil
}
