package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/prismyard/kukunochi/internal/kukulocal"
	"github.com/prismyard/kukunochi/internal/kukuproject"
	guardruntime "github.com/prismyard/kukunochi/internal/runtime"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
)

type landAdapter func(context.Context, string, string, string, string, []string, bool, guardruntime.Streams) int
type rollbackAdapter func(context.Context, string, string, string, string, []string, bool, guardruntime.Streams) int
type boughAdapter func(context.Context, string, []string, io.Writer, io.Writer) int

var installedLandAdapter landAdapter
var installedRollbackAdapter rollbackAdapter
var installedBoughAdapter boughAdapter

func runProfileCommand(ctx context.Context, args []string, out, diag io.Writer) int {
	isRollback := args[0] == "rollback"
	isQualify := args[0] == "qualify"
	args = args[1:]
	var reference, candidate, expected, actor, restore string
	var checks []string
	json := false
	seen := map[string]bool{}
	for len(args) > 0 {
		arg := args[0]
		args = args[1:]
		if arg == "--json" {
			if json {
				return usageRefusal(diag, "duplicate --json", "supply each singleton option once")
			}
			json = true
			continue
		}
		switch arg {
		case "--profile", "--expected", "--actor", "--check", "--to":
			if len(args) == 0 || (arg == "--to" && !isRollback) {
				return usageRefusal(diag, "invalid or incomplete profile command option: "+arg, "run kuku --help")
			}
			value := args[0]
			args = args[1:]
			if arg != "--check" && seen[arg] {
				return usageRefusal(diag, "duplicate option: "+arg, "supply each singleton option once")
			}
			seen[arg] = true
			switch arg {
			case "--profile":
				reference = value
			case "--expected":
				expected = value
			case "--actor":
				actor = value
			case "--check":
				checks = append(checks, value)
			case "--to":
				restore = value
			}
		default:
			if isRollback || isQualify || candidate != "" || arg == "" || arg[0] == '-' {
				return usageRefusal(diag, "unexpected argument: "+arg, "supply one candidate or content identifier")
			}
			candidate = arg
		}
	}
	if candidate == "" && !isRollback {
		candidate = "@-"
	}
	if isQualify {
		candidate = ""
	}
	if isRollback && restore == "" {
		return usageRefusal(diag, "rollback needs --to GOOD", "name the tree to restore")
	}
	if reference == "" {
		var err error
		reference, err = projectReference(ctx, os.Stdin, initTerminal(os.Stdin), diag)
		if err != nil {
			fmt.Fprintf(diag, "kuku: PROJECT_CONFIG_REFUSED: %q\n", err.Error())
			return 1
		}
	}
	if _, err := state.ParseReference(reference); err != nil {
		return usageRefusal(diag, "invalid --profile: "+err.Error(), "use an immutable settings FILE@SHA256 reference")
	}
	streams := guardruntime.Streams{Stdin: nil, Stdout: out, Stderr: diag}
	if !state.Hex(expected, 40) || !isRollback && !isQualify && !state.Hex(candidate, 40) || isRollback && !state.Hex(restore, 40) {
		if expected == "" {
			expected = "main"
		}
		ref, _ := state.ParseReference(reference)
		configuration, err := settings.Load(ref)
		if err != nil {
			fmt.Fprintf(diag, "kuku: PROFILE_REFUSED: %q\n", err.Error())
			return usageRefusal(diag, "immutable profile could not be read", "select the current project profile")
		}
		d := configuration.View()

		if d.JJ.Provenance == settings.LocalBytePin {
			names := []string{expected}
			if !isRollback && !isQualify {
				names = append(names, candidate)
			}
			if isRollback {
				names = append(names, restore)
			}
			values, err := resolveProfileNames(ctx, reference, d.Roots.Repository, names, diag)
			if err != nil {
				fmt.Fprintf(diag, "kuku: REVISION_REFUSED: %q\n", diagnosticError(err))
				return 1
			}
			expected = values[0]
			if !isRollback && !isQualify {
				candidate = values[1]
			}
			if isRollback {
				restore = values[1]
			}
		}
	}
	if isQualify {
		candidate = expected
	}
	var pinErr error
	if isRollback {
		_, pinErr = fmt.Fprintf(diag, "kuku: pinned restore=%s expected=%s\n", restore, expected)
	} else {
		_, pinErr = fmt.Fprintf(diag, "kuku: pinned candidate=%s expected=%s\n", candidate, expected)
	}
	if pinErr != nil {
		return reportWriteFailure(diag, pinErr)
	}
	if isQualify {
		return kukulocal.Qualify(ctx, reference, expected, actor, checks, json, streams)
	}
	if !state.Hex(expected, 40) || (!isRollback && !state.Hex(candidate, 40)) || (isRollback && !state.Hex(restore, 40)) {
		return usageRefusal(diag, "land and rollback need full lowercase commit IDs for --expected and candidate or --to", "inspect the selected protected line and pass exact 40-character commit IDs")
	}
	if isRollback && installedRollbackAdapter != nil || !isRollback && installedLandAdapter != nil {
		ref, _ := state.ParseReference(reference)
		cfg, err := settings.Load(ref)
		if err == nil && cfg.View().JJ.Provenance != settings.LocalBytePin {
			d := cfg.View()

			if d.Mode() != settings.LandingLocal || d.StonesMode() != settings.StonesOff {
				legacy, err := kukulocal.LegacyPrimary(cfg)
				if err != nil || !legacy || d.Policy != "house" {
					fmt.Fprintln(diag, "kuku: BOUGH_SCOPE_UNVERIFIED: installed mover requires serialized public scope admission")
					return 1
				}
			}
			if isRollback {
				return installedRollbackAdapter(ctx, reference, expected, restore, actor, checks, json, streams)
			}
			return installedLandAdapter(ctx, reference, candidate, expected, actor, checks, json, streams)
		}
	}
	if isRollback {
		return kukulocal.Rollback(ctx, reference, expected, restore, actor, checks, json, streams)
	}
	return kukulocal.Land(ctx, reference, candidate, expected, actor, checks, json, streams)
}

var errNoCheckProject = errors.New("no configured project for check defaults")

func resolveProfileNames(ctx context.Context, reference, repository string, names []string, diag io.Writer) (result []string, resultErr error) {
	binding, err := kukulocal.Open(ctx, reference)
	if err != nil {
		return nil, err
	}
	defer func() { resultErr = errors.Join(resultErr, binding.Close()) }()
	cwd, err := os.Getwd()
	var workspace string
	if err == nil {
		_, workspace, err = kukulocal.CallerDirectory(cwd, repository)
	}
	if err != nil {
		return nil, err
	}
	if workspace == "" {
		workspace = repository
	}
	reader := binding.Reader
	reader.Dir = workspace
	operation, err := reader.CaptureOperation(ctx, workspace)
	if err != nil {
		return nil, err
	}
	resolved := make(map[string]string)
	for _, name := range names {
		if state.Hex(name, 40) {
			result = append(result, name)
			continue
		}
		value, ok := resolved[name]
		if !ok {
			raw, diagnostic, e := reader.QueryWithDiagnostics(ctx, workspace, operation, "log", "--no-graph", "-r", name, "-T", `commit_id ++ "\n"`)
			value = strings.TrimSuffix(string(raw), "\n")
			if e != nil || len(diagnostic) != 0 || !state.Hex(value, 40) {
				return nil, fmt.Errorf("revision %q must resolve to exactly one commit", name)
			}
			resolved[name] = value
			if _, e = fmt.Fprintf(diag, "kuku: resolved %q = %s\n", name, value); e != nil {
				return nil, e
			}
		}
		result = append(result, value)
	}
	if err := binding.Recheck(ctx); err != nil {
		return nil, err
	}
	return result, nil
}

func inferCheckInputs(ctx context.Context, gitDir, commit, base string, diag io.Writer) (string, string, string, error) {
	workspace, err := projectDirectory()
	if err != nil {
		return "", "", "", errors.Join(errNoCheckProject, err)
	}
	if _, err = os.Lstat(filepath.Join(workspace, kukuproject.Name)); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", "", "", errNoCheckProject
		}
		return "", "", "", err
	}
	reference, err := projectReference(ctx, os.Stdin, initTerminal(os.Stdin), diag)
	if err != nil {
		return "", "", "", err
	}
	ref, err := state.ParseReference(reference)
	if err != nil {
		return "", "", "", err
	}
	configuration, err := settings.Load(ref)
	if err != nil {
		return "", "", "", err
	}
	d := configuration.View()
	if d.JJ.Provenance != settings.LocalBytePin {
		return "", "", "", errors.New("project inference requires a native local-byte-pin profile")
	}
	if gitDir == "" {
		gitDir = filepath.Join(d.Roots.Repository, ".git")
	}
	var names []string
	if base == "" {
		names = append(names, "main")
	}
	if commit == "" {
		names = append(names, "@-")
	}
	{
		values, e := resolveProfileNames(ctx, reference, d.Roots.Repository, names, diag)
		if e != nil {
			return "", "", "", e
		}
		i := 0
		if base == "" {
			base = values[i]
			i++
		}
		if commit == "" {
			commit = values[i]
		}
	}
	return gitDir, commit, base, nil
}

