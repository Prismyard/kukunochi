package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/prismyard/kukunochi/internal/kukulocal"
	"github.com/prismyard/kukunochi/internal/kukupolicy"
	"github.com/prismyard/kukunochi/internal/kukuproject"
	"github.com/prismyard/kukunochi/internal/kukusetup"
)

func projectDirectory() (string, error) {
	cwd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	_, root, err := kukulocal.CallerDirectory(cwd, "")
	if err != nil {
		return "", err
	}
	if root == "" {
		return "", errors.New("invoke in the configured jj project")
	}
	return root, nil
}

func projectReference(ctx context.Context, input io.Reader, terminal bool, diag io.Writer) (string, error) {
	workspace, err := projectDirectory()
	if err != nil {
		return "", err
	}
	repo, err := kukulocal.ProjectRepository(workspace)
	if err != nil {
		return "", err
	}
	if err = kukuproject.ReconcilePending(workspace); err != nil {
		return "", err
	}
	path := filepath.Join(workspace, kukuproject.Name)
	config, raw, err := kukuproject.Read(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", errors.New("kuku.toml is absent from this workspace; run kuku init here to create and review project settings, or pass --profile <immutable-path@sha256> to use an existing setup")
		}
		return "", err
	}
	if config.CheckUser != nil {
		return "", &kukupolicy.Error{
			Code:    "CHECK_USER_UNAVAILABLE",
			Message: "check_user is not available in this release",
			Fix:     "remove [check_user] from kuku.toml; dedicated check-user execution is not available in this release",
		}
	}
	if ref, err := kukuproject.Trusted(repo, raw); err == nil {
		return ref, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("private project trust refused: %w", err)
	}
	request, err := kukuproject.LocalRequest(repo, workspace, config)
	if err != nil {
		return "", err
	}
	request.Admit, request.AdmitHome = kukulocal.Preflight, kukulocal.PreflightHome
	selected, err := kukusetup.PrepareTools(&request)
	if err != nil {
		return "", err
	}
	if err := checkProjectTools(selected, request); err != nil {
		return "", err
	}
	if _, err = fmt.Fprintf(diag, "kuku: untrusted project config %q\n", path); err != nil {
		return "", err
	}
	if err = showProjectTools(diag, config, selected, request); err != nil {
		return "", err
	}
	if _, err = fmt.Fprint(diag, "Trust these exact settings for this repository? [yes/no] "); err != nil {
		return "", err
	}
	if !terminal {
		return "", errors.New("PROJECT_CONFIG_UNTRUSTED: review the exact command and rerun in a terminal to answer once")
	}
	scanner := initInput(input)
	if !scanner.Scan() || strings.TrimSpace(scanner.Text()) != "yes" {
		return "", errors.New("PROJECT_CONFIG_UNTRUSTED: trust was not granted; no command was run")
	}
	_, current, err := kukuproject.Read(path)
	if err != nil || !bytes.Equal(raw, current) {
		return "", errors.New("project config changed before trust; inspect the new bytes")
	}
	if err = kukusetup.VerifyTools(request); err != nil {
		return "", err
	}
	if err = prepareInitHome(ctx, &request, scanner, terminal, diag); err != nil {
		return "", err
	}
	result, setupErr := kukusetup.Run(ctx, request)
	if setupErr != nil {
		var held *kukusetup.ErrPublicBoughsHeld
		if !errors.As(setupErr, &held) || held == nil {
			return "", setupErr
		}
	}
	_, current, err = kukuproject.Read(path)
	if err != nil || !bytes.Equal(raw, current) {
		persistenceErr := errors.Join(errors.New("project config changed during setup; no trust was saved"), err)
		var held *kukusetup.ErrPublicBoughsHeld
		if errors.As(setupErr, &held) && held != nil {
			retained := &retainedPublicBoughHold{cause: setupErr, held: held, persistenceErr: persistenceErr}
			if err := writeHeldProjectDiagnostic(diag, retained, observeHeldProject(ctx, result, held)); err != nil {
				return "", err
			}
			return "", retained
		}
		return "", persistenceErr
	}
	err = retainProjectSetup(workspace, repo, raw, raw, false, result, setupErr, request)
	if err != nil {
		var retained *retainedPublicBoughHold
		if !errors.As(err, &retained) {
			return "", err
		}
		observed := observeHeldProject(ctx, result, retained.held)
		if err := writeHeldProjectDiagnostic(diag, retained, observed); err != nil {
			return "", err
		}
		if !retained.saved {
			return "", retained
		}
	}
	return result.ProfileReference, nil
}

func runConfig(args []string, out, diag io.Writer) int {
	if len(args) < 1 || args[0] != "export" && args[0] != "import" {
		return usageRefusal(diag, "expected config export or config import FILE", "run kuku help")
	}
	repo, err := projectDirectory()
	if err != nil {
		return writeRefusal(diag, "CONFIG_REFUSED", err, "run from inside a configured Jujutsu project directory")
	}
	if args[0] == "export" && len(args) == 1 {
		_, raw, err := kukuproject.Read(filepath.Join(repo, kukuproject.Name))
		if err == nil {
			_, err = out.Write(raw)
		}
		if err != nil {
			return writeRefusal(diag, "CONFIG_REFUSED", err, "ensure kuku.toml exists and is valid in this project, or run kuku init")
		}
		return 0
	}
	if args[0] == "import" && len(args) == 2 {
		path, err := filepath.Abs(args[1])
		if err == nil {
			_, raw, e := kukuproject.Read(path)
			err = e
			if err == nil {
				err = kukuproject.Write(repo, raw)
			}
		}
		if err != nil {
			return writeRefusal(diag, "CONFIG_REFUSED", err, "pass a readable valid portable kuku.toml file to import into a project without an existing kuku.toml")
		}
		fmt.Fprintln(out, "Imported portable kuku.toml. The next land resolves this machine's tools and asks once before trusting.")
		return 0
	}
	return usageRefusal(diag, "config export takes no arguments; config import takes one TOML file", "redirect export output to a file for migration")
}
