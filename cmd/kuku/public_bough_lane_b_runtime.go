package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/prismyard/kukunochi/internal/boughpublic"
	"github.com/prismyard/kukunochi/internal/kukucreate"
	"github.com/prismyard/kukunochi/internal/kukulocal"
	"github.com/prismyard/kukunochi/internal/kukusetup"
	guardruntime "github.com/prismyard/kukunochi/internal/runtime"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
)

func publicRuntimeRoots(cfg settings.Configuration) (boughpublic.Roots, error) {
	d := cfg.View()
	if !state.Hex(cfg.Digest(), 64) || d.RepositoryIdentity == nil || d.Policy != "wild" || d.Mode() != settings.LandingLocal {
		return boughpublic.Roots{}, errors.New("public runtime requires the exact retained local project profile")
	}
	raw, err := state.Encode(*d.RepositoryIdentity)
	if err != nil {
		return boughpublic.Roots{}, err
	}
	return boughpublic.Roots{Boughs: d.Roots.Boughs, State: d.Roots.State, RepositorySHA256: state.Digest(raw)}, nil
}

func observePublicCheckRuntime(ctx context.Context, cfg settings.Configuration, row boughpublic.Live, commit, base string) (result publicCheckObservation, err error) {
	roots, err := publicRuntimeRoots(cfg)
	if err != nil {
		return result, err
	}
	observation, err := kukulocal.NewPublicBoughObservation(ctx, cfg, roots, kukusetup.NewOFFDutyVerifier(cfg))
	if err != nil {
		return result, err
	}
	defer func() {
		err = errors.Join(err, observation.Close())
		if err != nil {
			result = publicCheckObservation{}
		}
	}()
	observed, err := observation.Check(ctx, row, commit, base)
	if err != nil {
		return result, err
	}
	return publicCheckObservation{
		Operation: observed.Operation, Head: observed.Head, ExecutionSHA256: observed.ExecutionSHA256,
		Base: observed.Base, Candidate: observed.Candidate,
	}, nil
}

func runPublicCreate(ctx context.Context, p publicBoughArgs, cfg settings.Configuration, roots boughpublic.Roots, wall boughpublic.Wall, key boughpublic.Generation, streams guardruntime.Streams) error {
	expected, err := publicRuntimeRoots(cfg)
	if err != nil || expected != roots {
		return errors.Join(errors.New("create runtime roots differ from the retained project"), err)
	}
	profile, err := state.ParseReference(p.profile)
	if err != nil {
		return err
	}
	observation, err := kukulocal.NewPublicBoughObservation(ctx, cfg, roots, kukusetup.NewOFFDutyVerifier(cfg))
	if err != nil {
		return err
	}
	engine, err := kukucreate.New(cfg, roots, profile, observation)
	if err != nil {
		return errors.Join(err, observation.Close())
	}
	var result kukucreate.Result
	if p.action == "recover" {
		record, parseErr := state.ParseReference(p.record)
		if parseErr != nil {
			return errors.Join(parseErr, observation.Close())
		}
		result, err = engine.Recover(ctx, p.name, key, record, streams)
	} else {
		raw, encodeErr := boughpublic.EncodeWall(wall)
		if encodeErr != nil {
			return errors.Join(encodeErr, observation.Close())
		}
		result, err = engine.Create(ctx, kukucreate.Request{Name: p.name, ExpectedMain: p.main, Wall: raw}, streams)
	}
	if closeErr := observation.Close(); closeErr != nil {
		err = errors.Join(err, closeErr)
		result.State = "HELD"
	}
	return writeCreateResult(p, result, streams.Stdout, err)
}

func writeCreateResult(p publicBoughArgs, result kukucreate.Result, out io.Writer, outcome error) error {
	if result.State == "" && result.Record == "" && outcome != nil {
		return outcome
	}
	if outcome != nil && result.State == "LOCAL_FORMATION_VALID" {
		result.State = "HELD"
	}
	var err error
	if p.json {
		err = json.NewEncoder(out).Encode(result)
	} else {
		_, err = fmt.Fprintf(out, "%s %s  phase=%s head=%q record=%q\n", p.name, result.State, result.Phase, result.Head, result.Record)
	}
	return errors.Join(outcome, err)
}

