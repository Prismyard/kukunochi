package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/prismyard/kukunochi/internal/boughpublic"
	"github.com/prismyard/kukunochi/internal/kukuland"
	"github.com/prismyard/kukunochi/internal/kukulocal"
	"github.com/prismyard/kukunochi/internal/kukusetup"
	guardruntime "github.com/prismyard/kukunochi/internal/runtime"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
)

// Routing stays with the existing command owner. This adapter supplies the
// concrete source-owned lifetime without installing another command path.
func runPublicBoughLand(ctx context.Context, p publicBoughArgs, cfg settings.Configuration, roots boughpublic.Roots, key boughpublic.Generation, streams guardruntime.Streams) error {
	if ctx == nil || p.action != "land" && p.action != "recover" {
		return errors.New("a live public land or original recovery request is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	expected, err := publicRuntimeRoots(cfg)
	if err != nil || expected != roots {
		return errors.Join(errors.New("Bough land roots differ from the retained project"), err)
	}
	profile, err := state.ParseReference(p.profile)
	if err != nil {
		return err
	}
	observation, err := kukulocal.NewPublicBoughObservation(ctx, cfg, roots, kukusetup.NewOFFDutyVerifier(cfg))
	if err != nil {
		return err
	}
	engine, err := kukuland.New(cfg, roots, profile, observation)
	if err != nil {
		return errors.Join(err, observation.Close())
	}
	var result kukuland.Result
	if p.action == "recover" {
		record, parseErr := state.ParseReference(p.record)
		if parseErr != nil {
			return errors.Join(parseErr, observation.Close())
		}
		result, err = engine.Recover(ctx, p.name, key, record, streams)
	} else {
		candidate := p.commit
		if candidate == "" {
			candidate = "@-"
		}
		result, err = engine.Land(ctx, kukuland.Request{Name: p.name, Candidate: candidate, Expected: p.expected, Actor: p.actor, ReviewApproval: p.reviewApproval}, streams)
	}
	err = errors.Join(err, ctx.Err(), observation.Close())
	return writePublicBoughLandResult(p, result, streams.Stdout, err)
}

func writePublicBoughLandResult(p publicBoughArgs, result kukuland.Result, out io.Writer, outcome error) error {
	if result.State == "" && result.Record == "" && outcome != nil {
		return outcome
	}
	if outcome != nil && result.State == "LOCAL_LANDED" {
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
