package kukulocal

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"sync"

	"github.com/prismyard/kukunochi/internal/boughpublic"
	"github.com/prismyard/kukunochi/internal/helpers"
	"github.com/prismyard/kukunochi/internal/land"
	"github.com/prismyard/kukunochi/internal/qualification"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/state"
)

type foldPrimaryOrigin struct {
	request  string
	key      boughpublic.Generation
	endpoint string
	evidence []state.Reference
}

var errNoCompletedFoldPrimary = errors.New("no recorded completed fold for external protected primary")

func (o *PublicBoughObservation) completedFoldPrimary(ctx context.Context, operation, main string) error {
	d := o.configuration.View()
	snapshot, fault := boughpublic.ReadSnapshot(ctx, o.roots, o.duties)
	if fault != nil {
		return fault
	}
	var origin foldPrimaryOrigin
	cached, ok := o.foldPrimaries.Load(main)
	if ok {
		origin = cached.(foldPrimaryOrigin)
	} else {
		records, err := receipt.ReadRootSnapshot(d.Roots.Receipts, 16<<20)
		if err != nil {
			return err
		}
		policy := receipt.ValidationPolicy{ReceiptRoot: d.Roots.Receipts, RepositoryRoot: d.Roots.Repository, PrimaryReference: d.Lines().Primary, HistoricalMain: d.HistoricalMain}
		for _, record := range records.Records {
			if !strings.HasPrefix(record.Name, "trunk-generation-native-") || !strings.HasSuffix(record.Name, ".intent.json") {
				continue
			}
			b, id, _, err := receipt.DecodeNonProjectingIntent(record.Raw, policy)
			if err != nil {
				return err
			}
			r, err := receipt.DecodeNativeRequest([]byte(b.NativeRequest))
			if err != nil {
				return err
			}
			if r.Candidate != main || r.Phase != "primary" {
				continue
			}
			if origin.request != "" || record.Name != id+".intent.json" {
				return errors.New("ambiguous retained fold primary")
			}
			origin.request = r.PublicIntentSHA256
			ref := state.Reference{Path: filepath.Join(o.roots.Boughs, "public-v1", "requests", origin.request+".json"), SHA256: origin.request}
			raw, err := ref.Read(boughpublic.RecordLimit)
			if err != nil {
				return err
			}
			var intent boughpublic.Intent
			if err = state.Decode(raw, &intent); err != nil {
				return err
			}
			origin.key = intent.Bough
		}
	}
	if origin.request == "" {
		return errNoCompletedFoldPrimary
	}
	row, _, fault := boughpublic.ReadRetainedOperation(ctx, o.roots, snapshot, origin.key, origin.request)
	if fault != nil {
		return fault
	}
	if row.Intent.Kind != "fold" || row.Event.Phase != "complete" || row.Event.Head != main || row.Intent.Candidate != main {
		return errors.New("completed fold does not bind the current primary")
	}
	if !ok {
		var err error
		origin.endpoint, err = o.authenticateCompletedFold(ctx, row, &origin.evidence)
		if err != nil {
			return err
		}
	}
	if len(origin.evidence) != 2 {
		return errors.New("missing retained fold primary receipts")
	}
	for _, ref := range origin.evidence {
		if _, err := ref.Read(boughpublic.IndexLimit); err != nil {
			return err
		}
	}
	if err := verifyTipHistory(o.binding.Reader, ctx, d.Roots.Repository, origin.endpoint, operation, d.Lines().Primary, main); err != nil {
		return err
	}
	o.foldPrimaries.Store(main, origin)
	return nil
}

// This port is local to read-only retained-fold verification. Each process is
// executed and verified by the existing OFF descendant owner, never directly.
type foldContinuityReader struct {
	mu         sync.Mutex
	life       *qualification.OffNative
	repository string
	returned   map[string]foldContinuityRead
}

type foldContinuityRead struct {
	request land.PublicBoughProcessRequest
	result  land.PublicBoughProcessResult
}

func (p *foldContinuityReader) Run(ctx context.Context, request land.PublicBoughProcessRequest) (land.PublicBoughProcessResult, error) {
	if p.life == nil || request.Dir != p.repository || len(request.ExtraFiles) != 0 || len(request.Stdin) != 0 {
		return land.PublicBoughProcessResult{}, errors.New("read-only retained fold OFF process unavailable")
	}
	ctx, err := p.life.Context(ctx)
	if err != nil {
		return land.PublicBoughProcessResult{}, err
	}
	r := p.life.RunProcess(ctx, helpers.ProcessSpec{Path: request.Executable, Args: request.Args, Env: request.Env, Dir: request.Dir, OutputLimit: request.OutputLimit})
	result := land.PublicBoughProcessResult{Stdout: r.Stdout, Stderr: r.Stderr, Exit: r.Exit}
	if r.Err != nil {
		return result, r.Err
	}
	p.mu.Lock()
	if p.returned == nil {
		p.returned = make(map[string]foldContinuityRead)
	}
	p.returned[request.InvocationSHA256] = foldContinuityRead{request, result}
	p.mu.Unlock()
	return result, nil
}

func (p *foldContinuityReader) Verify(request land.PublicBoughProcessRequest, result land.PublicBoughProcessResult) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	r, ok := p.returned[request.InvocationSHA256]
	delete(p.returned, request.InvocationSHA256)
	if !ok || !reflect.DeepEqual(r.request, request) || !reflect.DeepEqual(r.result, result) {
		return errors.New("retained fold OFF process result differs or was consumed")
	}
	return nil
}
