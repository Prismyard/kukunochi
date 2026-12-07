package kukufold

import (
	"bytes"
	"context"
	"errors"
)

func successorRuntimeKey(b PhaseBinding) string { return b.IntentSHA256 + "/successor" }
func (r *RuntimeTransitions) prepareSuccessor(ctx context.Context, b PhaseBinding) (Preparation, error) {
	ctx, err := r.observation.Context(ctx)
	if err != nil {
		return Preparation{}, err
	}
	key := successorRuntimeKey(b)
	r.mu.Lock()
	previous, ok := r.prepared[key]
	if ok {
		r.mu.Unlock()
		if previous.binding != b {
			return Preparation{}, ErrRuntimeSuccessor
		}
		return Preparation{Binding: b, Native: append([]byte(nil), previous.successor...)}, nil
	}
	if r.attempted[key] {
		r.mu.Unlock()
		return Preparation{}, errors.New("original successor preparation was uncertain; no replacement")
	}
	r.attempted[key] = true
	r.mu.Unlock()
	current, err := r.current(ctx, b)
	if err != nil {
		return Preparation{}, err
	}
	backend, err := r.backend(ctx, current.Live)
	if err != nil {
		return Preparation{}, err
	}
	raw, err := backend.PrepareSuccessor(ctx, current.Live)
	if err != nil {
		return Preparation{}, err
	}
	r.mu.Lock()
	r.prepared[key] = runtimePrepared{binding: b, successor: append([]byte(nil), raw...), backend: backend}
	r.mu.Unlock()
	return Preparation{Binding: b, Native: raw}, nil
}
func (r *RuntimeTransitions) executeSuccessor(ctx context.Context, p Preparation) (PhaseOutcome, error) {
	ctx, err := r.observation.Context(ctx)
	if err != nil {
		return PhaseOutcome{}, err
	}
	r.mu.Lock()
	prepared, ok := r.prepared[successorRuntimeKey(p.Binding)]
	r.mu.Unlock()
	if !ok || prepared.binding != p.Binding || !bytes.Equal(prepared.successor, p.Native) || len(p.Qualification) != 0 {
		return PhaseOutcome{}, errors.New("original process-local successor preparation unavailable; recover without replay")
	}
	proof, err := prepared.backend.ExecuteSuccessor(ctx, p.Native)
	if err != nil {
		return PhaseOutcome{}, err
	}
	return PhaseOutcome{Binding: p.Binding, Proven: true, Native: proof}, nil
}
func (r *RuntimeTransitions) recoverSuccessor(ctx context.Context, b PhaseBinding, current RetainedFold) (PhaseOutcome, error) {
	ctx, err := r.observation.Context(ctx)
	if err != nil {
		return PhaseOutcome{}, err
	}
	if current.Live.Intent != b.Intent {
		return PhaseOutcome{}, ErrRuntimeSuccessor
	}
	raw, err := r.attachments.SuccessorRequest(ctx, b.Intent.Bough, b.IntentSHA256)
	if err != nil {
		return PhaseOutcome{}, err
	}
	var retained []byte
	if current.Origin.Phase == "successor_proven" || current.Origin.Phase == "complete" {
		retained, err = r.attachments.SuccessorProof(ctx, b.Intent.Bough, b.IntentSHA256)
		if err != nil {
			return PhaseOutcome{}, err
		}
	}
	backend, err := r.backend(ctx, current.Live)
	if err != nil {
		return PhaseOutcome{}, err
	}
	proof, err := backend.VerifySuccessor(ctx, raw, retained)
	if err != nil {
		return PhaseOutcome{}, err
	}
	return PhaseOutcome{Binding: b, Proven: true, Native: proof}, nil
}

