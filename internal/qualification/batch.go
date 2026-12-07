package qualification

import (
	"context"
	"errors"
	"fmt"
	"sort"
)

const (
	MaxBatchTips        = 64
	MaxBatchConcurrency = 16
)

var (
	ErrBatchEmpty       = errors.New("qualification batch is empty")
	ErrBatchLimit       = errors.New("qualification batch exceeds tip bound")
	ErrBatchConcurrency = errors.New("qualification batch concurrency is outside bound")
	ErrBatchTipID       = errors.New("qualification batch tip ID is not canonical")
	ErrBatchDuplicate   = errors.New("qualification batch tip ID is duplicated")
	ErrBatchOrder       = errors.New("qualification batch tip order is not canonical")
	ErrBatchMismatch    = errors.New("qualification batch does not match prepared tips")
	ErrBatchTipScope    = errors.New("qualification batch tip does not match captured scope candidate")
	ErrBatchScopeReuse  = errors.New("qualification batch reuses a captured scope")
	ErrBatchOperation   = errors.New("qualification batch scope operations diverged")
)

type BatchRequest struct {
	TipID   string
	Scope   *Scope
	Payload []byte
}

type preparedTip struct {
	id   string
	seal *Seal
}

type PreparedBatch struct {
	tips []preparedTip
}

func (b *PreparedBatch) Len() int {
	if b == nil {
		return 0
	}
	return len(b.tips)
}

func (b *PreparedBatch) TipIDs() []string {
	if b == nil {
		return nil
	}
	ids := make([]string, len(b.tips))
	for i := range b.tips {
		ids[i] = b.tips[i].id
	}
	return ids
}

type BatchFoldItem struct {
	tipID     string
	operation string
	seal      *Seal
}

func (i BatchFoldItem) TipID() string            { return i.tipID }
func (i BatchFoldItem) CurrentOperation() string { return i.operation }
func (i BatchFoldItem) Seal() *Seal              { return i.seal }

type BatchFold func(ctx context.Context, tips []BatchFoldItem) error

func PrepareBatch(ctx context.Context, requests []BatchRequest, concurrency int, qualify Qualifier) (*PreparedBatch, error) {
	if len(requests) == 0 {
		return nil, ErrBatchEmpty
	}
	if len(requests) > MaxBatchTips {
		return nil, ErrBatchLimit
	}
	if concurrency < 1 || concurrency > MaxBatchConcurrency {
		return nil, ErrBatchConcurrency
	}
	ordered, err := canonicalBatchRequests(requests, true)
	if err != nil {
		return nil, err
	}
	if qualify == nil {
		return nil, ErrQualifier
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	seals := make([]*Seal, len(ordered))
	errs := make([]error, len(ordered))
	jobs := make(chan int, len(ordered))
	for i := range ordered {
		jobs <- i
	}
	close(jobs)
	workers := min(concurrency, len(ordered))
	done := make(chan struct{}, workers)
	for range workers {
		go func() {
			defer func() { done <- struct{}{} }()
			for i := range jobs {
				request := ordered[i]
				seals[i], errs[i] = prepareBatchTip(ctx, request, qualify)
			}
		}()
	}
	for range workers {
		<-done
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return buildPreparedBatch(ordered, seals, errs)
}

func prepareBatchTip(ctx context.Context, request BatchRequest, qualify Qualifier) (seal *Seal, err error) {
	defer func() {
		if recover() != nil {
			seal = nil
			err = fmt.Errorf("%w: qualifier panic", ErrQualifier)
		}
	}()
	return Prepare(ctx, request.Scope, request.Payload, qualify)
}

func buildPreparedBatch(ordered []BatchRequest, seals []*Seal, errs []error) (*PreparedBatch, error) {
	if len(seals) != len(ordered) || len(errs) != len(ordered) {
		return nil, ErrSeal
	}
	for i := range ordered {
		if errs[i] != nil {
			return nil, fmt.Errorf("qualification tip %s: %w", ordered[i].TipID, errs[i])
		}
		if seals[i] == nil {
			return nil, fmt.Errorf("qualification tip %s: %w", ordered[i].TipID, ErrSeal)
		}
	}
	prepared := &PreparedBatch{tips: make([]preparedTip, len(ordered))}
	for i := range ordered {
		prepared.tips[i] = preparedTip{id: ordered[i].TipID, seal: seals[i]}
	}
	return prepared, nil
}

func GuardedBatchFold(ctx context.Context, prepared *PreparedBatch, current []BatchRequest, acquire Acquire, fold BatchFold) (err error) {
	if acquire == nil || fold == nil {
		return ErrFoldBoundary
	}
	if err := preparedBatchShape(prepared); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	release, err := acquire(ctx)
	if err != nil {
		return err
	}
	if release == nil {
		return ErrFoldBoundary
	}
	defer func() { err = errors.Join(err, release()) }()
	if err := ctx.Err(); err != nil {
		return err
	}

	ordered, err := canonicalBatchRequests(current, false)
	if err != nil {
		return err
	}
	if len(ordered) != len(prepared.tips) {
		return ErrBatchMismatch
	}
	for i := range prepared.tips {
		if ordered[i].TipID != prepared.tips[i].id {
			return ErrBatchMismatch
		}
	}

	for i := range prepared.tips {
		tip := &prepared.tips[i]
		if err := tip.seal.Verify(ordered[i].Scope, ordered[i].Payload); err != nil {
			return fmt.Errorf("qualification tip %s: %w", tip.id, err)
		}
	}

	currentOperation := ""
	for i := range prepared.tips {
		if err := ctx.Err(); err != nil {
			return err
		}
		tip := &prepared.tips[i]
		operation, err := ordered[i].Scope.recheck(ctx)
		if err != nil {
			return fmt.Errorf("qualification tip %s: %w", tip.id, err)
		}
		if !operationID(operation) {
			return fmt.Errorf("qualification tip %s: %w", tip.id, ErrBinding)
		}
		if currentOperation == "" {
			currentOperation = operation
		} else if operation != currentOperation {
			return fmt.Errorf("qualification tip %s: %w", tip.id, ErrBatchOperation)
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	items := make([]BatchFoldItem, len(prepared.tips))
	for i := range prepared.tips {
		items[i] = BatchFoldItem{tipID: prepared.tips[i].id, operation: currentOperation, seal: prepared.tips[i].seal}
	}
	return fold(ctx, items)
}

func QualifyAndFoldBatch(ctx context.Context, requests []BatchRequest, concurrency int, qualify Qualifier, acquire Acquire, fold BatchFold) error {
	if acquire == nil || fold == nil {
		return ErrFoldBoundary
	}
	prepared, err := PrepareBatch(ctx, requests, concurrency, qualify)
	if err != nil {
		return err
	}
	return GuardedBatchFold(ctx, prepared, requests, acquire, fold)
}

func canonicalBatchRequests(requests []BatchRequest, prepare bool) ([]BatchRequest, error) {
	if len(requests) == 0 {
		return nil, ErrBatchEmpty
	}
	if len(requests) > MaxBatchTips {
		return nil, ErrBatchLimit
	}
	ordered := append([]BatchRequest(nil), requests...)
	for i := range ordered {
		if !canonicalTipID(ordered[i].TipID) {
			return nil, ErrBatchTipID
		}
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].TipID < ordered[j].TipID })
	seenScopes := make(map[*Scope]bool, len(ordered))
	for i := range ordered {
		if i > 0 && ordered[i-1].TipID == ordered[i].TipID {
			return nil, ErrBatchDuplicate
		}
		request := &ordered[i]
		if request.Scope == nil || !operationID(request.Scope.operation) || !canonicalTipID(request.Scope.candidate) || request.Scope.recheck == nil {
			return nil, fmt.Errorf("qualification tip %s: %w", request.TipID, ErrBinding)
		}
		if seenScopes[request.Scope] {
			return nil, fmt.Errorf("qualification tip %s: %w", request.TipID, ErrBatchScopeReuse)
		}
		seenScopes[request.Scope] = true
		if request.TipID != request.Scope.candidate {
			return nil, fmt.Errorf("qualification tip %s: %w", request.TipID, ErrBatchTipScope)
		}
		if prepare {
			if len(request.Payload) > MaxBytes {
				return nil, fmt.Errorf("qualification tip %s: %w", request.TipID, ErrLimit)
			}
			request.Payload = append([]byte(nil), request.Payload...)
		}
	}
	return ordered, nil
}

func preparedBatchShape(prepared *PreparedBatch) error {
	if prepared == nil || len(prepared.tips) == 0 {
		return ErrBatchEmpty
	}
	if len(prepared.tips) > MaxBatchTips {
		return ErrBatchLimit
	}
	for i := range prepared.tips {
		if !canonicalTipID(prepared.tips[i].id) {
			return ErrBatchTipID
		}
		if i > 0 {
			switch {
			case prepared.tips[i-1].id == prepared.tips[i].id:
				return ErrBatchDuplicate
			case prepared.tips[i-1].id > prepared.tips[i].id:
				return ErrBatchOrder
			}
		}
	}
	return nil
}

func canonicalTipID(id string) bool {
	if len(id) != 40 {
		return false
	}
	for _, c := range id {
		if c < '0' || c > '9' && c < 'a' || c > 'f' {
			return false
		}
	}
	return true
}

