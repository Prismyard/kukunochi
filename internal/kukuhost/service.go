package kukuhost

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/prismyard/kukunochi/internal/state"
)

// Service owns one host journal and a repository configured by the operator.
// Its caller authenticates and authorizes the actor, repository and line for
// every submit and query. Admission owns the checks and candidate import.
type Service struct {
	journal       journal
	repo          Repository
	admit         Admission
	requirePolicy bool
}

// OpenService creates only the final component of an absolute physical private
// journal path. Each operation opens and closes its own descriptors.
func OpenService(path string, repo Repository, admit Admission) (*Service, error) {
	if repo == nil || admit == nil {
		return nil, errors.New("host requires an explicit repository and admission policy")
	}
	journal, err := openJournal(path)
	if err != nil {
		return nil, err
	}
	return &Service{journal: journal, repo: repo, admit: admit}, nil
}

func (s *Service) Query(ctx context.Context, id string) (Result, error) {
	return s.journal.query(ctx, id)
}

func (j journal) query(ctx context.Context, id string) (result Result, err error) {
	if !portableToken(id, 128) {
		return Result{}, errors.New("invalid host request ID")
	}
	tx, err := j.lock(ctx)
	if err != nil {
		return Result{}, err
	}
	defer func() {
		if closeErr := tx.close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()
	return tx.read(id)
}

func observedTipDetail(reason, observed string) string {
	if exactOID(observed) {
		return fmt.Sprintf("%s (observed %s)", reason, observed)
	}
	return reason
}

// Submit is idempotent for equal inputs. A conflicting request receives a
// refusal scoped to its own fingerprint while the original record stays intact.
// Valid durable dispositions, including refusal and uncertainty, return nil
// error. A line held by another UNCERTAIN request returns a *LineBlocked (which
// satisfies errors.Is(err, ErrLineHeld)) with no Result and writes nothing.
// Callers surface the disposition independently of transport failures.
func (s *Service) Submit(ctx context.Context, input Submission, bundle []byte) (result Result, err error) {
	if err := input.Validate(); err != nil {
		return Result{}, err
	}
	if int64(len(bundle)) != input.BundleSize || state.Digest(bundle) != input.BundleSHA256 {
		return Result{}, errors.New("submitted bytes differ from declared bundle")
	}
	tx, err := s.journal.lock(ctx)
	if err != nil {
		return Result{}, err
	}
	defer func() { err = errors.Join(err, tx.close()) }()
	result, err = tx.read(input.RequestID)
	switch {
	case errors.Is(err, ErrNotFound):
		if holdErr := tx.scanHold(requestHash(input.RequestID)); holdErr != nil {

			return Result{}, holdErr
		}
		result = Result{Submission: input, State: Received, Fingerprint: input.Fingerprint()}
		if err := tx.write(result); err != nil {
			return Result{}, err
		}
	case err != nil:
		return Result{}, err
	case result.Submission != input:
		return Result{Submission: input, State: Refused, Fingerprint: input.Fingerprint(), Detail: ErrRequestConflict.Error()}, ErrRequestConflict
	}
	if result.State != Received && result.State != Admitted {
		return result, nil
	}
	if holdErr := tx.scanHold(requestHash(input.RequestID)); holdErr != nil {
		var blocked *LineBlocked
		if errors.As(holdErr, &blocked) {

			return Result{}, holdErr
		}
		return result, holdErr
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	head, err := s.repo.Head(ctx)
	if err != nil {
		return result, err
	}
	if head != input.Expected {
		return tx.refuse(result, observedTipDetail("expected tip differs from the designated line", head))
	}

	admitCtx, evidence := withAdmissionEvidence(ctx)
	if err := s.admit(admitCtx, input, bundle); err != nil {
		if ctx.Err() != nil {
			return result, ctx.Err()
		}
		var refusal *checkRefusal
		if errors.As(err, &refusal) {
			if evidence.PolicyDigest != "" {
				result.PolicyDigest = evidence.PolicyDigest
				result.CheckIDs = append([]string(nil), evidence.CheckIDs...)
			}
			return tx.refuse(result, refusal.Error())
		}
		return result, err
	}
	if s.requirePolicy && evidence.PolicyDigest == "" {
		return result, errors.New("host admission did not bind executed check policy identity")
	}
	if evidence.PolicyDigest != "" {
		result.PolicyDigest = evidence.PolicyDigest
		result.CheckIDs = append([]string(nil), evidence.CheckIDs...)
	}
	if result.State == Received {
		result.State = Admitted
		if err := tx.write(result); err != nil {
			return Result{}, err
		}
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	head, err = s.repo.Head(ctx)
	if err != nil {
		return result, err
	}
	if head != input.Expected {
		return tx.refuse(result, observedTipDetail("designated line changed after admission", head))
	}

	identity, fenced := "", false
	if rec, ok := s.repo.(repositoryRecovery); ok {
		id, err := rec.physicalIdentity()
		if err != nil {
			return result, err
		}
		present, err := rec.referenceLockPresent()
		if err != nil {
			return result, err
		}
		if present {
			return tx.refuse(result, "reference lock present; no move attempted")
		}
		identity, fenced = id, true
	}
	pending := result
	pending.State = Uncertain
	pending.Detail = "landing attempt has no confirmed terminal receipt"
	if err := tx.writeRecord(journalRecord{Result: pending, RepositoryIdentity: identity, MoverFenced: fenced}); err != nil {
		return pending, err
	}
	outcome, moveErr := s.repo.CompareAndSwap(withMoverFence(ctx, tx.dir), input.Expected, input.Candidate)
	if moveErr != nil {

		tx.keepLock = true
	}
	switch outcome {
	case RepositoryRefused:

		reason := "repository refused the move before ref update"
		if observed, err := s.repo.Head(ctx); err == nil && observed != input.Expected {
			reason = observedTipDetail(reason, observed)
		}
		return tx.refuse(pending, reason)
	case RepositoryMoved:
		if moveErr == nil {
			observed, err := s.repo.Head(ctx)
			if err == nil && observed == input.Candidate {
				receipt := landingReceipt(input, observed, pending.PolicyDigest, pending.CheckIDs)
				result = pending
				result.State, result.Detail, result.Receipt = Landed, "", &receipt
				if err := tx.write(result); err != nil {
					return pending, err
				}
				return result, nil
			}
		}
	}
	return pending, nil
}

func (tx *lockedJournal) refuse(previous Result, detail string) (Result, error) {
	result := previous
	result.State, result.Detail = Refused, detail
	if err := tx.write(result); err != nil {
		return previous, err
	}
	return result, nil
}

// reconcileLockWait bounds how long Reconcile waits for the journal lock. A ref mover that could not be confirmed
// gone keeps that lock on purpose, so an operator command must say so and stop, not wait for it.
var reconcileLockWait = 5 * time.Second

// lockForOperator takes the journal lock for a local operator command, waiting at most reconcileLockWait. A lock that
// stays held means a receiver, or a ref mover not confirmed gone, may still be acting: the command says so and stops.
func (s *Service) lockForOperator(ctx context.Context) (*lockedJournal, error) {
	lockCtx, cancel := context.WithTimeout(ctx, reconcileLockWait)
	defer cancel()
	tx, err := s.journal.lock(lockCtx)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			return nil, deferral("the journal lock is held: a receiver, or a ref mover not confirmed gone, may still be acting", nil)
		}
		return nil, err
	}
	return tx, nil
}

// Reconcile resolves one UNCERTAIN request on a local operator's explicit command. It performs no compare-and-swap,
// admission, import or reset, and the expected and candidate tips come from the request's retained record; the caller
// supplies only the request ID, its own account name and whether to abandon. Holding the journal lock is the proof that
// no fenced mover is alive. A nil error with State RECONCILED means the terminal record is durable (and a request
// already RECONCILED is returned as it is). Anything that cannot be proven leaves the request UNCERTAIN, appends
// nothing and returns a *ReconcileDeferred. RECONCILED is not a landing: it carries no receipt.
func (s *Service) Reconcile(ctx context.Context, requestID, operator string, abandon bool) (Result, error) {
	if !portableToken(requestID, 128) {
		return Result{}, errors.New("invalid host request ID")
	}
	if !portableToken(operator, 64) {
		return Result{}, errors.New("invalid reconciling operator")
	}
	tx, err := s.lockForOperator(ctx)
	if err != nil {
		return Result{}, err
	}
	result, err := s.reconcileLocked(ctx, tx, requestID, operator, abandon)
	return result, errors.Join(err, tx.close())
}

func (s *Service) reconcileLocked(ctx context.Context, tx *lockedJournal, requestID, operator string, abandon bool) (Result, error) {

	if _, err := tx.uncertainRequests(""); err != nil {
		return Result{}, err
	}
	latest, err := tx.read(requestID)
	if err != nil {
		return Result{}, err
	}
	if latest.State == Reconciled {
		return latest, nil
	}
	if latest.State != Uncertain {
		return latest, ErrNothingToReconcile
	}
	hash := requestHash(requestID)
	intent, found, err := tx.readVerifiedRecord(phaseName(hash, phaseIntent), hash, requestID, phaseIntent)
	if err != nil {
		return latest, err
	}
	if !found {
		return latest, errors.New("host journal lost the UNCERTAIN intent of an UNCERTAIN request")
	}

	if !intent.MoverFenced || intent.RepositoryIdentity == "" {
		return latest, deferral("the intent carries no fenced-mover marker and repository identity", nil)
	}
	rec, ok := s.repo.(repositoryRecovery)
	if !ok {
		return latest, deferral("the repository cannot give durable reference evidence", nil)
	}
	obs, err := rec.observeDurable(ctx)
	if err != nil {
		return latest, deferral("no durable reference evidence (a reference lock left by a killed mover blocks it until a person removes the lock; the product never does)", err)
	}
	if !exactOID(obs.Tip) || !validIdentity(obs.Identity) {
		return latest, deferral("the durable observation is malformed", nil)
	}
	if obs.Identity != intent.RepositoryIdentity {
		return latest, deferral("the repository store is not the one that took the move", nil)
	}
	submission := latest.Submission
	var basis RecoveryBasis
	switch {
	case obs.Tip == submission.Candidate && abandon:
		return latest, deferral("the candidate is the durable current tip; abandonment does not apply", nil)
	case obs.Tip == submission.Candidate:
		basis = ContainsCandidate
	case obs.Tip == submission.Expected && abandon:
		basis = AtExpectedAbandoned
	case obs.Tip == submission.Expected:
		return latest, deferral("the line is durably at the expected tip; explicit abandonment is required to give up this request", nil)
	default:
		return latest, deferral("the durable current tip is neither the expected nor the candidate tip", nil)
	}
	reconciled := latest
	reconciled.State = Reconciled
	reconciled.CheckIDs = slices.Clone(latest.CheckIDs)
	reconciled.Detail = "reconciled by the local host operator; not a landing receipt"
	reconciled.Receipt = nil
	reconciled.Recovery = &Recovery{Basis: basis, Observed: obs.Tip}
	if err := tx.writeRecord(journalRecord{Result: reconciled, RepositoryIdentity: obs.Identity, Operator: operator}); err != nil {
		return latest, err
	}
	return reconciled, nil
}

// Unresolved lists, for the local host operator only, the IDs of the requests that hold the designated line (those
// whose latest state is UNCERTAIN), in journal hash order. It reads the journal and nothing else. The remote BLOCKED
// answer never carries these IDs.
func (s *Service) Unresolved(ctx context.Context) (ids []string, err error) {
	tx, err := s.lockForOperator(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, tx.close()) }()
	return tx.uncertainRequests("")
}

// deferral builds the reason a reconciliation stays UNCERTAIN: one bounded printable line.
func deferral(reason string, cause error) *ReconcileDeferred {
	if cause != nil {
		reason += ": " + cause.Error()
	}
	reason = strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return ' '
		}
		return r
	}, reason)
	if len(reason) > 256 {
		reason = strings.ToValidUTF8(reason[:256], "?")
	}
	return &ReconcileDeferred{Reason: reason}
}
