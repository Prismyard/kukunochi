package land

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"syscall"

	"github.com/prismyard/kukunochi/internal/generationlock"
	"github.com/prismyard/kukunochi/internal/jj"
	"github.com/prismyard/kukunochi/internal/receipt"
)

type DiagnosticStage uint8

const (
	DiagnosticStageUnknown DiagnosticStage = iota
	DiagnosticStageEntryRefusal
	DiagnosticStageTrainPrepare
	DiagnosticStageTrainWait
	DiagnosticStageTrainFold
	DiagnosticStageQualifiedFold
	DiagnosticStageLandRead
	DiagnosticStageFingerprintLiteral
	DiagnosticStageFingerprintRead
	DiagnosticStageFoldTrainLink
	DiagnosticStageFoldTrainProgress
	DiagnosticStageFoldTrunkJoin
	DiagnosticStageFoldTrainTerminal
)

type diagnosticOrigin uint8

const (
	originUnknown diagnosticOrigin = iota
	originJJQuery
	originJJFingerprint
	originContext
	originFilesystem
	originProcess
	originLandRefusal
	originGuardRule
)

type diagnosticCause uint8

const (
	causeUnknown diagnosticCause = iota
	causeCanceled
	causeDeadline
	causeWaitDelay
	causeResource
	causePermission
	causeMissing
	causeExists
	causeExecutableMissing
	causeChildExit
	causeChildSignal
	causeIO
	causeRule
	causeLockHeld
)

type diagnosticExit uint8

const (
	exitUnavailable diagnosticExit = iota
	exitZero
	exitNonzero
	exitSignal
)

// This snapshot contains no error, text, argv, paths or child output. It is
// reporting metadata only and never changes an error's identity or chain.
type failureDiagnostic struct {
	origin diagnosticOrigin
	stage  DiagnosticStage
	cause  diagnosticCause
	exit   diagnosticExit
}

func diagnosticToken(value uint8, tokens []string) string {
	if int(value) >= len(tokens) {
		return "UNKNOWN"
	}
	return tokens[value]
}

func (d failureDiagnostic) render(stage DiagnosticStage) string {
	if stage != DiagnosticStageUnknown {
		d.stage = stage
	}
	return "NATIVE_FAILURE_DIAGNOSTIC_V1 origin=" + diagnosticToken(uint8(d.origin), []string{
		"UNKNOWN", "JJ_QUERY", "JJ_FINGERPRINT", "CONTEXT", "FILESYSTEM", "PROCESS", "LAND_REFUSAL", "GUARD_RULE",
	}) + " stage=" + diagnosticToken(uint8(d.stage), []string{
		"UNKNOWN", "ENTRY_REFUSAL", "TRAIN_PREPARE", "TRAIN_WAIT", "TRAIN_FOLD", "QUALIFIED_FOLD", "LAND_READ", "FINGERPRINT_LITERAL", "FINGERPRINT_READ", "FOLD_TRAIN_LINK", "FOLD_TRAIN_PROGRESS", "FOLD_TRUNK_JOIN", "FOLD_TRAIN_TERMINAL",
	}) + " cause=" + diagnosticToken(uint8(d.cause), []string{
		"UNKNOWN", "CANCELED", "DEADLINE", "WAIT_DELAY", "RESOURCE", "PERMISSION", "MISSING", "EXISTS", "EXECUTABLE_MISSING", "CHILD_EXIT", "CHILD_SIGNAL", "IO", "RULE", "LOCK_HELD",
	}) + " exit=" + diagnosticToken(uint8(d.exit), []string{
		"UNAVAILABLE", "ZERO", "NONZERO", "SIGNAL",
	})
}

// A shared visit budget bounds cycles and hostile multi-error trees. Reporting
// never invokes Error, Is or As methods and recovers each Unwrap separately.
const diagnosticVisitLimit = 64

type diagnosticVisit struct {
	err   error
	stage DiagnosticStage
	path  []error
}

func diagnosticChildren(err error) (children []error, failed bool) {
	defer func() {
		if recover() != nil {
			children, failed = nil, true
		}
	}()
	switch e := err.(type) {
	case interface{ Unwrap() []error }:
		return e.Unwrap(), false
	case interface{ Unwrap() error }:
		if child := e.Unwrap(); child != nil {
			return []error{child}, false
		}
	}
	return nil, false
}

func diagnosticSame(a, b error) bool {
	return a != nil && b != nil && reflect.TypeOf(a).Comparable() && a == b
}

// diagnosticBranches returns actual terminal branches, keeping wrapper context
// on each branch instead of attributing one joined sibling to another. A
// nonterminating or panicking Unwrap is reported as truncated, not followed.
func diagnosticBranches(err error, stage DiagnosticStage) ([][]error, []DiagnosticStage, bool, bool) {
	if err == nil {
		return nil, nil, false, false
	}
	stack := []diagnosticVisit{{err: err, stage: stage}}
	var paths [][]error
	var stages []DiagnosticStage
	truncated, joined := false, false
	visits := 0
	for len(stack) > 0 {
		if visits == diagnosticVisitLimit {
			truncated = true
			break
		}
		i := len(stack) - 1
		v := stack[i]
		stack = stack[:i]
		visits++
		if v.err == nil {
			continue
		}
		v.path = append(append([]error(nil), v.path...), v.err)
		if stage == DiagnosticStageUnknown {
			if e, ok := v.err.(*diagnosticStageError); ok && e != nil && e.stage != DiagnosticStageUnknown {
				v.stage = e.stage
			}
		}
		children, bad := diagnosticChildren(v.err)
		if bad {
			truncated = true
		}
		if len(children) > 1 {
			joined = true
		}
		if len(children) == 0 || bad {
			paths = append(paths, v.path)
			stages = append(stages, v.stage)
			continue
		}

		if len(children) > diagnosticVisitLimit-visits {
			children = children[:diagnosticVisitLimit-visits]
			truncated = true
		}
		for j := len(children) - 1; j >= 0; j-- {
			stack = append(stack, diagnosticVisit{err: children[j], stage: v.stage, path: v.path})
		}
	}
	return paths, stages, joined, truncated
}

func classifyDiagnosticCause(err error) diagnosticCause {
	paths, _, _, _ := diagnosticBranches(err, DiagnosticStageUnknown)
	var nodes []error
	for _, path := range paths {
		nodes = append(nodes, path...)
	}
	return classifyDiagnosticNodes(nodes)
}

func classifyDiagnosticNodes(nodes []error) diagnosticCause {

	checks := []struct {
		cause   diagnosticCause
		matches func(error) bool
	}{
		{causeCanceled, func(e error) bool { return diagnosticSame(e, context.Canceled) }},
		{causeDeadline, func(e error) bool { return diagnosticSame(e, context.DeadlineExceeded) }},
		{causeWaitDelay, func(e error) bool { return diagnosticSame(e, exec.ErrWaitDelay) }},
		{causeLockHeld, func(e error) bool {
			return diagnosticSame(e, generationlock.ErrHeld) || diagnosticSame(e, receipt.ErrLockHeld)
		}},
		{causeResource, func(e error) bool {
			return diagnosticSame(e, syscall.EAGAIN) || diagnosticSame(e, syscall.ENOMEM) || diagnosticSame(e, syscall.EMFILE) || diagnosticSame(e, syscall.ENFILE)
		}},
		{causePermission, func(e error) bool {
			return diagnosticSame(e, os.ErrPermission) || diagnosticSame(e, syscall.EACCES) || diagnosticSame(e, syscall.EPERM)
		}},
		{causeExecutableMissing, func(e error) bool { return diagnosticSame(e, exec.ErrNotFound) }},
		{causeMissing, func(e error) bool { return diagnosticSame(e, os.ErrNotExist) || diagnosticSame(e, syscall.ENOENT) }},
		{causeExists, func(e error) bool { return diagnosticSame(e, os.ErrExist) || diagnosticSame(e, syscall.EEXIST) }},
		{causeIO, func(e error) bool { return diagnosticSame(e, syscall.EIO) }},
	}
	for _, check := range checks {
		for _, node := range nodes {
			if check.matches(node) {
				return check.cause
			}
		}
	}
	return causeUnknown
}

func classifyDiagnosticExit(code int, err error) diagnosticExit {
	switch {
	case code < 0:
		return exitSignal
	case code > 0:
		return exitNonzero
	case err == nil:
		return exitZero
	default:
		return exitUnavailable
	}
}

func processFailureDiagnostic(origin diagnosticOrigin, stage DiagnosticStage, code int, err error) failureDiagnostic {
	d := failureDiagnostic{origin: origin, stage: stage, cause: classifyDiagnosticCause(err), exit: classifyDiagnosticExit(code, err)}
	if d.cause == causeUnknown && err == nil {
		switch d.exit {
		case exitNonzero:
			d.cause = causeChildExit
		case exitSignal:
			d.cause = causeChildSignal
		}
	}
	return d
}

func captureNodes(nodes []error) failureDiagnostic {
	for _, node := range nodes {
		if e, ok := node.(*jj.TrainCardsRootError); ok && e != nil && e.Reason != nil {
			return failureDiagnostic{origin: originGuardRule, cause: causeRule}
		}
	}
	var failure *Failure
	for _, node := range nodes {
		if e, ok := node.(*Failure); ok && e != nil {
			failure = e
			if e.observationDiagnostic.stage != DiagnosticStageUnknown {
				return e.observationDiagnostic
			}
			break
		}
	}
	for _, node := range nodes {
		if e, ok := node.(*jj.QueryFailure); ok && e != nil {
			return processFailureDiagnostic(originJJQuery, DiagnosticStageLandRead, e.Exit, e.Err)
		}
	}
	for _, node := range nodes {
		if e, ok := node.(*jj.FingerprintError); ok && e != nil {
			stage := DiagnosticStageUnknown
			switch e.Stage {
			case jj.FingerprintLiteralStage:
				stage = DiagnosticStageFingerprintLiteral
			case jj.FingerprintReadStage:
				stage = DiagnosticStageFingerprintRead
			}
			return processFailureDiagnostic(originJJFingerprint, stage, e.Exit, e.Err)
		}
	}
	d := failureDiagnostic{cause: classifyDiagnosticNodes(nodes)}
	if failure != nil {
		d.origin = originLandRefusal
		return d
	}
	for _, node := range nodes {
		if e, ok := node.(*os.PathError); ok && e != nil {
			d.origin = originFilesystem
			return d
		}
	}
	for _, node := range nodes {
		if e, ok := node.(*exec.Error); ok && e != nil {
			d.origin = originProcess
			return d
		}
	}
	switch d.cause {
	case causeCanceled, causeDeadline:
		d.origin = originContext
	case causeWaitDelay, causeExecutableMissing:
		d.origin = originProcess
	}
	return d
}

func captureFailureDiagnostic(err error) failureDiagnostic {
	paths, _, _, _ := diagnosticBranches(err, DiagnosticStageUnknown)
	var nodes []error
	for _, path := range paths {
		nodes = append(nodes, path...)
	}
	return captureNodes(nodes)
}

// SafeFailureDiagnostic formats only closed tokens and never exposes error text.
func SafeFailureDiagnostic(err error, stage DiagnosticStage) string {
	if err == nil {
		return ""
	}
	paths, stages, _, _ := diagnosticBranches(err, stage)
	var all []error
	for _, p := range paths {
		all = append(all, p...)
	}
	if stage == DiagnosticStageUnknown {

		for i, p := range paths {
			if stages[i] != DiagnosticStageUnknown {
				for _, node := range p {
					if annotated, ok := node.(*diagnosticStageError); ok && annotated != nil && annotated.stage != DiagnosticStageUnknown {
						return captureFailureDiagnostic(annotated.err).render(annotated.stage)
					}
				}
			}
		}
	}
	return captureNodes(all).render(stage)
}

// SafeFailureSummary adds actual joined leaf branches to the established v1
// diagnostic, within the caller's byte budget. Each field uses closed tokens.
func SafeFailureSummary(err error, stage DiagnosticStage, budget int) string {
	if err == nil || budget <= 0 {
		return ""
	}
	primary := SafeFailureDiagnostic(err, stage)
	paths, stages, joined, truncated := diagnosticBranches(err, stage)

	for _, path := range paths {
		for _, node := range path {
			var inner error
			switch e := node.(type) {
			case *jj.QueryFailure:
				if e != nil {
					inner = e.Err
				}
			case *jj.FingerprintError:
				if e != nil {
					inner = e.Err
				}
			}
			if inner != nil {
				_, _, _, incomplete := diagnosticBranches(inner, DiagnosticStageUnknown)
				truncated = truncated || incomplete
			}
		}
	}
	const marker = " truncated=YES"
	if !joined && !truncated {
		if len(primary) <= budget {
			return primary
		}
		if len(strings.TrimSpace(marker)) <= budget {
			return strings.TrimSpace(marker)
		}
		return ""
	}
	result := primary
	if joined {
		for i, path := range paths {
			d := captureNodes(path)
			if stages[i] != DiagnosticStageUnknown {
				d.stage = stages[i]
			}
			stageToken := diagnosticToken(uint8(d.stage), []string{"UNKNOWN", "ENTRY_REFUSAL", "TRAIN_PREPARE", "TRAIN_WAIT", "TRAIN_FOLD", "QUALIFIED_FOLD", "LAND_READ", "FINGERPRINT_LITERAL", "FINGERPRINT_READ", "FOLD_TRAIN_LINK", "FOLD_TRAIN_PROGRESS", "FOLD_TRUNK_JOIN", "FOLD_TRAIN_TERMINAL"})
			causeToken := diagnosticToken(uint8(d.cause), []string{"UNKNOWN", "CANCELED", "DEADLINE", "WAIT_DELAY", "RESOURCE", "PERMISSION", "MISSING", "EXISTS", "EXECUTABLE_MISSING", "CHILD_EXIT", "CHILD_SIGNAL", "IO", "RULE", "LOCK_HELD"})
			item := " sibling=" + stageToken + ":" + causeToken
			if len(result)+len(item)+len(marker) > budget {
				truncated = true
				break
			}
			result += item
		}
	}
	if truncated {
		result += marker
	}
	if len(result) > budget {
		if len(strings.TrimSpace(marker)) <= budget {
			return strings.TrimSpace(marker)
		}
		return ""
	}
	return result
}

type diagnosticStageError struct {
	err   error
	stage DiagnosticStage
}

func (e *diagnosticStageError) Error() string { return e.err.Error() }
func (e *diagnosticStageError) Unwrap() error { return e.err }

// AtDiagnosticStage adds a closed reporting phase without changing the
// original error text or its errors.Is/errors.As chain. It grants no authority.
func AtDiagnosticStage(err error, stage DiagnosticStage) error {
	if err == nil {
		return nil
	}
	return &diagnosticStageError{err: err, stage: stage}
}

// SafeTrainCardsRootFailure reports only the guard-owned card-root rule and
// bounded observations from its typed failure. It never renders an error, path,
// UID or process output. Other private-root failures cannot acquire this role.
func SafeTrainCardsRootFailure(err error) (message, fix string, ok bool) {
	var cards *jj.TrainCardsRootError
	if !errors.As(err, &cards) || cards == nil || cards.Reason == nil {
		return "", "", false
	}
	reason := cards.Reason
	found := "mode unavailable"
	if reason.Mode <= 0777 {
		found = fmt.Sprintf("%04o", reason.Mode)
	}
	message = "train-room card folder must be caller-owned and not writable by group or others; found " + found
	switch {
	case !reason.OwnerKnown:
		message += "; ownership unavailable"
	case !reason.OwnerMatches:
		message += "; owner does not match caller"
	}
	fix = "verify ownership and remove group/other write access before retrying"
	if reason.SpecialBits {
		message += "; special permission bits present"
		fix = "verify ownership and remove special permission bits and group/other write access before retrying"
	}
	return message, fix, true
}

// ObservationDiagnostic returns the pre-flattening snapshot, if this refusal
// was produced by an observer read. Legacy Diagnostic bytes remain unchanged.
func (f *Failure) ObservationDiagnostic(stage DiagnosticStage) string {
	if f == nil || f.observationDiagnostic.stage == DiagnosticStageUnknown {
		return ""
	}
	return f.observationDiagnostic.render(stage)
}
