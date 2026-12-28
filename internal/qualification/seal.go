// Package qualification separates expensive qualification from the cooperative
// generation lock. It is a native landing prerequisite, not a land command,
// receipt, authorization boundary, or exclusion of an uncooperative writer.
package qualification

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	"github.com/prismyard/kukunochi/internal/jj"
)

// MaxBytes bounds each request and qualification result, and hence the hashing
// work under the lock. Larger inputs must be qualified through another boundary.
const MaxBytes = 1 << 20

var (
	ErrBinding        = errors.New("qualification scope binding mismatch")
	ErrPayloadChanged = errors.New("qualified payload changed")
	ErrSeal           = errors.New("qualification seal missing or mismatched")
	ErrLimit          = errors.New("qualification payload exceeds bound")
	ErrQualifier      = errors.New("qualification failed")
)

// ScopeReader is satisfied by jj.Reader. Its recheck retains the existing
// governed-reference and bounded operation-history predicates.
type ScopeReader interface {
	RecheckLandingScope(context.Context, *jj.LandingScope) (string, error)
}

// Scope binds one immutable captured landing scope to its reader. It is an
// in-process handle: another capture, even at the same operation, is a different
// binding. Rebind is the sole durable-record import constructor and derives a
// fresh private JJ capture rather than trusting serialized scope assertions.
type Scope struct {
	operation string
	candidate string
	recheck   func(context.Context) (string, error)
}

// BindLandingScope must precede qualification. Callers capture every candidate
// and admitted carrier through jj.Reader.CaptureLandingScope first. This adapter
// does not replace any landing eligibility, file, configuration or receipt check.
func BindLandingScope(reader ScopeReader, captured *jj.LandingScope) (*Scope, error) {
	if reader == nil || captured == nil || !operationID(captured.Operation()) || !canonicalTipID(captured.Candidate()) {
		return nil, ErrBinding
	}
	return &Scope{
		operation: captured.Operation(),
		candidate: captured.Candidate(),
		recheck: func(ctx context.Context) (string, error) {
			return reader.RecheckLandingScope(ctx, captured)
		},
	}, nil
}

func (s *Scope) Operation() string { return s.operation }
func (s *Scope) Candidate() string { return s.candidate }

// Qualifier performs all expensive work before lock acquisition. Candidate,
// payload and result are immutable strings; the caller defines the payload
// format and includes all tree, check, toolchain and environment bindings it
// requires. A nil error alone means this callback qualified that exact captured
// candidate and those exact request bytes.
type Qualifier func(ctx context.Context, operation, candidate, payload string) (result string, err error)

// Seal is immutable outside this package and retains no qualifier callback. Its
// digest commits to the exact operation, candidate and request/result hashes.
// The separate Scope pointer binds the actual captured governed-reference observation.
// This is cooperative in-process evidence, not a signed or durable receipt.
type Seal struct {
	scope     *Scope
	operation string
	candidate string
	payload   string
	result    string
	digest    [sha256.Size]byte
	qualified bool
}

func (s *Seal) Payload() string   { return s.payload }
func (s *Seal) Result() string    { return s.result }
func (s *Seal) Operation() string { return s.operation }
func (s *Seal) SHA256() string    { return hex.EncodeToString(s.digest[:]) }

// Prepare copies the request before invoking the heavy qualifier and seals its
// result. It acquires no lock and rechecks no repository state. There is no TTL
// in the existing landing-scope contract: later operation movement is decided
// by RecheckLandingScope, not elapsed time or global operation-head equality.
func Prepare(ctx context.Context, scope *Scope, payload []byte, qualify Qualifier) (*Seal, error) {
	if scope == nil || !operationID(scope.operation) || !canonicalTipID(scope.candidate) || scope.recheck == nil {
		return nil, ErrBinding
	}
	if qualify == nil {
		return nil, ErrQualifier
	}
	if len(payload) > MaxBytes {
		return nil, ErrLimit
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	request := string(payload)
	result, err := qualify(ctx, scope.operation, scope.candidate, request)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrQualifier, err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(result) > MaxBytes {
		return nil, ErrLimit
	}
	s := &Seal{scope: scope, operation: scope.operation, candidate: scope.candidate, payload: request, result: result, qualified: true}
	s.digest = sealDigest(s.operation, s.candidate, sha256.Sum256([]byte(request)), sha256.Sum256([]byte(result)))
	return s, nil
}

// Verify performs only bounded hashes and in-memory binding comparisons. It
// performs no decoding, subprocess, filesystem access, scope recheck or heavy
// qualification. The fold must consume Seal.Payload/Result, not mutable input.
func (s *Seal) Verify(scope *Scope, payload []byte) error {
	if s == nil || !s.qualified {
		return ErrSeal
	}
	if scope == nil || s.scope != scope || s.operation != scope.operation || s.candidate != scope.candidate || scope.recheck == nil {
		return ErrBinding
	}
	if len(payload) > MaxBytes || len(s.payload) > MaxBytes || len(s.result) > MaxBytes {
		return ErrLimit
	}
	requestHash := sha256.Sum256([]byte(s.payload))
	if sha256.Sum256(payload) != requestHash {
		return ErrPayloadChanged
	}
	if sealDigest(s.operation, s.candidate, requestHash, sha256.Sum256([]byte(s.result))) != s.digest {
		return ErrSeal
	}
	return nil
}

func sealDigest(operation, candidate string, request, result [sha256.Size]byte) [sha256.Size]byte {
	h := sha256.New()

	io.WriteString(h, "bifrost.prelock-qualification.v3\x00")
	io.WriteString(h, operation)
	io.WriteString(h, candidate)
	h.Write(request[:])
	h.Write(result[:])
	var digest [sha256.Size]byte
	copy(digest[:], h.Sum(nil))
	return digest
}

func operationID(id string) bool {
	if len(id) != 128 {
		return false
	}
	for _, c := range id {
		if c < '0' || c > '9' && c < 'a' || c > 'f' {
			return false
		}
	}
	return true
}
