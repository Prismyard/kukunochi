package kukulocal

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/prismyard/kukunochi/internal/jj"
	"github.com/prismyard/kukunochi/internal/kukusetup"
	"github.com/prismyard/kukunochi/internal/kukustate"
	"github.com/prismyard/kukunochi/internal/land"
	"github.com/prismyard/kukunochi/internal/receipt"
	"github.com/prismyard/kukunochi/internal/refcas"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
)

const (
	TipLanded   = "landed"
	TipAtInit   = "init"
	TipExternal = "external"
	TipLegacy   = "legacy"
)

var verifyTipHistory = jj.Reader.VerifyProtectedUnchanged
var orderTipRoots = jj.Reader.LatestOperation

type localHistoryProofKey struct{}
type localHistoryRootProof struct {
	store  os.FileInfo
	latest string
}
type localHistoryProofs struct {
	mu     sync.Mutex
	proved map[string]localHistoryRootProof
}

// withLocalHistoryProofs retains successful immutable ancestry proofs only for
// one command. Receipt bytes and causal links are still validated on every use.
func withLocalHistoryProofs(ctx context.Context) context.Context {
	return context.WithValue(ctx, localHistoryProofKey{}, &localHistoryProofs{proved: map[string]localHistoryRootProof{}})
}

func latestLocalOperation(ctx context.Context, reader jj.Reader, repository, operation string, anchors []string) (string, error) {
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if !state.Hex(operation, 128) {
		return "", jj.ErrProtectedHistory
	}
	anchors = append([]string(nil), anchors...)
	sort.Strings(anchors)
	proofs, _ := ctx.Value(localHistoryProofKey{}).(*localHistoryProofs)
	if proofs == nil || len(anchors) <= 1 {
		return orderTipRoots(reader, ctx, repository, operation, anchors)
	}

	storePath := filepath.Join(repository, ".jj", "repo")
	store, err := os.Stat(storePath)
	if err != nil || !store.IsDir() {
		return orderTipRoots(reader, ctx, repository, operation, anchors)
	}
	keyRaw, _ := json.Marshal(struct {
		Repository string
		Reader     jj.Reader
		Anchors    []string
	}{repository, reader, anchors})
	key := string(keyRaw)
	proofs.mu.Lock()
	prior, ok := proofs.proved[key]
	proofs.mu.Unlock()
	if ok && os.SameFile(prior.store, store) {
		return prior.latest, nil
	}
	latest, err := orderTipRoots(reader, ctx, repository, operation, anchors)
	if err != nil {
		return "", err
	}
	if after, err := os.Stat(storePath); err == nil && os.SameFile(store, after) {
		proofs.mu.Lock()
		proofs.proved[key] = localHistoryRootProof{store: store, latest: latest}
		proofs.mu.Unlock()
	}
	return latest, nil
}

// LegacyRootOrderError holds ambiguous retained roots without treating an
// unrelated linked chain, a clock, or an unavailable proof as an ordering.
type LegacyRootOrderError struct {
	Transactions []string
	Operations   []string
	Cause        error
	Reason       string
}

func (e *LegacyRootOrderError) Error() string {
	bindings := make([]string, len(e.Transactions))
	for index, transaction := range e.Transactions {
		bindings[index] = transaction + "@" + e.Operations[index]
	}
	reason := e.LegacyRootOrderReason()
	code := "LEGACY_RECEIPT_ORDER_UNAVAILABLE"
	if reason == "transient" || reason == "canceled" {
		code = "LEGACY_RECEIPT_ORDER_RETRY"
	}
	return code + ": cannot order retained receipt roots [" + strings.Join(bindings, ", ") + "]; reason=" + reason + "; no latest root was inferred"
}

func (e *LegacyRootOrderError) Unwrap() error { return e.Cause }

func (e *LegacyRootOrderError) LegacyRootOrderReason() string {
	if e.Reason != "" {
		return e.Reason
	}
	return jj.ProtectedHistoryReason(e.Cause)
}

// LegacyRootTransactions gives command adapters a typed HOLD without making
// them depend on the implementation's underlying JJ history failure.
func (e *LegacyRootOrderError) LegacyRootTransactions() []string {
	return append([]string(nil), e.Transactions...)
}

// TipOrigin is read-only advice, never admission. A validated LANDED pair
// names a tip Kuku checked; otherwise only the note for this exact profile can
// distinguish its init baseline from a tip moved outside Kuku. Missing notes
// and held evidence remain unknown rather than becoming an external-move claim.
func TipOrigin(configuration settings.Configuration, tip string) (string, error) {
	origin, _, _, err := tipEvidence(context.Background(), configuration, tip, "", nil)
	return origin, err
}

// TipOriginObserved also proves that no raw away-and-back movement occurred
// since the last completed receipt (or the original init operation).
func TipOriginObserved(ctx context.Context, configuration settings.Configuration, tip land.LocalObservation, reader jj.Reader) (string, error) {
	return conventionalTipOriginObserved(ctx, configuration, tip, reader)
}

// DiagnosticTipOriginObserved includes authenticated public FOLD origin. This
// read-only entry point must not run under a held generation lock.
func DiagnosticTipOriginObserved(ctx context.Context, configuration settings.Configuration, tip land.LocalObservation, reader jj.Reader) (string, error) {
	origin, err := TipOriginObserved(ctx, configuration, tip, reader)
	if err != nil || origin != TipExternal {
		return origin, err
	}
	var fold foldTipProof
	predecessor, err := fold.prove(ctx, configuration, tip, false)
	err = errors.Join(err, fold.close())
	if err == nil && predecessor != "" {
		return TipLanded, nil
	}
	return origin, err
}

func conventionalTipOriginObserved(ctx context.Context, configuration settings.Configuration, tip land.LocalObservation, reader jj.Reader) (string, error) {
	origin, _, anchor, err := tipEvidence(ctx, configuration, tip.Primary, tip.Operation, &reader)
	if err != nil || origin == TipExternal || origin == TipLegacy {
		return origin, err
	}
	if anchor == "" {
		if configuration.View().RequireLocalHistory {
			return "", jj.ErrProtectedHistory
		}

		return TipLegacy, nil
	}
	d := configuration.View()
	err = verifyTipHistory(reader, ctx, d.Roots.Repository, anchor, tip.Operation, d.Lines().Primary, tip.Primary)
	if errors.Is(err, jj.ErrProtectedMoved) {
		return TipExternal, nil
	}
	if err != nil {
		return "", err
	}
	return origin, nil
}

// A command captures native execution evidence off guard. Its held callbacks
// repeat the endpoint observation and revalidate retained evidence and history
// without reacquiring the generation lock.
type foldTipProof struct {
	observation *PublicBoughObservation
}

func (p *foldTipProof) close() error {
	if p.observation == nil {
		return nil
	}
	o := p.observation
	p.observation = nil
	return o.Close()
}

func (p *foldTipProof) prove(ctx context.Context, cfg settings.Configuration, supplied land.LocalObservation, held bool) (predecessor string, err error) {
	d := cfg.View()
	if p.observation == nil {
		if held {
			return "", errors.New("completed fold was not independently captured before acquiring the receipt lock")
		}
		if d.JJ.Provenance != settings.LocalBytePin || d.StonesMode() != settings.StonesOff {
			return "", nil
		}
		records, err := receipt.ReadRootSnapshot(d.Roots.Receipts, 16<<20)
		if err != nil {
			return "", err
		}
		hasNative := false
		for _, record := range records.Records {
			if strings.HasPrefix(record.Name, "trunk-generation-native-") {
				hasNative = true
				break
			}
		}
		if !hasNative {
			return "", nil
		}
		roots, _, err := PublicBoughSnapshot(ctx, cfg)
		if err != nil {
			return "", err
		}
		p.observation, err = NewPublicBoughObservation(ctx, cfg, roots, kukusetup.NewOFFDutyVerifier(cfg))
		if err != nil {
			return "", err
		}
	}
	o := p.observation
	ctx, err = o.Context(ctx)
	if err != nil {
		return "", err
	}
	if err := o.ready(ctx); err != nil {
		return "", err
	}
	if _, ok := o.foldPrimaries.Load(supplied.Primary); held && !ok {
		return "", errors.New("current primary has no off-guard completed fold proof")
	}
	observer := ReadOnlyObserver(cfg, o.binding.Reader)
	if observer.PhysicalGit == nil || supplied.Primary != supplied.Git {
		return "", errors.New("completed fold origin requires matching physical and paired primary observations")
	}
	fresh := func() error {
		current, err := observer.ObserveTip(ctx)
		if err != nil {
			return err
		}
		if current.Operation != supplied.Operation || current.Primary != supplied.Primary || current.Git != supplied.Git {
			return errors.New("primary observation changed while authenticating completed fold")
		}
		return nil
	}
	if err := fresh(); err != nil {
		return "", err
	}
	if err := o.completedFoldPrimary(ctx, supplied.Operation, supplied.Primary); err != nil {
		if !held && errors.Is(err, errNoCompletedFoldPrimary) {
			return "", nil
		}
		return "", err
	}
	if err := fresh(); err != nil {
		return "", err
	}
	origin, ok := o.foldPrimaries.Load(supplied.Primary)
	if !ok {
		return "", errors.New("authenticated fold receipt identity unavailable")
	}
	return receipt.NativeTransactionID(origin.(foldPrimaryOrigin).request, "primary"), nil
}

// ReadOnlyObserver uses the same optional physical probe as landing. Signed
// adapters retain their own admission; old profiles without Git keep the
// historical JJ-only observation ceiling. It never opens an admission or lock.
func ReadOnlyObserver(configuration settings.Configuration, reader jj.Reader) land.LocalObserver {
	d := configuration.View()
	observer := land.LocalObserver{Reader: reader, Repository: d.Roots.Repository, PrimaryReference: d.Lines().Primary}
	if d.JJ.Provenance == settings.LocalBytePin && d.JJGuards != nil && d.JJGuards.Git != nil {
		observer.PhysicalGit = func(ctx context.Context) (string, error) {
			if err := settings.VerifyLocalToolchain(configuration); err != nil {
				return "", err
			}
			tip, err := refcas.ObservePhysicalGitRef(ctx, d.JJGuards.Git.Path, d.Roots.Repository, d.Lines().Primary)
			if err != nil {
				return "", fmt.Errorf("PHYSICAL_MAIN_REF_UNAVAILABLE: %w", err)
			}
			return tip, nil
		}
	}
	return observer
}

func tipEvidence(ctx context.Context, configuration settings.Configuration, tip, operation string, reader *jj.Reader) (string, string, string, error) {
	d := configuration.View()
	snapshot, err := receipt.ReadRootSnapshot(d.Roots.Receipts, 16<<20)
	if err != nil {
		return "", "", "", err
	}
	policy := receipt.ValidationPolicy{ReceiptRoot: d.Roots.Receipts, RepositoryRoot: d.Roots.Repository, PrimaryReference: d.Lines().Primary, HistoricalMain: d.HistoricalMain}
	report := receipt.ValidateSnapshot(snapshot, policy)
	if report.PairState != receipt.PairClear && report.PairState != receipt.PairNoLocalEvidence {
		return "", "", "", errors.Join(receipt.ErrReceiptValidation, report.Err)
	}
	completed, err := latestLocalCompletion(ctx, snapshot, policy, tip, operation, reader)
	if err != nil {
		return "", "", "", err
	}
	if completed != nil {
		qualifiedTip, anchor := completed.HeadIntent.Candidate, completed.HeadTerminal.Observed.Operation
		if qualifiedTip == tip {
			return TipLanded, qualifiedTip, anchor, nil
		}
		return TipExternal, qualifiedTip, anchor, nil
	}
	note, err := kukustate.ReadCurrentProfile(d.Roots.State)
	if err != nil {
		if !d.RequireLocalHistory {
			return TipLegacy, "", "", nil
		}
		return "", "", "", fmt.Errorf("cannot read the init tip for this profile: %w", err)
	}

	if note.InitMain == tip {
		return TipAtInit, note.InitMain, note.InitOperation, nil
	}
	return TipExternal, note.InitMain, note.InitOperation, nil
}

func latestLocalCompletion(ctx context.Context, snapshot receipt.RootSnapshot, policy receipt.ValidationPolicy, tip, operation string, reader *jj.Reader) (*receipt.LocalCompletionChain, error) {
	chains, err := receipt.LocalCompletionChains(snapshot, policy)
	if err != nil {
		return nil, err
	}
	if len(chains) == 0 {
		return nil, nil
	}
	roots := map[string]receipt.LocalCompletionChain{}
	for _, chain := range chains {
		op := chain.RootTerminal.Observed.Operation
		if prior, ok := roots[op]; ok {
			if prior.RootIntent.Candidate != chain.RootIntent.Candidate {
				return nil, errors.New("ambiguous protected-line receipt operation")
			}
			priorLinked := prior.HeadIntent.Transaction != prior.RootIntent.Transaction
			linked := chain.HeadIntent.Transaction != chain.RootIntent.Transaction
			if priorLinked && linked {
				return nil, errors.New("ambiguous protected-line causal heads at one legacy operation")
			}
			if priorLinked || !linked && prior.HeadIntent.Transaction < chain.HeadIntent.Transaction {
				continue
			}
		}
		roots[op] = chain
	}
	if reader == nil {

		for _, chain := range roots {
			if chain.HeadIntent.Candidate == tip {
				return &chain, nil
			}
		}
		chain := chains[0]
		return &chain, nil
	}
	anchors := make([]string, 0, len(roots))
	for op := range roots {
		anchors = append(anchors, op)
	}
	root, err := latestLocalOperation(ctx, *reader, policy.RepositoryRoot, operation, anchors)
	if err != nil {
		transactions := make([]string, 0, len(roots))
		byTransaction := map[string]string{}
		for op, chain := range roots {
			transactions = append(transactions, chain.RootIntent.Transaction)
			byTransaction[chain.RootIntent.Transaction] = op
		}
		sort.Strings(transactions)
		operations := make([]string, 0, len(transactions))
		for _, transaction := range transactions {
			operations = append(operations, byTransaction[transaction])
		}
		return nil, &LegacyRootOrderError{Transactions: transactions, Operations: operations, Cause: err, Reason: jj.ProtectedHistoryReason(err)}
	}
	chain := roots[root]
	return &chain, nil
}

func ExternalTipNotice(primary, tip string) string {
	return primary + " is at " + tip + ", which kuku did not land (it was moved with jj or git). Ordinary landing is refused; follow the configured recovery remedy to check or restore a recorded tree."
}
