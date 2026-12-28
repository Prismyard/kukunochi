package kukulocal

import (
	"errors"

	"github.com/prismyard/kukunochi/internal/land"
	"github.com/prismyard/kukunochi/internal/settings"
)

// NewJJBackend borrows the caller's current admission. The original caller
// owns its close. Neither the profile nor the workspace is rediscovered.
func NewJJBackend(admitted *Binding) (land.Backend, error) {
	if admitted == nil || admitted.Recheck == nil || admitted.Configuration.Digest() == "" {
		return nil, errors.New("an open local admission is required")
	}
	d := admitted.Configuration.View()
	if d.Mode() != settings.LandingLocal || d.RepositoryIdentity == nil || d.JJ.Provenance != settings.LocalBytePin {
		return nil, errors.New("expected local jj profile with pinned repository and tools")
	}
	id := land.BackendIdentity{Mode: land.BackendJJ, Generation: admitted.Configuration.Digest(), Repository: d.Roots.Repository, Line: d.Lines().Primary, ReceiptRoot: d.Roots.Receipts}
	return land.NewJJObserverBackend(id, ReadOnlyObserver(admitted.Configuration, admitted.Reader), admitted.Recheck)
}
