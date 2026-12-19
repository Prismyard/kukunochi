package switchgate

import (
	"context"
	"errors"
	"os"
	"sync"
	"time"
)

type NetworkDemand struct {
	ProfileReference, ProfileSource, Mode          string
	LineID, RepositoryID, FabricID, EpochOneSHA256 string
	Binding                                        Binding
}

type NetworkCapture func(context.Context, NetworkDemand) (Inputs, error)

type NetworkLease struct {
	mu       sync.Mutex
	demand   NetworkDemand
	acquire  func(context.Context) (networkGuard, error)
	identity IdentityFacts
	settings SettingsFacts
	capture  NetworkCapture
	profile  func(NetworkDemand) (SettingsFacts, error)
	released bool
}

type networkGuard interface {
	RecheckProject(context.Context, string) error
	Release() error
}

func networkProfile(d NetworkDemand) (SettingsFacts, error) {
	profile, err := LoadProfile(d.ProfileReference)
	if err != nil {
		return SettingsFacts{}, err
	}
	if profile.configuration.NetworkRequest() != d.Mode {
		return SettingsFacts{}, networkChanged()
	}
	return profile.facts(), nil
}

func networkChanged() error {
	return refused("STONES_SWITCH_CHANGED", "network route is no longer bound to this request", "reload the current request and its signed enrollment")
}

func HoldNetworkRoute(ctx context.Context, d NetworkDemand, capture NetworkCapture) (*NetworkLease, error) {
	if ctx == nil || ctx.Err() != nil || os.Geteuid() == 0 || capture == nil || (d.Mode != "auto" && d.Mode != "nats") || !validLineID(d.LineID) || !validBinding(d.Binding) {
		return nil, networkChanged()
	}
	if d.ProfileSource != "explicit" && d.ProfileSource != "current" {
		return nil, refused("STONES_PROFILE_SOURCE_INVALID", "unknown profile source", "supply the explicit or current profile source")
	}
	settings, err := networkProfile(d)
	if err != nil {
		return nil, err
	}
	if settings.SHA256 != d.Binding.SettingsSHA256 || settings.LandingMode != "projected" {
		return nil, networkChanged()
	}
	if d.FabricID == "" || d.RepositoryID == "" || d.EpochOneSHA256 == "" {
		return nil, networkChanged()
	}
	acquire := func(ctx context.Context) (networkGuard, error) { return HoldNetworkGuard(ctx, d.Binding.SwitchSHA256) }
	identity, err := CaptureIdentity(settings.RepositoryRoot)
	if err != nil {
		return nil, err
	}
	lease := &NetworkLease{demand: d, acquire: acquire, identity: identity, settings: settings, capture: capture, profile: networkProfile}
	if err := lease.Recheck(ctx, d.Binding, d.LineID, false); err != nil {
		return nil, errors.Join(err, lease.Release())
	}
	return lease, nil
}

func ResolveNetwork(in Inputs, mode string) (Decision, error) {
	if (mode != "auto" && mode != "nats") || in.RequestMode != mode || in.Chain.ReceiptMode != mode ||
		in.Enrollment == nil || !in.Enrollment.Verified || in.Enrollment.State != "enrolled" || in.Enrollment.Provider != "nats" {
		return Decision{}, networkChanged()
	}
	in.RequestMode, in.Chain.ReceiptMode = "nats", "nats"
	d := Resolve(in)
	if !d.Allowed || d.State != "ON" || d.Path != "stones" || d.Provider != "nats" {
		return d, networkChanged()
	}
	return d, nil
}

func (l *NetworkLease) withGuard(ctx context.Context, binding Binding, lineID string, requireCurrent bool, work func(networkGuard) error) (err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.released || l.acquire == nil || ctx == nil || ctx.Err() != nil || l.demand.Binding != binding || l.demand.LineID != lineID {
		return networkChanged()
	}
	m, err := l.acquire(ctx)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, m.Release()) }()
	if err := l.recheck(ctx, m, binding, lineID, requireCurrent); err != nil {
		return err
	}
	if work == nil {
		return nil
	}
	return work(m)
}

func (l *NetworkLease) recheck(ctx context.Context, machine networkGuard, binding Binding, lineID string, requireCurrent bool) error {
	if err := machine.RecheckProject(ctx, l.identity.SHA256); err != nil {
		return err
	}
	settings, err := l.profile(l.demand)
	if err != nil || settings != l.settings {
		return errors.Join(networkChanged(), err)
	}
	id, err := CaptureIdentity(settings.RepositoryRoot)
	if err != nil || id != l.identity {
		return errors.Join(networkChanged(), err)
	}
	in, err := l.capture(ctx, l.demand)
	if err != nil {
		return err
	}
	if in.Settings != settings || in.Identity == nil || *in.Identity != id || in.Enrollment == nil || in.Enrollment.State != "enrolled" ||
		in.Enrollment.FabricID != l.demand.FabricID || in.Enrollment.RepositoryID != l.demand.RepositoryID || in.Enrollment.EpochOneSHA256 != l.demand.EpochOneSHA256 ||
		l.demand.ProfileSource == "current" && in.PointerSHA256 != settings.SHA256 {
		return networkChanged()
	}
	decision, err := ResolveNetwork(in, l.demand.Mode)
	if err != nil || decision.Bind != binding {
		return networkChanged()
	}
	wakes := 0
	for _, w := range in.Wakes {
		if w.LineID == lineID {
			wakes++
			if wakes > 1 || w.SwitchGeneration != binding.SwitchGeneration {
				return networkChanged()
			}
		}
	}
	for _, line := range decision.Lines {
		if line.LineID != lineID {
			continue
		}
		if err := RequireLocalTarget(line); err != nil {
			return err
		}
		if line.Sync != "SYNCED" || line.Code != "" || requireCurrent && line.Wake != "CURRENT" {
			return networkChanged()
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		final, err := CaptureIdentity(settings.RepositoryRoot)
		if err != nil || final != id {
			return errors.Join(networkChanged(), err)
		}
		return machine.RecheckProject(ctx, id.SHA256)
	}
	return networkChanged()
}

func (l *NetworkLease) Recheck(ctx context.Context, binding Binding, lineID string, requireCurrent bool) error {
	return l.withGuard(ctx, binding, lineID, requireCurrent, nil)
}

func (l *NetworkLease) Initiate(ctx context.Context, binding Binding, lineID string, start func(context.Context) error) error {
	if start == nil {
		return networkChanged()
	}
	return l.withGuard(ctx, binding, lineID, false, func(m networkGuard) error {
		bounded, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		if err := m.RecheckProject(bounded, l.identity.SHA256); err != nil {
			return err
		}
		return start(bounded)
	})
}

func (l *NetworkLease) Move(ctx context.Context, binding Binding, lineID string, move func() error) error {
	if move == nil {
		return networkChanged()
	}
	return l.withGuard(ctx, binding, lineID, false, func(m networkGuard) (err error) {
		held, err := HoldRepository(ctx, l.settings.RepositoryRoot)
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, held.Release()) }()
		repo, ok := held.(*repositoryLease)
		if !ok {
			return networkChanged()
		}
		if err := l.recheck(ctx, m, binding, lineID, false); err != nil {
			return err
		}
		if err := repo.recheckRoot(); err != nil {
			return err
		}
		return move()
	})
}

func (l *NetworkLease) Release() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.released = true
	return nil
}

func CheckNetworkProfile(d NetworkDemand, repository string) error {
	if d.ProfileSource != "explicit" || (d.Mode != "nats" && d.Mode != "auto") || !validBinding(d.Binding) || !validLineID(d.LineID) {
		return networkChanged()
	}
	f, err := networkProfile(d)
	if err != nil {
		return err
	}
	if f.RepositoryRoot != repository || f.Primary != d.LineID || f.LandingMode != "projected" || f.SHA256 != d.Binding.SettingsSHA256 {
		return networkChanged()
	}
	return nil
}

