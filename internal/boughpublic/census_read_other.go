//go:build !linux && !darwin

package boughpublic

import "context"

func ReadSnapshot(context.Context, Roots, DutyVerifier) (Snapshot, *Fault) {
	return Snapshot{}, &Fault{Code: "UNVERIFIED", Reason: "unsupported census filesystem identity platform"}
}

func ReadRetainedOperation(context.Context, Roots, Snapshot, Generation, string) (Live, Event, *Fault) {
	return Live{}, Event{}, &Fault{Code: "UNVERIFIED", Reason: "unsupported retained operation filesystem identity platform"}
}

