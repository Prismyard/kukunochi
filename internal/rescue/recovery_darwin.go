package rescue

import "context"

func dispatchRecovery(context.Context, Acquire, recoveryRequest, func(VisibilityPolicy, context.Context, string) (VisibilityProof, error)) (string, int) {
	return "RESCUE_UNSUPPORTED", 4
}
