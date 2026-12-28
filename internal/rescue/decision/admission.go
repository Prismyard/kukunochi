package decision

// Admission holds trusted observations for the exact selection in one
// generation. The caller must try the whole generation lock without waiting,
// keep it through use and recheck, and apply the expected tree's ignore
// policy. User assertions and live checkout rules cannot supply these facts.
type Admission struct {
	Root string
	// Queue contains every effective state from the trusted scan. An
	// allocated empty result proves no rows only together with QueueComplete.
	Queue []string

	GenerationHeld, QueueComplete, ScopeIncluded, IgnoreChecked, Ignored bool
}

// CanCapture checks evidence only. It neither acquires a lease nor changes a
// queue entry. Unknown, incomplete or stale observations must stay closed.
func (a Admission) CanCapture() bool {
	if !a.GenerationHeld || !a.QueueComplete || !a.ScopeIncluded || !a.IgnoreChecked || a.Ignored {
		return false
	}
	if a.Root != "CLEAR" && a.Root != "NO_LOCAL_EVIDENCE" {
		return false
	}
	if a.Queue == nil {
		return false
	}
	for _, state := range a.Queue {
		switch state {
		case "LANDED", "RED", "REFUSED":
		default:

			return false
		}
	}
	return true
}
