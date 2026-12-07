package switchgate

func ResolveFinish(in Inputs, request FinishRequest) Decision {
	d := Decision{Path: "none", Lines: []LineVerdict{}, Bind: request.Binding}
	lock, fault := checkedLock(in)
	if lock == nil {
		return verdict(d, "SWITCH_INVALID", "STONES_SWITCH_INVALID", fault, "verify the machine switch; the decision remains unresolved")
	}
	d.Machine = lock
	row, rowFault := matchingRow(in, lock)
	if rowFault != "" || row == nil || row.State != "admitted" {
		if rowFault == "" {
			rowFault = "ROW_MISSING"
		}
		return verdict(d, "SWITCH_INVALID", "STONES_SWITCH_INVALID", rowFault, "restore the admitted repository row")
	}
	var found *DecisionFacts
	if duplicateDecisionLine(in.Decisions) {
		return verdict(d, "REFUSED", "STONES_DECISION_UNKNOWN", "multiple physical decisions name one line", "recover the visible decision")
	}
	for i := range in.Decisions {
		current := &in.Decisions[i]
		if current.LineID == request.LineID && current.ClaimID == request.ClaimID && current.NodeID == request.NodeID {
			if found != nil {
				return verdict(d, "REFUSED", "STONES_DECISION_UNKNOWN", "duplicate decision facts", "recover the visible decision")
			}
			found = current
		}
	}
	if found == nil || !validDecisionFacts(*found) {
		return verdict(d, "REFUSED", "STONES_DECISION_UNKNOWN", "no valid decision names this line, claim and node", "recover the visible decision")
	}
	if found.Binding != request.Binding {
		return verdict(d, "REFUSED", "STONES_DECISION_BINDING_MISMATCH", "finish binding differs from the recorded decision", "use the exact decision binding")
	}
	beforeHold := found.Phase == "CLAIMED" || found.Phase == "PREPARED"
	if request.Op != "finish" && request.Op != "withdraw" || request.Op == "finish" && beforeHold || request.Op == "withdraw" && !beforeHold {
		return verdict(d, "REFUSED", "STONES_FINISH_PHASE", "operation does not match the recorded phase", "withdraw before HOLD; finish after HOLD")
	}
	if in.ProviderPin.State == "ENOENT" {
		return verdict(d, "PAUSED", "STONES_PAUSED", "PROVIDER_ABSENT", "restore the pinned provider; the decision remains unresolved")
	}
	if in.ProviderPin.State != "OK" {
		return verdict(d, "REFUSED", "STONES_PROVIDER_PIN_INVALID", "provider custody or digest differs", switchSetupUnavailable)
	}

	if Resolve(in).State == "ON" {
		d = verdict(d, "ON", "", "", "")
	} else {
		d = verdict(d, "DRAINING", "", "", "")
	}
	d.Allowed, d.Path = true, "stones"
	return d
}

