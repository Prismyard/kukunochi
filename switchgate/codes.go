package switchgate

import (
	"encoding/json"
	"fmt"
	"strconv"
)

const switchSetupUnavailable = "the machine switch has no setup tool in this build"

type Refusal struct {
	Code   string `json:"code"`
	Reason string `json:"reason"`
	Fix    string `json:"fix"`
	cause  error
}

func (r *Refusal) Unwrap() error { return r.cause }

func (r *Refusal) Error() string {
	return fmt.Sprintf("kuku: %s: %s\nfix: %s\n", r.Code, strconv.QuoteToGraphic(r.Reason), r.Fix)
}
func (r *Refusal) JSON() ([]byte, error) {
	raw, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

func refused(code, reason, fix string) error { return &Refusal{Code: code, Reason: reason, Fix: fix} }
func invalidCause(reason string, cause error) error {
	return &Refusal{Code: "STONES_SWITCH_INVALID", Reason: reason, Fix: switchSetupUnavailable, cause: cause}
}
func invalid(reason string) error {
	return refused("STONES_SWITCH_INVALID", reason, switchSetupUnavailable)
}

