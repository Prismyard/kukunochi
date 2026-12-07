//go:build !linux

package helpers

import (
	"context"
	"errors"
	"os/exec"
)

func containedProcessCommand(context.Context, ProcessSpec) (*exec.Cmd, processContainment, error) {
	return nil, nil, errors.New("descendant containment requires Linux; no child started")
}

