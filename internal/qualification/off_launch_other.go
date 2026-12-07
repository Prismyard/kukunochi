//go:build !linux

package qualification

import (
	"context"
	"os"
)

const offLauncherPath = "/usr/bin/bwrap"
const offLauncherSHA256 = "33516b9cd1fa6432307ad71f23765fa30604b0a8d769dac0d2ba054e85aeec83"

type offSealedTool struct {
	path, sha256 string
	file         *os.File
}

func offSealedExecutable(string, string) (*offSealedTool, error) {
	return nil, ErrOffDescendantContainmentUnavailable
}
func (*offSealedTool) verifySealed() error { return ErrOffDescendantContainmentUnavailable }
func (*offSealedTool) close()              {}

type offLaunch struct {
	native         *offNativePlan
	stdout, stderr []byte
}

func newOffLaunch() (*offLaunch, error)      { return nil, ErrOffDescendantContainmentUnavailable }
func (*offLaunch) close()                    {}
func (*offLaunch) streams() ([]byte, []byte) { return nil, nil }
func (*offLaunch) complete() bool            { return false }
func (*offLaunch) failure() error            { return ErrOffDescendantContainmentUnavailable }
func offBaseArguments() []string             { return nil }
func offPrivateDirectory(string) error       { return ErrOffDescendantContainmentUnavailable }
func (*offLaunch) execute(context.Context, AdviceCheck, []string, *adviceOutput) (error, error, error) {
	return ErrOffDescendantContainmentUnavailable, nil, nil
}

