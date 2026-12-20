//go:build !linux && !darwin

package main

import "errors"

const (
	versionSelfUnavailableFix = "run kuku on Linux or macOS to measure the running executable"
	versionSelfChangedFix     = "run a stable executable and retry the informational command"
)

func openRunningVersionSelf() (*versionSelf, error) {
	return nil, errors.New("running-file measurement is implemented only on Linux and macOS")
}

