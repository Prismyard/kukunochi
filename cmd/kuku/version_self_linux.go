package main

import "os"

const (
	versionSelfUnavailableFix = "run the Linux executable with readable /proc/self/exe"
	versionSelfChangedFix     = "run a stable Linux executable and retry the informational command"
)

func openRunningVersionSelf() (*versionSelf, error) {

	f, err := os.Open("/proc/self/exe")
	if err != nil {
		return nil, err
	}
	digest, info, err := hashVersionFile(f)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	path, _ := os.Readlink("/proc/self/exe")
	return &versionSelf{file: f, info: info, sha256: digest, path: path}, nil
}

