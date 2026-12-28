package main

import "syscall"

// storageFileSizeLimit maps "no limit" to ^uint64(0), the value Linux uses.
// macOS reports an unlimited RLIMIT_FSIZE as RLIM_INFINITY, 1<<63 - 1.
func storageFileSizeLimit(cur uint64) uint64 {
	if cur >= syscall.RLIM_INFINITY {
		return ^uint64(0)
	}
	return cur
}
