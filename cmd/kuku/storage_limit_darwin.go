package main

import "syscall"

func storageFileSizeLimit(cur uint64) uint64 {
	if cur >= syscall.RLIM_INFINITY {
		return ^uint64(0)
	}
	return cur
}

