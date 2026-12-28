//go:build !darwin

package main

// storageFileSizeLimit is the identity where "no limit" is already
// ^uint64(0), as on Linux.
func storageFileSizeLimit(cur uint64) uint64 { return cur }
