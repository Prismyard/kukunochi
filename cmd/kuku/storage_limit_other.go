//go:build !darwin

package main

func storageFileSizeLimit(cur uint64) uint64 { return cur }

