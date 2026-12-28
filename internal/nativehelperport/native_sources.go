package nativehelperport

import (
	"bytes"
	"errors"
	"sort"
)

// NativeSources is a closed, double-captured source view. Paths are for the
// source-owned mount builder only; they add no fields to the capture wire.
type NativeSources struct {
	valid              bool
	source             ConfigSource
	workspace, profile string
	raw                []byte
	files              []string
}

func (c ConfigSource) NativeSources(workspace, profile string) (NativeSources, error) {
	var firstPaths, secondPaths []string
	first, err := c.captureOnceNative(workspace, profile, false, &firstPaths)
	if err != nil {
		return NativeSources{}, err
	}
	second, err := c.captureOnceNative(workspace, profile, false, &secondPaths)
	if err != nil {
		return NativeSources{}, err
	}
	sort.Strings(firstPaths)
	sort.Strings(secondPaths)
	if !configCaptureEqual(first, second) || len(firstPaths) != len(secondPaths) {
		return NativeSources{}, errors.New("native config sources changed during capture")
	}
	for i := range firstPaths {
		if firstPaths[i] != secondPaths[i] {
			return NativeSources{}, errors.New("native config source names changed")
		}
	}
	raw, err := emit(second)
	if err != nil {
		return NativeSources{}, err
	}
	c.Environment = append([]string(nil), c.Environment...)
	return NativeSources{true, c, workspace, profile, raw, secondPaths}, nil
}

func (v NativeSources) Files() []string {
	if !v.valid {
		return nil
	}
	return append([]string(nil), v.files...)
}

func (v NativeSources) Recheck() error {
	if !v.valid {
		return errors.New("native config source view is absent")
	}
	raw, err := v.source.Capture(v.workspace, v.profile)
	if err != nil {
		return err
	}
	if !bytes.Equal(raw, v.raw) {
		return errors.New("native config source view changed")
	}
	return nil
}
