// Package procview shares Linux process-domain topology decoding.
package procview

import (
	"errors"
	"path/filepath"
	"strconv"
	"strings"
)

func LinuxDevicePair(dev uint64) (uint64, uint64) {
	major := ((dev >> 8) & 0xfff) | ((dev >> 32) & 0xfffff000)
	minor := (dev & 0xff) | ((dev >> 12) & 0xffffff00)
	return major, minor
}

func unescapeMountPath(value string) (string, error) {
	var b strings.Builder
	for i := 0; i < len(value); i++ {
		if value[i] != '\\' {
			b.WriteByte(value[i])
			continue
		}
		if i+3 >= len(value) {
			return "", errors.New("invalid mountinfo escape")
		}
		sequence := value[i+1 : i+4]
		switch sequence {
		case "040":
			b.WriteByte(' ')
		case "011":
			b.WriteByte('\t')
		case "012":
			b.WriteByte('\n')
		case "134":
			b.WriteByte('\\')
		default:
			return "", errors.New("invalid mountinfo escape")
		}
		i += 3
	}
	path := b.String()
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", errors.New("invalid mountinfo path")
	}
	return path, nil
}

// Mount describes a decoded Linux mountinfo record. Callers share this parser
// so an escaped path or a same-device bind cannot disappear between observers.
type Mount struct {
	ID                                       uint64
	Major, Minor                             uint64
	Root, Point, Type, Options, SuperOptions string
}

func ParseMountInfo(raw []byte) ([]Mount, error) {
	if len(raw) == 0 || raw[len(raw)-1] != '\n' || len(raw) > 4<<20 {
		return nil, errors.New("mountinfo incomplete or exceeds bound")
	}
	var mounts []Mount
	seen := make(map[uint64]bool)
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 10 {
			return nil, errors.New("mountinfo incomplete")
		}
		id, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil || id == 0 || seen[id] {
			return nil, errors.New("mountinfo identity invalid")
		}
		seen[id] = true
		if _, err := strconv.ParseUint(fields[1], 10, 64); err != nil {
			return nil, errors.New("mountinfo parent invalid")
		}
		parts := strings.Split(fields[2], ":")
		if len(parts) != 2 {
			return nil, errors.New("mountinfo device invalid")
		}
		major, a := strconv.ParseUint(parts[0], 10, 32)
		minor, b := strconv.ParseUint(parts[1], 10, 32)
		if a != nil || b != nil {
			return nil, errors.New("mountinfo device invalid")
		}
		root, err := unescapeMountPath(fields[3])
		if err != nil {
			return nil, err
		}
		point, err := unescapeMountPath(fields[4])
		if err != nil {
			return nil, err
		}
		separator := -1
		for i := 6; i < len(fields); i++ {
			if fields[i] == "-" {
				separator = i
				break
			}
		}
		if separator < 6 || len(fields)-separator != 4 {
			return nil, errors.New("mountinfo separator invalid")
		}
		mounts = append(mounts, Mount{id, major, minor, root, point, fields[separator+1], fields[5], fields[separator+3]})
	}
	return mounts, nil
}

// UniqueFullRootMount refuses aliases of the selected device. It is a topology
// observation, independent of filesystem type and never an authorization.
func UniqueFullRootMount(raw []byte, dev uint64) (string, error) {
	major, minor := LinuxDevicePair(dev)
	match := ""
	count := 0
	mounts, err := ParseMountInfo(raw)
	if err != nil {
		return "", err
	}
	for _, m := range mounts {
		if m.Major == major && m.Minor == minor {
			count++
			if m.Root != "/" {
				return "", errors.New("mountinfo device root is not full")
			}
			match = m.Point
		}
	}
	if count != 1 {
		return "", errors.New("mountinfo device is unavailable or multiply mounted")
	}
	return match, nil
}
