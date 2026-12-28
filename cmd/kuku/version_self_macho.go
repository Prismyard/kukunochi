package main

import (
	"bytes"
	"debug/macho"
	"errors"
	"io"
)

// machoHeaderSize is the size of mach_header_64.
const machoHeaderSize = 32

// machoImagePage is the step used to look for the in-memory Mach-O header.
// Segments start on page boundaries; 4 KiB divides both the 4 KiB (amd64)
// and 16 KiB (arm64) macOS page sizes.
const machoImagePage = 4096

// machoRunningText finds, inside the opened executable r of the given size,
// the file range holding the __TEXT segment of the slice built for cpu. The
// range starts at the slice's Mach-O header, because the macOS loader maps
// __TEXT from file offset 0 of the slice.
func machoRunningText(r io.ReaderAt, size int64, cpu macho.Cpu) (offset, length, headerLength int64, err error) {
	sr := io.NewSectionReader(r, 0, size)
	var file *macho.File
	if fat, fatErr := macho.NewFatFile(sr); fatErr == nil {
		defer fat.Close()
		for _, arch := range fat.Arches {
			if arch.Cpu == cpu {
				if file != nil {
					return 0, 0, 0, errors.New("running executable has more than one slice for this CPU")
				}
				file, offset = arch.File, int64(arch.Offset)
			}
		}
		if file == nil {
			return 0, 0, 0, errors.New("running executable has no slice for this CPU")
		}
	} else if errors.Is(fatErr, macho.ErrNotFat) {
		thin, thinErr := macho.NewFile(sr)
		if thinErr != nil {
			return 0, 0, 0, errors.New("running executable is not a Mach-O file")
		}
		defer thin.Close()
		file = thin
	} else {
		return 0, 0, 0, errors.New("running executable is not a valid Mach-O file")
	}
	if file.Magic != macho.Magic64 || file.Cpu != cpu || file.Type != macho.TypeExec {
		return 0, 0, 0, errors.New("running executable is not a 64-bit Mach-O executable for this CPU")
	}
	text := file.Segment("__TEXT")
	headerLength = machoHeaderSize + int64(file.Cmdsz)
	if text == nil || text.Offset != 0 || text.Filesz < uint64(headerLength) || text.Filesz > text.Memsz || offset < 0 || int64(text.Filesz) > size-offset {
		return 0, 0, 0, errors.New("running executable has no loadable __TEXT segment at its header")
	}
	return offset, int64(text.Filesz), headerLength, nil
}

// compareRunningText checks that the bytes of the file range [offset,
// offset+length) are the bytes mapped in this process at the image that
// contains the code address pc. The first headerLength bytes (Mach-O header
// and load commands) locate the image. mem(delta, n) returns n mapped bytes
// starting delta bytes from pc.
func compareRunningText(r io.ReaderAt, offset, length, headerLength int64, pc uintptr, mem func(delta int64, n int) []byte) error {
	if headerLength < machoHeaderSize || headerLength > length {
		return errors.New("running executable header is malformed")
	}
	header := make([]byte, headerLength)
	if _, err := r.ReadAt(header, offset); err != nil {
		return errors.New("running executable header is unreadable")
	}

	start := -int64(pc % machoImagePage)
	base, found := int64(0), false
	for delta := start; -delta < length; delta -= machoImagePage {
		if uint64(-delta) > uint64(pc) {
			break
		}

		if bytes.Equal(mem(delta, machoHeaderSize), header[:machoHeaderSize]) && bytes.Equal(mem(delta, len(header)), header) {
			base, found = delta, true
			break
		}
	}
	if !found {
		return errors.New("running executable file does not match the running image header")
	}
	const chunk = 1 << 20
	buf := make([]byte, chunk)
	for done := int64(0); done < length; {
		n := min(int64(chunk), length-done)
		if _, err := r.ReadAt(buf[:n], offset+done); err != nil {
			return errors.New("running executable text is unreadable")
		}
		if !bytes.Equal(mem(base+done, int(n)), buf[:n]) {
			return errors.New("running executable file differs from the running image text")
		}
		done += n
	}
	return nil
}
