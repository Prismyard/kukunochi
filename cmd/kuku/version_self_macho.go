package main

import (
	"bytes"
	"debug/macho"
	"errors"
	"io"
)

const machoHeaderSize = 32

const machoImagePage = 4096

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

