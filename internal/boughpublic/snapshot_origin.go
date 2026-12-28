package boughpublic

// Origin returns the exact genesis already validated by this capture. The
// returned value is local record integrity, not historical authentication.
func (s Snapshot) Origin() (Genesis, bool) {
	if !s.valid {
		return Genesis{}, false
	}
	return s.genesis, true
}
