package boughpublic

func (s Snapshot) Origin() (Genesis, bool) {
	if !s.valid {
		return Genesis{}, false
	}
	return s.genesis, true
}

