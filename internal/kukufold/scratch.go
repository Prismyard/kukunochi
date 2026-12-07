package kukufold

import (
	"github.com/prismyard/kukunochi/internal/boughscratch"
	"os"
	"path/filepath"
	"sync"
)

type foldScratch struct {
	*boughscratch.World
	mu     sync.Mutex
	closed bool
}

func openFoldScratch(base string) (*foldScratch, error) {
	w, err := boughscratch.Open(base, "kuku-public-fold-")
	if err != nil {
		return nil, err
	}
	return &foldScratch{World: w}, nil
}

func (s *foldScratch) record(world *os.Root, path string, file *os.File) error {
	if s == nil {
		return nil
	}
	return s.Record(filepath.Join(world.Name(), filepath.Dir(path)), filepath.Base(path), file)
}

func (s *foldScratch) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	return s.World.Close()
}

