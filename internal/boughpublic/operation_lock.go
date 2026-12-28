package boughpublic

import (
	"errors"
	"sync"
)

var ErrOperationLock = errors.New("public Bough operation lock unavailable")

type operationLease interface {
	Recheck() error
	Close() error
}

// OperationLease is one cooperative acquisition of the original immutable ID
// binding. It never grants publication/native authority, survives no close,
// and does not initialize or repair public custody.
type OperationLease struct {
	mu       sync.Mutex
	held     operationLease
	closed   bool
	closeErr error
}

func AcquireOperation(roots Roots, key Generation) (*OperationLease, error) {
	if !validateKey(key) || key.FormationSHA256[:32] != key.BoughID {
		return nil, errors.Join(ErrOperationLock, errors.New("exact formation generation required"))
	}
	held, err := acquireOperation(roots, key)
	if err != nil {
		return nil, errors.Join(ErrOperationLock, err)
	}
	return &OperationLease{held: held}, nil
}
func (l *OperationLease) Recheck() error {
	if l == nil {
		return ErrOperationLock
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || l.held == nil {
		return ErrOperationLock
	}
	return errors.Join(l.held.Recheck())
}
func (l *OperationLease) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return l.closeErr
	}
	l.closed = true
	if l.held != nil {
		l.closeErr = l.held.Close()
	}
	return l.closeErr
}
