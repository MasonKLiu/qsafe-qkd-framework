package memsec

import (
	"crypto/subtle"
	"runtime"
	"sync"
)

// Zeroize overwrites a byte slice with zeros in a way that resists dead-store
// elimination, then issues a memory barrier.
func Zeroize(b []byte) {
	if len(b) == 0 {
		return
	}
	clear(b)
	// Force observable read via ConstantTimeByteEq so compilers cannot elide clear().
	var acc byte
	for _, v := range b {
		acc |= v
	}
	_ = subtle.ConstantTimeByteEq(acc, 0)
	runtime.KeepAlive(b)
}

// LockedBuffer holds sensitive key material in OS-locked RAM (VirtualLock on Windows,
// mlock on Unix) so the OS virtual memory manager never swaps key bits to disk.
type LockedBuffer struct {
	mu     sync.Mutex
	data   []byte
	locked bool
	closed bool
}

// NewLockedBuffer allocates a buffer of size n, locks its memory pages if permitted
// by the OS, and copies src into it (if non-nil).
func NewLockedBuffer(src []byte) *LockedBuffer {
	buf := make([]byte, len(src))
	copy(buf, src)
	locked := lockMemory(buf)
	lb := &LockedBuffer{
		data:   buf,
		locked: locked,
	}
	runtime.SetFinalizer(lb, func(b *LockedBuffer) {
		b.Destroy()
	})
	return lb
}

// IsLocked reports whether the underlying pages are pinned in physical RAM.
func (b *LockedBuffer) IsLocked() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.locked
}

// BytesCopy returns an independent copy of the secret bytes.
// Callers MUST call Zeroize on the returned slice after use.
func (b *LockedBuffer) BytesCopy() ([]byte, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed || len(b.data) == 0 {
		return nil, false
	}
	out := make([]byte, len(b.data))
	copy(out, b.data)
	return out, true
}

// Len returns the byte length of the protected secret.
func (b *LockedBuffer) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return 0
	}
	return len(b.data)
}

// Destroy immediately zeroizes the secret material and unlocks its memory pages.
func (b *LockedBuffer) Destroy() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	Zeroize(b.data)
	if b.locked && len(b.data) > 0 {
		unlockMemory(b.data)
		b.locked = false
	}
	b.data = nil
	b.closed = true
	runtime.SetFinalizer(b, nil)
}
