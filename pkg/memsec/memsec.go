package memsec

import (
	"crypto/subtle"
	"errors"
	"runtime"
	"sync"
	"sync/atomic"
)

// ErrMemLockFailed is returned when OS memory pinning (VirtualLock/mlock) fails
// or exceeds the configured locked-memory quota (Fail-Closed security invariant).
var ErrMemLockFailed = errors.New("memsec: failed to pin secret buffer in locked RAM (fail-closed)")

var (
	quotaLimitBytes  atomic.Int64 // 0 means unlimited (OS-enforced only)
	lockedBytesInUse atomic.Int64
)

// SetLockQuotaBytes configures a process-level locked-memory ceiling (in bytes)
// to deterministically enforce Fail-Closed behavior alongside OS RLIMIT_MEMLOCK.
// Pass 0 to disable the software ceiling and rely solely on OS limits.
func SetLockQuotaBytes(limitBytes int64) {
	quotaLimitBytes.Store(limitBytes)
}

// LockedBytesInUse returns the number of bytes currently pinned in LockedBuffers.
func LockedBytesInUse() int64 {
	return lockedBytesInUse.Load()
}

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

// NewLockedBuffer allocates a buffer of size len(src), locks its memory pages if permitted
// by the OS, and copies src into it. For Fail-Closed enforcement, use AllocLocked.
func NewLockedBuffer(src []byte) *LockedBuffer {
	lb, err := AllocLocked(src)
	if err == nil {
		return lb
	}
	// Legacy best-effort constructor fallback only when caller explicitly invokes NewLockedBuffer.
	buf := make([]byte, len(src))
	copy(buf, src)
	fallback := &LockedBuffer{data: buf, locked: false}
	runtime.SetFinalizer(fallback, func(b *LockedBuffer) { b.Destroy() })
	return fallback
}

// AllocLocked allocates a buffer and enforces Fail-Closed OS memory locking.
// If OS locking fails or exceeds the configured locked-memory quota, the transient
// buffer is immediately zeroized and ErrMemLockFailed is returned.
func AllocLocked(src []byte) (*LockedBuffer, error) {
	n := int64(len(src))
	if limit := quotaLimitBytes.Load(); limit > 0 {
		if lockedBytesInUse.Load()+n > limit {
			return nil, ErrMemLockFailed
		}
	}
	buf := make([]byte, len(src))
	copy(buf, src)
	locked := lockMemory(buf)
	if !locked && len(buf) > 0 {
		Zeroize(buf)
		return nil, ErrMemLockFailed
	}
	lockedBytesInUse.Add(n)
	lb := &LockedBuffer{
		data:   buf,
		locked: locked,
	}
	runtime.SetFinalizer(lb, func(b *LockedBuffer) {
		b.Destroy()
	})
	return lb, nil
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
	n := int64(len(b.data))
	Zeroize(b.data)
	if b.locked && len(b.data) > 0 {
		unlockMemory(b.data)
		b.locked = false
		lockedBytesInUse.Add(-n)
	}
	b.data = nil
	b.closed = true
	runtime.SetFinalizer(b, nil)
}
