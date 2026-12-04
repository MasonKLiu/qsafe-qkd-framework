package memsec

import (
	"bytes"
	"sync"
)

// ScrubbedBufferPool reduces Go Heap key residue (Gap 5) by reusing pre-allocated
// byte buffers for JSON/Base64 key marshaling and unconditionally zeroizing every
// buffer before it is returned to the pool.
type ScrubbedBufferPool struct {
	pool sync.Pool
}

// NewScrubbedBufferPool creates a pool of reusable, zeroized byte buffers.
func NewScrubbedBufferPool(initialCap int) *ScrubbedBufferPool {
	if initialCap <= 0 {
		initialCap = 4096
	}
	return &ScrubbedBufferPool{
		pool: sync.Pool{
			New: func() any {
				b := bytes.NewBuffer(make([]byte, 0, initialCap))
				return b
			},
		},
	}
}

// Get checks out a clean, empty buffer from the pool.
func (p *ScrubbedBufferPool) Get() *bytes.Buffer {
	buf := p.pool.Get().(*bytes.Buffer)
	buf.Reset()
	return buf
}

// Put immediately overwrites the entire backing slice of buf with zeros before
// returning it to the pool so sensitive Base64/JSON key payloads do not linger in heap.
func (p *ScrubbedBufferPool) Put(buf *bytes.Buffer) {
	if buf == nil {
		return
	}
	raw := buf.Bytes()
	// Extend to full capacity to scrub any previously written bytes beyond len.
	full := raw[:cap(raw)]
	Zeroize(full)
	buf.Reset()
	// Avoid retaining oversized buffers in the pool.
	if cap(full) <= 64*1024 {
		p.pool.Put(buf)
	}
}
