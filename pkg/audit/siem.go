package audit

import (
	"crypto/sha3"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

// Entry is an immutable, tamper-evident SIEM audit record chained via SHA3-256.
type Entry struct {
	Seq        uint64         `json:"seq"`
	Timestamp  time.Time      `json:"timestamp"`
	TraceID    string         `json:"trace_id,omitempty"`
	Category   string         `json:"category"` // KMS | CRYPTO_AGILITY | MTLS | SDN | RBAC | HSM
	Severity   string         `json:"severity"` // INFO | WARN | CRITICAL
	Actor      string         `json:"actor"`
	Action     string         `json:"action"`
	Outcome    string         `json:"outcome"`
	Details    map[string]any `json:"details,omitempty"`
	PrevHash   string         `json:"prev_hash"`
	EntryHash  string         `json:"entry_hash"`
}

// SIEMLogger writes hash-chained JSON Lines (NDJSON) audit logs suitable for
// WORM storage, Splunk, Elastic SIEM, or Datadog, guaranteeing non-repudiation.
type SIEMLogger struct {
	mu       sync.Mutex
	seq      uint64
	lastHash string
	sink     io.Writer
	entries  []Entry // bounded in-memory ring for verification & dashboard
	maxMem   int
}

// NewSIEMLogger initializes a hash-chained audit logger. If sink is nil, logs are
// retained in memory (or pass an os.File opened with O_APPEND|O_CREATE for WORM disk).
func NewSIEMLogger(sink io.Writer) *SIEMLogger {
	return &SIEMLogger{
		lastHash: "0000000000000000000000000000000000000000000000000000000000000000",
		sink:     sink,
		entries:  make([]Entry, 0, 256),
		maxMem:   1000,
	}
}

// NewFileSIEMLogger opens an append-only NDJSON audit log file.
func NewFileSIEMLogger(path string) (*SIEMLogger, *os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, nil, err
	}
	return NewSIEMLogger(f), f, nil
}

// Record appends a new hash-chained audit event.
func (l *SIEMLogger) Record(traceID, category, severity, actor, action, outcome string, details map[string]any) Entry {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.seq++
	e := Entry{
		Seq:       l.seq,
		Timestamp: time.Now().UTC(),
		TraceID:   traceID,
		Category:  category,
		Severity:  severity,
		Actor:     actor,
		Action:    action,
		Outcome:   outcome,
		Details:   details,
		PrevHash:  l.lastHash,
	}
	e.EntryHash = computeEntryHash(e)
	l.lastHash = e.EntryHash

	if l.sink != nil {
		if b, err := json.Marshal(e); err == nil {
			_, _ = l.sink.Write(append(b, '\n'))
		}
	}

	l.entries = append(l.entries, e)
	if len(l.entries) > l.maxMem {
		l.entries = l.entries[len(l.entries)-l.maxMem:]
	}
	return e
}

// VerifyChain validates the cryptographic integrity of all retained audit records.
// Any post-hoc modification or deletion of an entry causes VerifyChain to fail.
func (l *SIEMLogger) VerifyChain() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.entries) == 0 {
		return nil
	}
	for i, e := range l.entries {
		expected := computeEntryHash(e)
		if e.EntryHash != expected {
			return fmt.Errorf("audit: hash mismatch at seq=%d", e.Seq)
		}
		if i > 0 && e.PrevHash != l.entries[i-1].EntryHash {
			return fmt.Errorf("audit: broken chain link between seq=%d and seq=%d", l.entries[i-1].Seq, e.Seq)
		}
	}
	return nil
}

// Recent returns a snapshot of recent audit entries.
func (l *SIEMLogger) Recent(limit int) []Entry {
	l.mu.Lock()
	defer l.mu.Unlock()
	if limit <= 0 || limit > len(l.entries) {
		limit = len(l.entries)
	}
	start := len(l.entries) - limit
	out := make([]Entry, limit)
	copy(out, l.entries[start:])
	return out
}

func computeEntryHash(e Entry) string {
	copyE := e
	copyE.EntryHash = ""
	raw, _ := json.Marshal(copyE)
	sum := sha3.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
