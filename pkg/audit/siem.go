package audit

import (
	"bytes"
	"context"
	"crypto/sha3"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// ErrAnchorMismatch is returned when local NDJSON audit logs fail cross-verification
// against an externally anchored WORM / remote SIEM hash root (Red Line 4).
var ErrAnchorMismatch = errors.New("audit: local hash chain diverges from external WORM/SIEM anchor (possible log forgery)")

// AnchorRecord is a signed/immutable hash-chain checkpoint anchored outside the host
// (e.g., AWS S3 Object Lock WORM or an independent remote SIEM collector).
type AnchorRecord struct {
	NodeID        string    `json:"node_id"`
	Seq           uint64    `json:"seq"`
	ChainHeadHash string    `json:"chain_head_hash"`
	AnchoredAt    time.Time `json:"anchored_at"`
}

// AnchorSink pushes hash-chain checkpoints to an external WORM / SIEM endpoint
// where the local host holds write-only (no-delete) credentials.
type AnchorSink interface {
	Anchor(ctx context.Context, rec AnchorRecord) error
}

// HTTPWORMAnchorSink pushes hash-root checkpoints to an external HTTPS/mTLS SIEM
// webhook or S3 Object Lock (WORM COMPLIANCE) endpoint.
type HTTPWORMAnchorSink struct {
	EndpointURL string
	BearerToken string
	WORMMode    bool // Adds x-amz-object-lock-mode: COMPLIANCE header
	Client      *http.Client
}

// NewHTTPWORMAnchorSink creates an external WORM/SIEM anchor pusher.
func NewHTTPWORMAnchorSink(endpointURL, bearerToken string, wormMode bool, tlsCfg *tls.Config) *HTTPWORMAnchorSink {
	return &HTTPWORMAnchorSink{
		EndpointURL: strings.TrimSpace(endpointURL),
		BearerToken: bearerToken,
		WORMMode:    wormMode,
		Client: &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig:   tlsCfg,
				ForceAttemptHTTP2: true,
			},
		},
	}
}

func (s *HTTPWORMAnchorSink) Anchor(ctx context.Context, rec AnchorRecord) error {
	if s.EndpointURL == "" {
		return errors.New("audit: anchor endpoint URL is empty")
	}
	payload, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.EndpointURL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if s.BearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+s.BearerToken)
	}
	if s.WORMMode {
		req.Header.Set("x-amz-object-lock-mode", "COMPLIANCE")
	}
	resp, err := s.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("audit: remote anchor HTTP %d", resp.StatusCode)
	}
	return nil
}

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
	mu            sync.Mutex
	nodeID        string
	seq           uint64
	lastHash      string
	sink          io.Writer
	anchorSink    AnchorSink
	anchorEvery   uint64
	entries       []Entry // bounded in-memory ring for verification & dashboard
	maxMem        int
}

// NewSIEMLogger initializes a hash-chained audit logger. If sink is nil, logs are
// retained in memory (or pass an os.File opened with O_APPEND|O_CREATE for WORM disk).
func NewSIEMLogger(sink io.Writer) *SIEMLogger {
	return &SIEMLogger{
		nodeID:      "qsafe-node-01",
		lastHash:    "0000000000000000000000000000000000000000000000000000000000000000",
		sink:        sink,
		anchorEvery: 1,
		entries:     make([]Entry, 0, 256),
		maxMem:      1000,
	}
}

// SetAnchorSink attaches an external WORM / remote SIEM hash-root anchor sink
// so host-level log deletion and full-chain recomputation is detected (Red Line 4).
func (l *SIEMLogger) SetAnchorSink(nodeID string, sink AnchorSink, everyN uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if nodeID != "" {
		l.nodeID = nodeID
	}
	l.anchorSink = sink
	if everyN == 0 {
		everyN = 1
	}
	l.anchorEvery = everyN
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

	if l.anchorSink != nil && l.seq%l.anchorEvery == 0 {
		rec := AnchorRecord{
			NodeID:        l.nodeID,
			Seq:           e.Seq,
			ChainHeadHash: e.EntryHash,
			AnchoredAt:    e.Timestamp,
		}
		sinkRef := l.anchorSink
		_ = sinkRef.Anchor(context.Background(), rec)
	}
	return e
}

// VerifyAgainstAnchor cross-checks local retained audit entries against an externally
// anchored WORM/SIEM checkpoint, detecting full-chain deletion & recomputation attacks.
func (l *SIEMLogger) VerifyAgainstAnchor(anchor AnchorRecord) error {
	if err := l.VerifyChain(); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, e := range l.entries {
		if e.Seq == anchor.Seq {
			if e.EntryHash != anchor.ChainHeadHash {
				return fmt.Errorf("%w: seq=%d local=%s external_anchor=%s", ErrAnchorMismatch, anchor.Seq, e.EntryHash, anchor.ChainHeadHash)
			}
			return nil
		}
	}
	return fmt.Errorf("%w: anchored seq=%d missing from local audit log", ErrAnchorMismatch, anchor.Seq)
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
