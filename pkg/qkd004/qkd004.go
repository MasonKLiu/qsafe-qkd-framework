package qkd004

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math"
	"sync"
	"time"
)

// QoS represents ETSI GS QKD 004 Quality of Service parameters negotiated
// during OPEN_CONNECT.
type QoS struct {
	KeyChunkSizeBytes int           `json:"key_chunk_size_bytes"` // e.g., 32 bytes (256-bit)
	MaxBPS            int           `json:"max_bps"`
	MinBPS            int           `json:"min_bps"`
	JitterMs          int           `json:"jitter_ms"`
	Priority          int           `json:"priority"`
	Timeout           time.Duration `json:"timeout"`
}

// LinkTelemetry captures real-time physical-layer optical quantum channel metrics.
type LinkTelemetry struct {
	LinkID            string    `json:"link_id"`
	DistanceKm        float64   `json:"distance_km"`
	AttenuationDBPerKm float64  `json:"attenuation_db_per_km"`
	TotalLossDB       float64   `json:"total_loss_db"`
	QBER              float64   `json:"qber"`               // Quantum Bit Error Rate (0.0 - 1.0)
	KeyRateBPS        float64   `json:"key_rate_bps"`       // Effective secret key rate R_key (bits/sec)
	DetectorDeadTimeNs float64  `json:"detector_dead_time_ns"`
	FiberCut          bool      `json:"fiber_cut"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// KeyChunk is a synchronized raw key chunk produced by Alice & Bob QKD hardware
// after error correction and privacy amplification.
type KeyChunk struct {
	KeyID     string
	Index     uint64
	Material  []byte
	Timestamp time.Time
}

// Driver defines the ETSI GS QKD 004 Application Interface primitives:
// OPEN_CONNECT, GET_KEY, CLOSE.
type Driver interface {
	OpenConnect(ctx context.Context, sourceSAE, destSAE string, qos QoS) (ksid string, negotiated QoS, err error)
	GetKey(ctx context.Context, ksid string, index uint64) (KeyChunk, error)
	Close(ctx context.Context, ksid string) error
	Telemetry() LinkTelemetry
}

var (
	ErrFiberCut         = errors.New("qkd004: optical quantum channel disconnected (fiber cut)")
	ErrQBERExceeded     = errors.New("qkd004: QBER exceeded BB84 security threshold (possible eavesdropper)")
	ErrSessionNotFound  = errors.New("qkd004: key stream ID (KSID) not found")
	ErrRateLimited      = errors.New("qkd004: hardware key generation rate exhausted")
)

// PhysicsConfig configures the simulated optical quantum channel.
type PhysicsConfig struct {
	LinkID             string
	DistanceKm         float64 // e.g., 25.0 km
	AttenuationDBPerKm float64 // standard SMF-28 fiber ~0.2 dB/km
	BasePulseRateHz    float64 // e.g., 1e9 Hz (1 GHz)
	MeanPhotonNumber   float64 // decoy-state mu ~0.5
	DetectorEfficiency float64 // e.g., 0.20 (SNSPD / InGaAs)
	DetectorDeadTimeNs float64 // e.g., 25 ns
	BaseQBER           float64 // e.g., 0.018 (1.8%)
	QBERAbortThreshold float64 // BB84 Shor-Preskill bound ~0.11 (11%)
}

// DefaultPhysicsConfig returns realistic metro-area fiber QKD parameters (25 km).
func DefaultPhysicsConfig(linkID string) PhysicsConfig {
	return PhysicsConfig{
		LinkID:             linkID,
		DistanceKm:         25.0,
		AttenuationDBPerKm: 0.20,
		BasePulseRateHz:    1e8,
		MeanPhotonNumber:   0.5,
		DetectorEfficiency: 0.20,
		DetectorDeadTimeNs: 25.0,
		BaseQBER:           0.018,
		QBERAbortThreshold: 0.11,
	}
}

type simSession struct {
	ksid      string
	sourceSAE string
	destSAE   string
	qos       QoS
	nextIndex uint64
}

// SimulatedQKDLink models a paired Alice <-> Bob QKD optical terminal + QRNG.
// Both Alice and Bob KMEs can attach to the same link to receive identical
// synchronized quantum keys without ever transmitting key bits over classical IP.
type SimulatedQKDLink struct {
	mu       sync.RWMutex
	cfg      PhysicsConfig
	fiberCut bool
	qberAdd  float64
	sessions map[string]*simSession
	// sharedHistory maps index -> KeyChunk so paired Bob KME retrieves identical key
	// matching Alice's physical quantum measurement outcome.
	sharedHistory map[string]map[uint64]KeyChunk
	seq           uint64
}

// NewSimulatedQKDLink creates a new physics-modeled QKD hardware link.
func NewSimulatedQKDLink(cfg PhysicsConfig) *SimulatedQKDLink {
	if cfg.AttenuationDBPerKm <= 0 {
		cfg.AttenuationDBPerKm = 0.20
	}
	if cfg.QBERAbortThreshold <= 0 {
		cfg.QBERAbortThreshold = 0.11
	}
	return &SimulatedQKDLink{
		cfg:           cfg,
		sessions:      make(map[string]*simSession),
		sharedHistory: make(map[string]map[uint64]KeyChunk),
	}
}

// InjectFiberCut simulates physical fiber severance or restoration.
func (s *SimulatedQKDLink) InjectFiberCut(cut bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fiberCut = cut
}

// InjectQBERNoise simulates Eve eavesdropping or environmental optical noise.
func (s *SimulatedQKDLink) InjectQBERNoise(additionalQBER float64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.qberAdd = additionalQBER
}

// computeRate calculates approximate decoy-state BB84 secret key rate R_key (bps).
func (s *SimulatedQKDLink) computeTelemetryLocked() LinkTelemetry {
	lossDB := s.cfg.DistanceKm * s.cfg.AttenuationDBPerKm
	transmittance := math.Pow(10, -lossDB/10.0)
	qber := s.cfg.BaseQBER + s.qberAdd
	if qber > 0.5 {
		qber = 0.5
	}

	var keyRate float64
	if !s.fiberCut && qber < s.cfg.QBERAbortThreshold {
		// Sifted rate with detector dead-time saturation factor: 1 / (1 + R_raw * tau_d)
		rawDetectRate := s.cfg.BasePulseRateHz * s.cfg.MeanPhotonNumber * transmittance * s.cfg.DetectorEfficiency
		deadTimeSec := s.cfg.DetectorDeadTimeNs * 1e-9
		saturatedRate := rawDetectRate / (1.0 + rawDetectRate*deadTimeSec)
		siftedRate := 0.5 * saturatedRate // BB84 basis reconciliation factor 1/2

		// Binary entropy h2(QBER) for error correction & privacy amplification
		h2 := binaryEntropy(qber)
		secretFraction := math.Max(0, 1.0-2.16*h2)
		keyRate = siftedRate * secretFraction
	}

	return LinkTelemetry{
		LinkID:             s.cfg.LinkID,
		DistanceKm:         s.cfg.DistanceKm,
		AttenuationDBPerKm: s.cfg.AttenuationDBPerKm,
		TotalLossDB:        lossDB,
		QBER:               qber,
		KeyRateBPS:         keyRate,
		DetectorDeadTimeNs: s.cfg.DetectorDeadTimeNs,
		FiberCut:           s.fiberCut,
		UpdatedAt:          time.Now().UTC(),
	}
}

func binaryEntropy(p float64) float64 {
	if p <= 0 || p >= 1 {
		return 0
	}
	return -p*math.Log2(p) - (1-p)*math.Log2(1-p)
}

func (s *SimulatedQKDLink) Telemetry() LinkTelemetry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.computeTelemetryLocked()
}

func (s *SimulatedQKDLink) OpenConnect(_ context.Context, sourceSAE, destSAE string, qos QoS) (string, QoS, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if qos.KeyChunkSizeBytes <= 0 {
		qos.KeyChunkSizeBytes = 32 // 256-bit default
	}
	s.seq++
	ksid := fmt.Sprintf("ksid-%s-%06d", s.cfg.LinkID, s.seq)
	s.sessions[ksid] = &simSession{
		ksid:      ksid,
		sourceSAE: sourceSAE,
		destSAE:   destSAE,
		qos:       qos,
	}
	s.sharedHistory[ksid] = make(map[uint64]KeyChunk)
	return ksid, qos, nil
}

// GetKey produces (or retrieves if already generated for the peer) a quantum key chunk.
func (s *SimulatedQKDLink) GetKey(ctx context.Context, ksid string, index uint64) (KeyChunk, error) {
	if err := ctx.Err(); err != nil {
		return KeyChunk{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.fiberCut {
		return KeyChunk{}, ErrFiberCut
	}
	tel := s.computeTelemetryLocked()
	if tel.QBER >= s.cfg.QBERAbortThreshold {
		return KeyChunk{}, fmt.Errorf("%w: qber=%.4f >= %.4f", ErrQBERExceeded, tel.QBER, s.cfg.QBERAbortThreshold)
	}

	sess, ok := s.sessions[ksid]
	if !ok {
		return KeyChunk{}, ErrSessionNotFound
	}
	if existing, found := s.sharedHistory[ksid][index]; found {
		// Return a fresh copy so peer zeroization does not corrupt local copy.
		mat := make([]byte, len(existing.Material))
		copy(mat, existing.Material)
		existing.Material = mat
		return existing, nil
	}

	// Simulate QRNG / QKD privacy-amplified entropy generation.
	raw := make([]byte, sess.qos.KeyChunkSizeBytes)
	if _, err := rand.Read(raw); err != nil {
		return KeyChunk{}, fmt.Errorf("qkd004: qrng read failed: %w", err)
	}

	keyID := newUUIDv4()
	chunk := KeyChunk{
		KeyID:     keyID,
		Index:     index,
		Material:  raw,
		Timestamp: time.Now().UTC(),
	}

	// Keep a bounded copy for the peer KME to synchronize on the same index, then prune old entries.
	peerCopy := make([]byte, len(raw))
	copy(peerCopy, raw)
	s.sharedHistory[ksid][index] = KeyChunk{
		KeyID:     keyID,
		Index:     index,
		Material:  peerCopy,
		Timestamp: chunk.Timestamp,
	}
	if len(s.sharedHistory[ksid]) > 2048 {
		for k := range s.sharedHistory[ksid] {
			if k+1024 < index {
				delete(s.sharedHistory[ksid], k)
			}
		}
	}

	return chunk, nil
}

func (s *SimulatedQKDLink) Close(_ context.Context, ksid string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, ksid)
	delete(s.sharedHistory, ksid)
	return nil
}

func newUUIDv4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
