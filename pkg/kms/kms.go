package kms

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"qsafe/pkg/memsec"
	"qsafe/pkg/qkd004"
)

// WatermarkLevel represents the health state of the KMS Key Pool.
type WatermarkLevel string

const (
	WatermarkOptimal  WatermarkLevel = "OPTIMAL"
	WatermarkLow      WatermarkLevel = "LOW_WARNING"
	WatermarkCritical WatermarkLevel = "CRITICAL_DEPLETED"
)

var (
	ErrKeyPoolDepleted = errors.New("kms: key pool critically depleted; failover to PQC+Classic required")
	ErrKeyNotFound     = errors.New("kms: requested key_ID not found or already zeroized")
	ErrKeyAlreadyUsed  = errors.New("kms: strict one-time-use violation; key already consumed")
	ErrInvalidKeySize  = errors.New("kms: unsupported key size (must be multiple of 8 bits, 128..4096)")
)

// PoolConfig defines KMS key pool capacity and watermark thresholds.
type PoolConfig struct {
	KMEID           string
	PeerKMEID       string
	LocalSAEID      string
	PeerSAEID       string
	CapacityKeys    int           // Max 256-bit keys held in locked RAM
	KeySizeBits     int           // Default 256
	HighPercent     int           // W_high (e.g. 80%)
	LowPercent      int           // W_low (e.g. 30%)
	CritPercent     int           // W_crit (e.g. 10%)
	FillInterval    time.Duration // Producer worker tick interval
	BatchFillCount  int           // Keys fetched per tick
}

// DefaultPoolConfig returns enterprise-ready defaults for a KME node.
func DefaultPoolConfig(kmeID, peerKMEID, localSAE, peerSAE string) PoolConfig {
	return PoolConfig{
		KMEID:          kmeID,
		PeerKMEID:      peerKMEID,
		LocalSAEID:     localSAE,
		PeerSAEID:      peerSAE,
		CapacityKeys:   512,
		KeySizeBits:    256,
		HighPercent:    80,
		LowPercent:     30,
		CritPercent:    10,
		FillInterval:   50 * time.Millisecond,
		BatchFillCount: 16,
	}
}

// StoredKey holds a single quantum key in OS-locked RAM with one-time-use state.
type StoredKey struct {
	KeyID     string
	Index     uint64
	Secret    *memsec.LockedBuffer
	CreatedAt time.Time
	Issued    bool
	IssuedAt  time.Time
}

// DeliveredKey is returned to an SAE via ETSI GS QKD 014.
type DeliveredKey struct {
	KeyID     string `json:"key_ID"`
	KeyBase64 string `json:"key"`
}

// PoolStatus mirrors ETSI GS QKD 014 /status plus KMS watermark observability.
type PoolStatus struct {
	SourceKMEID        string               `json:"source_KME_ID"`
	TargetKMEID        string               `json:"target_KME_ID"`
	MasterSAEID        string               `json:"master_SAE_ID"`
	SlaveSAEID         string               `json:"slave_SAE_ID"`
	KeySize            int                  `json:"key_size"`
	StoredKeyCount     int                  `json:"stored_key_count"`
	MaxKeyCount        int                  `json:"max_key_count"`
	MaxKeyPerRequest   int                  `json:"max_key_per_request"`
	MaxKeySize         int                  `json:"max_key_size"`
	MinKeySize         int                  `json:"min_key_size"`
	MaxSAEIDCount      int                  `json:"max_SAE_ID_count"`
	FillPercent        float64              `json:"fill_percent"`
	Watermark          WatermarkLevel       `json:"watermark"`
	LockedMemoryActive bool                 `json:"locked_memory_active"`
	TotalProduced      uint64               `json:"total_produced"`
	TotalConsumed      uint64               `json:"total_consumed"`
	TotalZeroized      uint64               `json:"total_zeroized"`
	LinkTelemetry      qkd004.LinkTelemetry `json:"link_telemetry"`
}

// AlertCallback is invoked when watermark transitions occur (e.g., P1 alert on CRITICAL).
type AlertCallback func(kmeID string, level WatermarkLevel, fillPct float64, reason string)

// KME (Key Management Entity) implements the Layer 2 Producer-Consumer key pool,
// locked-memory storage, watermark throttling, strict one-time-use zeroization,
// and peer KME synchronization over a shared QKD 004 quantum link.
type KME struct {
	cfg     PoolConfig
	driver  qkd004.Driver
	ksid    string
	onAlert AlertCallback

	mu           sync.Mutex
	available    []*StoredKey          // FIFO queue for Master SAE enc_keys
	byID         map[string]*StoredKey // Lookup for Slave SAE dec_keys & explicit ack
	consumedIDs  map[string]struct{}   // Prevents replay / double-use
	nextIndex    uint64
	lastLevel    WatermarkLevel
	lockedSample bool

	totalProduced atomic.Uint64
	totalConsumed atomic.Uint64
	totalZeroized atomic.Uint64

	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewKME constructs a KME attached to a QKD 004 hardware driver and KSID.
func NewKME(cfg PoolConfig, driver qkd004.Driver, ksid string, onAlert AlertCallback) *KME {
	if cfg.CapacityKeys <= 0 {
		cfg.CapacityKeys = 256
	}
	if cfg.KeySizeBits <= 0 {
		cfg.KeySizeBits = 256
	}
	if cfg.FillInterval <= 0 {
		cfg.FillInterval = 50 * time.Millisecond
	}
	if cfg.BatchFillCount <= 0 {
		cfg.BatchFillCount = 8
	}
	return &KME{
		cfg:         cfg,
		driver:      driver,
		ksid:        ksid,
		onAlert:     onAlert,
		available:   make([]*StoredKey, 0, cfg.CapacityKeys),
		byID:        make(map[string]*StoredKey, cfg.CapacityKeys),
		consumedIDs: make(map[string]struct{}),
		lastLevel:   WatermarkOptimal,
	}
}

// Start launches the asynchronous Producer background worker that pulls quantum
// keys from the QKD 004 driver into locked memory up to W_high / Capacity.
func (k *KME) Start(parentCtx context.Context) {
	ctx, cancel := context.WithCancel(parentCtx)
	k.cancel = cancel
	// Pre-fill synchronously once so immediate requests succeed cleanly.
	k.produceBatch(ctx, k.cfg.CapacityKeys/2)

	k.wg.Add(1)
	go func() {
		defer k.wg.Done()
		ticker := time.NewTicker(k.cfg.FillInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				k.produceBatch(ctx, k.cfg.BatchFillCount)
			}
		}
	}()
}

// Stop halts the producer worker and zeroizes all remaining keys in locked memory.
func (k *KME) Stop() {
	if k.cancel != nil {
		k.cancel()
	}
	k.wg.Wait()

	k.mu.Lock()
	defer k.mu.Unlock()
	for _, sk := range k.byID {
		sk.Secret.Destroy()
		k.totalZeroized.Add(1)
	}
	k.available = nil
	k.byID = make(map[string]*StoredKey)
}

func (k *KME) produceBatch(ctx context.Context, count int) {
	for i := 0; i < count; i++ {
		k.mu.Lock()
		if len(k.available) >= k.cfg.CapacityKeys {
			k.mu.Unlock()
			return
		}
		idx := k.nextIndex
		k.nextIndex++
		k.mu.Unlock()

		chunk, err := k.driver.GetKey(ctx, k.ksid, idx)
		if err != nil {
			// Roll back index so we retry cleanly once the link recovers.
			k.mu.Lock()
			if k.nextIndex == idx+1 {
				k.nextIndex = idx
			}
			k.evaluateWatermarkLocked(err.Error())
			k.mu.Unlock()
			return
		}

		locked := memsec.NewLockedBuffer(chunk.Material)
		memsec.Zeroize(chunk.Material) // Immediately scrub transient slice

		sk := &StoredKey{
			KeyID:     chunk.KeyID,
			Index:     chunk.Index,
			Secret:    locked,
			CreatedAt: chunk.Timestamp,
		}

		k.mu.Lock()
		k.available = append(k.available, sk)
		k.byID[sk.KeyID] = sk
		if locked.IsLocked() {
			k.lockedSample = true
		}
		k.totalProduced.Add(1)
		k.evaluateWatermarkLocked("producer_refill")
		k.mu.Unlock()
	}
}

// GetEncKeys implements Master SAE key extraction (ETSI GS QKD 014 /enc_keys).
// Keys are removed from the available pool immediately and zeroized upon delivery
// (strict one-time use).
func (k *KME) GetEncKeys(number int, sizeBits int) ([]DeliveredKey, error) {
	if number <= 0 {
		number = 1
	}
	if sizeBits <= 0 {
		sizeBits = k.cfg.KeySizeBits
	}
	if sizeBits < 128 || sizeBits > 4096 || sizeBits%8 != 0 {
		return nil, ErrInvalidKeySize
	}

	k.mu.Lock()
	defer k.mu.Unlock()

	fillPct := float64(len(k.available)) * 100.0 / float64(k.cfg.CapacityKeys)
	if len(k.available) < number || fillPct < float64(k.cfg.CritPercent) {
		k.evaluateWatermarkLocked("enc_keys_depleted")
		return nil, ErrKeyPoolDepleted
	}

	out := make([]DeliveredKey, 0, number)
	for i := 0; i < number; i++ {
		sk := k.available[0]
		k.available = k.available[1:]
		raw, ok := sk.Secret.BytesCopy()
		if !ok {
			return nil, ErrKeyNotFound
		}
		// Resize if caller requested a subset of bits.
		wantBytes := sizeBits / 8
		if wantBytes < len(raw) {
			raw = raw[:wantBytes]
		}
		b64 := base64.StdEncoding.EncodeToString(raw)
		memsec.Zeroize(raw)

		// Strict One-Time Use: immediately zeroize and purge from local KME RAM.
		sk.Secret.Destroy()
		delete(k.byID, sk.KeyID)
		k.consumedIDs[sk.KeyID] = struct{}{}
		k.totalConsumed.Add(1)
		k.totalZeroized.Add(1)

		out = append(out, DeliveredKey{
			KeyID:     sk.KeyID,
			KeyBase64: b64,
		})
	}
	k.evaluateWatermarkLocked("enc_keys_consumed")
	return out, nil
}

// GetDecKeys implements Slave SAE key extraction by key_ID (ETSI GS QKD 014 /dec_keys).
// Only key_IDs travel over the classical network; Slave KME resolves the matching
// quantum key from its own local synchronized pool, then immediately zeroizes it.
func (k *KME) GetDecKeys(ctx context.Context, keyIDs []string) ([]DeliveredKey, error) {
	if len(keyIDs) == 0 {
		return nil, errors.New("kms: at least one key_ID is required")
	}

	// Ensure local producer catches up with peer index if Slave KME is slightly behind.
	k.mu.Lock()
	missing := false
	for _, id := range keyIDs {
		if _, ok := k.byID[id]; !ok {
			if _, used := k.consumedIDs[id]; !used {
				missing = true
				break
			}
		}
	}
	k.mu.Unlock()

	if missing {
		k.produceBatch(ctx, k.cfg.BatchFillCount*4)
	}

	k.mu.Lock()
	defer k.mu.Unlock()

	out := make([]DeliveredKey, 0, len(keyIDs))
	for _, id := range keyIDs {
		if _, used := k.consumedIDs[id]; used {
			return nil, fmt.Errorf("%w: %s", ErrKeyAlreadyUsed, id)
		}
		sk, ok := k.byID[id]
		if !ok {
			return nil, fmt.Errorf("%w: %s", ErrKeyNotFound, id)
		}

		raw, ok := sk.Secret.BytesCopy()
		if !ok {
			return nil, fmt.Errorf("%w: %s", ErrKeyNotFound, id)
		}
		b64 := base64.StdEncoding.EncodeToString(raw)
		memsec.Zeroize(raw)

		// Remove from available slice if still queued there.
		for i, avail := range k.available {
			if avail.KeyID == id {
				k.available = append(k.available[:i], k.available[i+1:]...)
				break
			}
		}

		// Strict One-Time Use: zeroize immediately after Slave SAE extraction.
		sk.Secret.Destroy()
		delete(k.byID, id)
		k.consumedIDs[id] = struct{}{}
		k.totalConsumed.Add(1)
		k.totalZeroized.Add(1)

		out = append(out, DeliveredKey{
			KeyID:     id,
			KeyBase64: b64,
		})
	}
	k.evaluateWatermarkLocked("dec_keys_consumed")
	return out, nil
}

// DrainPool simulates sudden key exhaustion (for resilience & failover testing).
func (k *KME) DrainPool() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	n := len(k.available)
	for _, sk := range k.available {
		sk.Secret.Destroy()
		delete(k.byID, sk.KeyID)
		k.totalZeroized.Add(1)
	}
	k.available = k.available[:0]
	k.evaluateWatermarkLocked("manual_drain_test")
	return n
}

// Status returns the ETSI GS QKD 014 status snapshot plus watermark & telemetry.
func (k *KME) Status() PoolStatus {
	k.mu.Lock()
	count := len(k.available)
	locked := k.lockedSample
	k.mu.Unlock()

	fillPct := float64(count) * 100.0 / float64(k.cfg.CapacityKeys)
	level := k.classifyWatermark(fillPct)

	return PoolStatus{
		SourceKMEID:        k.cfg.KMEID,
		TargetKMEID:        k.cfg.PeerKMEID,
		MasterSAEID:        k.cfg.LocalSAEID,
		SlaveSAEID:         k.cfg.PeerSAEID,
		KeySize:            k.cfg.KeySizeBits,
		StoredKeyCount:     count,
		MaxKeyCount:        k.cfg.CapacityKeys,
		MaxKeyPerRequest:   32,
		MaxKeySize:         4096,
		MinKeySize:         128,
		MaxSAEIDCount:      8,
		FillPercent:        fillPct,
		Watermark:          level,
		LockedMemoryActive: locked,
		TotalProduced:      k.totalProduced.Load(),
		TotalConsumed:      k.totalConsumed.Load(),
		TotalZeroized:      k.totalZeroized.Load(),
		LinkTelemetry:      k.driver.Telemetry(),
	}
}

func (k *KME) classifyWatermark(fillPct float64) WatermarkLevel {
	switch {
	case fillPct <= float64(k.cfg.CritPercent):
		return WatermarkCritical
	case fillPct <= float64(k.cfg.LowPercent):
		return WatermarkLow
	default:
		return WatermarkOptimal
	}
}

func (k *KME) evaluateWatermarkLocked(reason string) {
	fillPct := float64(len(k.available)) * 100.0 / float64(k.cfg.CapacityKeys)
	level := k.classifyWatermark(fillPct)
	if level != k.lastLevel {
		k.lastLevel = level
		if k.onAlert != nil {
			go k.onAlert(k.cfg.KMEID, level, fillPct, reason)
		}
	}
}
