package security

import (
	"bytes"
	"context"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"qsafe/pkg/kms"
	"qsafe/pkg/qkd004"
	"qsafe/pkg/qkd014"
)

// SEC-KMS-01: Single Compromised SAE Pool Exhaustion Attack (Multi-Tenant DoS).
// Threat ID: T-A1
func TestMultiTenantKeyPoolDoSProtection(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	link := qkd004.NewSimulatedQKDLink(qkd004.DefaultPhysicsConfig("SEC-KMS-01"))
	ksid, _, _ := link.OpenConnect(ctx, "SAE-CORE-BANK", "SAE-PEER", qkd004.QoS{KeyChunkSizeBytes: 32})

	cfg := kms.DefaultPoolConfig("KME-TPE", "KME-TYN", "SAE-CORE-BANK", "SAE-PEER")
	cfg.CapacityKeys = 100
	cfg.LowPercent = 30
	cfg.CritPercent = 10
	cfg.FillInterval = 10 * time.Second // Freeze refill during burst DoS test
	cfg.PrioritySAEs = []string{"SAE-CORE-BANK"}

	kme := kms.NewKME(cfg, link, ksid, nil)
	kme.Start(ctx) // Pre-fills 50 keys (50% of 100)
	defer kme.Stop()

	srv := qkd014.NewServer(kme, nil)

	// Malicious low-priority SAE floods /enc_keys requesting 5 keys at a time.
	var (
		malicious429 atomic.Int64
		bank200      atomic.Int64
		bankFail     atomic.Int64
		wg           sync.WaitGroup
	)
	reqBody := []byte(`{"number":5,"size":256}`)

	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/keys/SAE-PEER/enc_keys", bytes.NewReader(reqBody))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Caller-SAE-ID", "SAE-MALICIOUS")
			rec := newStatusRecorder()
			srv.ServeHTTP(rec, req)
			if rec.code == http.StatusTooManyRequests {
				malicious429.Add(1)
			}
		}()
	}
	wg.Wait()

	if malicious429.Load() == 0 {
		t.Fatalf("SEC-KMS-01 FAIL: expected SAE-MALICIOUS to be rate-limited with HTTP 429 below W_low")
	}

	// Verify high-priority SAE-CORE-BANK still gets keys reliably from reserved pool.
	bankBody := []byte(`{"number":1,"size":256}`)
	for i := 0; i < 10; i++ {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/keys/SAE-PEER/enc_keys", bytes.NewReader(bankBody))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Caller-SAE-ID", "SAE-CORE-BANK")
		rec := newStatusRecorder()
		srv.ServeHTTP(rec, req)
		if rec.code == http.StatusOK {
			bank200.Add(1)
		} else {
			bankFail.Add(1)
		}
	}

	if bank200.Load() != 10 || bankFail.Load() != 0 {
		t.Fatalf("SEC-KMS-01 FAIL: priority SAE-CORE-BANK suffered DoS (ok=%d fail=%d)", bank200.Load(), bankFail.Load())
	}
}

// SEC-KMS-02: Watermark Boundary Flapping & Hysteresis Stress Test.
func TestWatermarkBoundaryFlappingHysteresis(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	simNow := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	link := qkd004.NewSimulatedQKDLink(qkd004.DefaultPhysicsConfig("SEC-KMS-02"))
	ksid, _, _ := link.OpenConnect(ctx, "SAE-A", "SAE-B", qkd004.QoS{KeyChunkSizeBytes: 32})

	cfg := kms.DefaultPoolConfig("KME-FLAP", "KME-PEER", "SAE-A", "SAE-B")
	cfg.CritPercent = 10
	cfg.RecoveryPercent = 20
	cfg.RecoveryCooldown = 2 * time.Second
	cfg.Now = func() time.Time { return simNow }

	kme := kms.NewKME(cfg, link, ksid, nil)

	// Oscillate between 9.5% and 10.5% every 100ms for 10 seconds (100 ticks).
	for i := 0; i < 100; i++ {
		simNow = simNow.Add(100 * time.Millisecond)
		if i%2 == 0 {
			kme.EvaluateFillLevel(9.5, "flap_down")
		} else {
			kme.EvaluateFillLevel(10.5, "flap_up")
		}
	}

	if transitions := kme.TransitionCount(); transitions > 2 {
		t.Fatalf("SEC-KMS-02 FAIL: state machine flapped %d times across 9.5%%/10.5%% boundary (limit <= 2)", transitions)
	}

	// Confirm recovery works cleanly once pool exceeds RecoveryPercent (20%) AND cooldown passes.
	simNow = simNow.Add(3 * time.Second)
	level := kme.EvaluateFillLevel(35.0, "sustained_recovery")
	if level != kms.WatermarkOptimal {
		t.Fatalf("SEC-KMS-02 FAIL: expected recovery to OPTIMAL at 35%% after cooldown, got %s", level)
	}
}
