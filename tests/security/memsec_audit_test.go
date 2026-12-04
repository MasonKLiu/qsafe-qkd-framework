package security

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"qsafe/pkg/kms"
	"qsafe/pkg/memsec"
	"qsafe/pkg/mtls"
	"qsafe/pkg/protocol"
	"qsafe/pkg/qkd004"
	"qsafe/pkg/qkd014"
)

// SEC-MEM-01: mlock / VirtualLock Quota Exhaustion Fail-Closed Test.
// Threat ID: T-D1
func TestMemLockQuotaFailClosed(t *testing.T) {
	// Constrain locked memory quota to 64 KB and restore afterwards.
	memsec.SetLockQuotaBytes(64 * 1024)
	defer memsec.SetLockQuotaBytes(0)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var critAlertFired atomic.Bool
	onAlert := func(_ string, level kms.WatermarkLevel, _ float64, reason string) {
		if level == kms.WatermarkCritical && reason == "CRITICAL_MEMLOCK_FAIL_CLOSED" {
			critAlertFired.Store(true)
		}
	}

	link := qkd004.NewSimulatedQKDLink(qkd004.DefaultPhysicsConfig("SEC-MEM-01"))
	ksid, _, err := link.OpenConnect(ctx, "SAE-A", "SAE-B", qkd004.QoS{KeyChunkSizeBytes: 32})
	if err != nil {
		t.Fatal(err)
	}

	// Attempt to initialize a 1 MB KME key pool (32,768 keys * 32 bytes = 1 MB > 64 KB quota).
	cfg := kms.DefaultPoolConfig("KME-STRICT", "KME-PEER", "SAE-A", "SAE-B")
	cfg.CapacityKeys = 32768
	cfg.KeySizeBits = 256
	cfg.StrictMemLock = true

	kme := kms.NewKME(cfg, link, ksid, onAlert)
	err = kme.StartStrict(ctx)
	if !errors.Is(err, memsec.ErrMemLockFailed) {
		t.Fatalf("SEC-MEM-01 FAIL: expected ErrMemLockFailed (Fail-Closed), got: %v", err)
	}
	if !critAlertFired.Load() {
		t.Fatalf("SEC-MEM-01 FAIL: expected Critical alert callback on mlock quota failure")
	}
}

// SEC-MEM-02: Memory Canary & Zeroize Forensics Test.
// Threat ID: T-D1
func TestMemoryCanaryZeroizationAudit(t *testing.T) {
	canary := []byte("QSAFE-CANARY-9F8E7D6C5B4A3210XYZ") // 32 bytes
	working := make([]byte, len(canary))
	copy(working, canary)

	lb, err := memsec.AllocLocked(working)
	if err != nil {
		t.Fatalf("AllocLocked failed unexpectedly: %v", err)
	}
	memsec.Zeroize(working)

	if bytes.Contains(working, canary[:8]) {
		t.Fatalf("SEC-MEM-02 FAIL: transient slice still contains canary bytes after Zeroize")
	}

	copied, ok := lb.BytesCopy()
	if !ok || !bytes.Equal(copied, canary) {
		t.Fatalf("SEC-MEM-02 FAIL: locked buffer did not preserve secret before Destroy")
	}
	memsec.Zeroize(copied)
	lb.Destroy()
	runtime.GC()

	if _, ok := lb.BytesCopy(); ok {
		t.Fatalf("SEC-MEM-02 FAIL: destroyed LockedBuffer still readable")
	}
	for i, b := range copied {
		if b != 0 {
			t.Fatalf("SEC-MEM-02 FAIL: copied[%d] = %d not zeroized", i, b)
		}
	}
}

// SEC-MEM-03: Strict One-Time-Use Key TOCTOU Concurrent Replay Attack (N=1000 goroutines).
// Threat ID: T-A2
func TestOneTimeKeyTOCTOUConcurrentReplay(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	pki, err := mtls.NewEnterprisePKI("SEC-MEM-03-PKI")
	if err != nil {
		t.Fatal(err)
	}
	ips := []net.IP{net.ParseIP("127.0.0.1")}
	aliceCert, _, _, _ := pki.IssueLeafCert("KME-ALICE", []string{"localhost"}, ips, true)
	bobCert, _, _, _ := pki.IssueLeafCert("KME-BOB", []string{"localhost"}, ips, true)
	masterCert, _, _, _ := pki.IssueLeafCert("SAE-MASTER", []string{"localhost"}, ips, false)
	slaveCert, _, _, _ := pki.IssueLeafCert("SAE-SLAVE", []string{"localhost"}, ips, false)

	link := qkd004.NewSimulatedQKDLink(qkd004.DefaultPhysicsConfig("SEC-MEM-03"))
	ksid, _, _ := link.OpenConnect(ctx, "SAE-MASTER", "SAE-SLAVE", qkd004.QoS{KeyChunkSizeBytes: 32})

	aliceKME := kms.NewKME(kms.DefaultPoolConfig("KME-ALICE", "KME-BOB", "SAE-MASTER", "SAE-SLAVE"), link, ksid, nil)
	bobKME := kms.NewKME(kms.DefaultPoolConfig("KME-BOB", "KME-ALICE", "SAE-SLAVE", "SAE-MASTER"), link, ksid, nil)
	aliceKME.Start(ctx)
	bobKME.Start(ctx)
	defer aliceKME.Stop()
	defer bobKME.Stop()

	aliceLn, err := tls.Listen("tcp", "127.0.0.1:0", protocol.HybridTLSServerConfig(aliceCert, pki.CAPool, true))
	if err != nil {
		t.Fatal(err)
	}
	defer aliceLn.Close()
	go func() { _ = http.Serve(aliceLn, qkd014.NewServer(aliceKME, nil)) }()

	bobLn, err := tls.Listen("tcp", "127.0.0.1:0", protocol.HybridTLSServerConfig(bobCert, pki.CAPool, true))
	if err != nil {
		t.Fatal(err)
	}
	defer bobLn.Close()
	bobHandler := qkd014.NewServer(bobKME, nil)
	go func() { _ = http.Serve(bobLn, bobHandler) }()

	masterClient := qkd014.NewClient("https://"+aliceLn.Addr().String(), protocol.HybridTLSClientConfig(&masterCert, pki.CAPool, "localhost"))
	encKeys, err := masterClient.GetEncKeys(ctx, "SAE-SLAVE", 1, 256)
	if err != nil || len(encKeys) != 1 {
		t.Fatalf("enc_keys failed: %v", err)
	}
	targetKeyID := encKeys[0].KeyID

	// Pre-warm Bob's pool so the target key_ID is guaranteed present before the race barrier.
	time.Sleep(100 * time.Millisecond)

	// Launch N=1000 concurrent goroutines attacking /dec_keys with the exact same key_ID.
	const attackers = 1000
	var (
		okCount   atomic.Int64
		goneCount atomic.Int64
		otherCnt  atomic.Int64
		wg        sync.WaitGroup
	)
	startBarrier := make(chan struct{})
	payload, _ := json.Marshal(qkd014.DecKeysRequest{
		KeyIDs: []qkd014.KeyIDItem{{KeyID: targetKeyID}},
	})

	// Use in-process HTTP handler dispatch via httptest-style ResponseRecorder to avoid
	// Windows ephemeral port exhaustion while executing the exact real HTTP handler & KME lock path.
	for i := 0; i < attackers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-startBarrier
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/keys/SAE-MASTER/dec_keys", bytes.NewReader(payload))
			req.Header.Set("Content-Type", "application/json")
			rec := newStatusRecorder()
			bobHandler.ServeHTTP(rec, req)
			switch rec.code {
			case http.StatusOK:
				okCount.Add(1)
			case http.StatusGone:
				goneCount.Add(1)
			default:
				otherCnt.Add(1)
			}
		}()
	}

	// Release all 1,000 concurrent replay attackers simultaneously!
	close(startBarrier)
	wg.Wait()

	// Also verify over real mTLS network socket that a subsequent replay returns 410 Gone.
	slaveClient := qkd014.NewClient("https://"+bobLn.Addr().String(), protocol.HybridTLSClientConfig(&slaveCert, pki.CAPool, "localhost"))
	if _, err := slaveClient.GetDecKeys(ctx, "SAE-MASTER", []string{targetKeyID}); err == nil {
		t.Fatalf("SEC-MEM-03 FAIL: post-attack mTLS replay succeeded")
	}

	if okCount.Load() != 1 || goneCount.Load() != attackers-1 || otherCnt.Load() != 0 {
		t.Fatalf("SEC-MEM-03 FAIL: expected 1x 200 OK and %dx 410 Gone, got 200=%d 410=%d other=%d",
			attackers-1, okCount.Load(), goneCount.Load(), otherCnt.Load())
	}
}

type statusRecorder struct {
	header http.Header
	code   int
	body   bytes.Buffer
}

func newStatusRecorder() *statusRecorder {
	return &statusRecorder{header: make(http.Header), code: http.StatusOK}
}

func (r *statusRecorder) Header() http.Header         { return r.header }
func (r *statusRecorder) WriteHeader(code int)        { r.code = code }
func (r *statusRecorder) Write(b []byte) (int, error) { return r.body.Write(b) }
