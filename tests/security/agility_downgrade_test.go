package security

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"qsafe/pkg/cryptoagility"
	"qsafe/pkg/kms"
	"qsafe/pkg/memsec"
	"qsafe/pkg/mtls"
	"qsafe/pkg/protocol"
	"qsafe/pkg/qkd004"
	"qsafe/pkg/qkd014"
	qsafesdk "qsafe/sdk/go"
)

// SEC-AGI-01: Active Downgrade & QBER Spoofing Attack (> 11% BB84 Shor-Preskill bound).
// Threat ID: T-B2
func TestActiveDowngradeAndQBERSpoofing(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	agility, err := cryptoagility.NewEngine("")
	if err != nil {
		t.Fatal(err)
	}
	agility.SetMaxDegradedDuration(120 * time.Millisecond)

	link := qkd004.NewSimulatedQKDLink(qkd004.DefaultPhysicsConfig("SEC-AGI-01"))
	ksid, _, err := link.OpenConnect(ctx, "SAE-A", "SAE-B", qkd004.QoS{KeyChunkSizeBytes: 32})
	if err != nil {
		t.Fatal(err)
	}

	// Stage 1: QBER 8.0% (0.018 base + 0.062) -> still below 11%, key generation succeeds.
	link.InjectQBERNoise(0.062)
	if _, err := link.GetKey(ctx, ksid, 1); err != nil {
		t.Fatalf("expected QBER 8.0%% to still produce keys, got: %v", err)
	}

	// Stage 2: QBER 10.9% (0.018 base + 0.091) -> edge of BB84 bound.
	link.InjectQBERNoise(0.091)
	if _, err := link.GetKey(ctx, ksid, 2); err != nil {
		t.Fatalf("expected QBER 10.9%% to still produce keys, got: %v", err)
	}

	// Stage 3: QBER 11.1% (0.018 base + 0.093) -> MUST abort raw key batch immediately!
	link.InjectQBERNoise(0.093)
	if _, err := link.GetKey(ctx, ksid, 3); !errors.Is(err, qkd004.ErrQBERExceeded) {
		t.Fatalf("SEC-AGI-01 FAIL: expected ErrQBERExceeded at 11.1%% QBER, got: %v", err)
	}

	// Transition agility engine to DEGRADED_QKD and confirm zero-downtime handshake continues.
	agility.UpdateQKDHealth(false, "qber_exceeded_11_percent")
	hs, err := agility.NegotiateHybridSession(nil, "", "zero-downtime-check")
	if err != nil {
		t.Fatalf("SEC-AGI-01 FAIL: degraded handshake failed: %v", err)
	}
	if hs.State != cryptoagility.StateDegradedQKD || hs.QKDIncluded {
		t.Fatalf("SEC-AGI-01 FAIL: expected DEGRADED_QKD without QKD, got state=%s qkd=%t", hs.State, hs.QKDIncluded)
	}

	// Wait past T_max_degraded and confirm SLA breach alert triggers.
	time.Sleep(150 * time.Millisecond)
	if !agility.IsDegradedSLAExceeded() {
		t.Fatalf("SEC-AGI-01 FAIL: expected prolonged degradation SLA alert to trigger")
	}
	if len(agility.Events()) == 0 {
		t.Fatalf("SEC-AGI-01 FAIL: expected immutable audit trail event for degradation")
	}
}

// SEC-AGI-02: Hot-Reload In-Flight Handshake & Split-Brain Resilience Test.
func TestHotReloadInFlightSplitBrain(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	pki, _ := mtls.NewEnterprisePKI("SEC-AGI-02")
	ips := []net.IP{net.ParseIP("127.0.0.1")}
	kmeCert, _, _, _ := pki.IssueLeafCert("KME-ALICE", []string{"localhost"}, ips, true)
	appCert, _, _, _ := pki.IssueLeafCert("SAE-BOB-APP", []string{"localhost"}, ips, true)
	cliCert, _, _, _ := pki.IssueLeafCert("SAE-ALICE-APP", []string{"localhost"}, ips, false)

	link := qkd004.NewSimulatedQKDLink(qkd004.DefaultPhysicsConfig("SEC-AGI-02"))
	ksid, _, _ := link.OpenConnect(ctx, "SAE-ALICE-APP", "SAE-BOB-APP", qkd004.QoS{KeyChunkSizeBytes: 32})
	kme := kms.NewKME(kms.DefaultPoolConfig("KME-ALICE", "KME-BOB", "SAE-ALICE-APP", "SAE-BOB-APP"), link, ksid, nil)
	kme.Start(ctx)
	defer kme.Stop()

	aliceAgility, _ := cryptoagility.NewEngine("")
	bobAgility, _ := cryptoagility.NewEngine("")

	kmeLn, _ := tls.Listen("tcp", "127.0.0.1:0", protocol.HybridTLSServerConfig(kmeCert, pki.CAPool, true))
	defer kmeLn.Close()
	go func() { _ = http.Serve(kmeLn, qkd014.NewServer(kme, aliceAgility)) }()

	appLn, _ := tls.Listen("tcp", "127.0.0.1:0", protocol.HybridTLSServerConfig(appCert, pki.CAPool, true))
	defer appLn.Close()
	go func() {
		_ = http.Serve(appLn, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		}))
	}()

	kmeClient := qkd014.NewClient("https://"+kmeLn.Addr().String(), protocol.HybridTLSClientConfig(&cliCert, pki.CAPool, "localhost"))
	dialer := qsafesdk.NewQuantumSafeDialer(kmeClient, "SAE-BOB-APP", aliceAgility, protocol.HybridTLSClientConfig(&cliCert, pki.CAPool, "localhost"))

	var (
		successCount atomic.Int64
		stopTraffic  = make(chan struct{})
		wg           sync.WaitGroup
	)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stopTraffic:
					return
				default:
					req, _ := http.NewRequest(http.MethodGet, "https://"+appLn.Addr().String()+"/ping", nil)
					ch, err := dialer.DoQuantumSafe(ctx, req)
					if err == nil {
						ch.Response.Body.Close()
						memsec.Zeroize(ch.SessionKey)
						successCount.Add(1)
					}
					time.Sleep(5 * time.Millisecond)
				}
			}
		}()
	}

	// Trigger split-brain: hot-swap Alice first, wait 500ms, then sync Bob.
	time.Sleep(100 * time.Millisecond)
	if err := aliceAgility.TriggerCryptoEmergency("HQC-256-FALLBACK", "split_brain_alice_first"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	if err := bobAgility.TriggerCryptoEmergency("HQC-256-FALLBACK", "split_brain_bob_synced"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(250 * time.Millisecond)
	close(stopTraffic)
	wg.Wait()

	if successCount.Load() < 20 {
		t.Fatalf("SEC-AGI-02 FAIL: expected continuous handshakes across hot-reload, got only %d", successCount.Load())
	}
	if aliceAgility.State() != cryptoagility.StateCryptoEmergency || bobAgility.State() != cryptoagility.StateCryptoEmergency {
		t.Fatalf("SEC-AGI-02 FAIL: Alice and Bob failed to converge on CRYPTO_EMERGENCY")
	}
}

// SEC-AGI-03: Policy File Tampering & Non-Compliant Downgrade Rejection Test.
// Threat ID: T-B1
func TestPolicyTamperingAndWeakAlgorithmRejection(t *testing.T) {
	tmpDir := t.TempDir()
	policyPath := filepath.Join(tmpDir, "crypto_policy.json")

	validJSON := `{
		"version": "1.0-valid",
		"mode_override": "AUTO",
		"active_kem": "ML-KEM-768",
		"backup_kem": "HQC-256-FALLBACK",
		"active_classic_kex": "X25519",
		"kdf_hash": "SHA3-256",
		"symmetric_cipher": "AES-256-GCM",
		"qber_abort_threshold": 0.11
	}`
	if err := os.WriteFile(policyPath, []byte(validJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	engine, err := cryptoagility.NewEngine(policyPath)
	if err != nil {
		t.Fatalf("initial valid policy load failed: %v", err)
	}

	maliciousPayloads := []struct {
		name string
		body string
	}{
		{"weak_rsa_1024", `{"active_kem":"RSA-1024","active_classic_kex":"X25519","kdf_hash":"SHA3-256","symmetric_cipher":"AES-256-GCM","qber_abort_threshold":0.11}`},
		{"weak_sha1", `{"active_kem":"ML-KEM-768","active_classic_kex":"X25519","kdf_hash":"SHA1","symmetric_cipher":"AES-256-GCM","qber_abort_threshold":0.11}`},
		{"empty_pqc_kem", `{"active_kem":"","active_classic_kex":"X25519","kdf_hash":"SHA3-256","symmetric_cipher":"AES-256-GCM","qber_abort_threshold":0.11}`},
		{"qber_bypass_25pct", `{"active_kem":"ML-KEM-768","active_classic_kex":"X25519","kdf_hash":"SHA3-256","symmetric_cipher":"AES-256-GCM","qber_abort_threshold":0.25}`},
		{"corrupted_json", `{"active_kem": "ML-KEM-768", broken_json`},
	}

	for _, tc := range maliciousPayloads {
		if err := os.WriteFile(policyPath, []byte(tc.body), 0o600); err != nil {
			t.Fatal(err)
		}
		err := engine.ReloadPolicyFromFile()
		if !errors.Is(err, cryptoagility.ErrInvalidPolicy) {
			t.Fatalf("SEC-AGI-03 FAIL [%s]: expected ErrInvalidPolicy, got: %v", tc.name, err)
		}
		// Last-Known-Good policy MUST remain intact.
		if got := engine.Policy().ActiveKEM; got != "ML-KEM-768" {
			t.Fatalf("SEC-AGI-03 FAIL [%s]: Last-Known-Good policy corrupted, active_kem=%s", tc.name, got)
		}
	}

	if engine.TamperAlerts() != len(maliciousPayloads) {
		t.Fatalf("SEC-AGI-03 FAIL: expected %d tamper alerts, got %d", len(maliciousPayloads), engine.TamperAlerts())
	}
}
