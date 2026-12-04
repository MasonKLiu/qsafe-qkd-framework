package tests

import (
	"bytes"
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"qsafe/pkg/cryptoagility"
	"qsafe/pkg/kms"
	"qsafe/pkg/memsec"
	"qsafe/pkg/mtls"
	"qsafe/pkg/protocol"
	"qsafe/pkg/qkd004"
	"qsafe/pkg/qkd014"
	"qsafe/pkg/sdn"
	qsafesdk "qsafe/sdk/go"
)

func TestMemsecLockedBufferAndZeroize(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	lb := memsec.NewLockedBuffer(secret)
	memsec.Zeroize(secret)
	for i, b := range secret {
		if b != 0 {
			t.Fatalf("expected secret[%d] to be zeroized, got %d", i, b)
		}
	}

	cp, ok := lb.BytesCopy()
	if !ok || len(cp) != 32 {
		t.Fatalf("expected 32-byte locked buffer copy")
	}
	memsec.Zeroize(cp)

	lb.Destroy()
	if _, ok := lb.BytesCopy(); ok {
		t.Fatalf("expected destroyed LockedBuffer to reject BytesCopy")
	}
}

func TestEndToEndQuantumSafeArchitecture(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// 1. Enterprise PKI
	pki, err := mtls.NewEnterprisePKI("Test-QSafe")
	if err != nil {
		t.Fatalf("PKI init: %v", err)
	}
	ips := []net.IP{net.ParseIP("127.0.0.1")}
	aliceCert, _, _, err := pki.IssueLeafCert("KME-ALICE", []string{"localhost"}, ips, true)
	if err != nil {
		t.Fatal(err)
	}
	bobCert, _, _, err := pki.IssueLeafCert("KME-BOB", []string{"localhost"}, ips, true)
	if err != nil {
		t.Fatal(err)
	}
	masterSAECert, _, _, err := pki.IssueLeafCert("SAE-MASTER", []string{"localhost"}, ips, false)
	if err != nil {
		t.Fatal(err)
	}
	slaveSAECert, _, _, err := pki.IssueLeafCert("SAE-SLAVE", []string{"localhost"}, ips, true)
	if err != nil {
		t.Fatal(err)
	}

	// 2. Crypto-Agility Engine
	agility, err := cryptoagility.NewEngine("../configs/crypto_policy.json")
	if err != nil {
		t.Fatalf("agility init: %v", err)
	}

	// 3. Layer 1 QKD 004 Link + Layer 2 Synchronized Alice/Bob KMEs
	link := qkd004.NewSimulatedQKDLink(qkd004.DefaultPhysicsConfig("LINK-TEST"))
	ksid, _, err := link.OpenConnect(ctx, "SAE-MASTER", "SAE-SLAVE", qkd004.QoS{KeyChunkSizeBytes: 32})
	if err != nil {
		t.Fatal(err)
	}
	aliceKME := kms.NewKME(kms.DefaultPoolConfig("KME-ALICE", "KME-BOB", "SAE-MASTER", "SAE-SLAVE"), link, ksid, nil)
	bobKME := kms.NewKME(kms.DefaultPoolConfig("KME-BOB", "KME-ALICE", "SAE-SLAVE", "SAE-MASTER"), link, ksid, nil)
	aliceKME.Start(ctx)
	bobKME.Start(ctx)
	defer aliceKME.Stop()
	defer bobKME.Stop()

	// 4. Layer 4 ETSI GS QKD 014 mTLS Servers (Hybrid TLS 1.3 X25519MLKEM768)
	aliceLn, err := tls.Listen("tcp", "127.0.0.1:0", protocol.HybridTLSServerConfig(aliceCert, pki.CAPool, true))
	if err != nil {
		t.Fatal(err)
	}
	defer aliceLn.Close()
	go func() { _ = http.Serve(aliceLn, qkd014.NewServer(aliceKME, agility)) }()

	bobLn, err := tls.Listen("tcp", "127.0.0.1:0", protocol.HybridTLSServerConfig(bobCert, pki.CAPool, true))
	if err != nil {
		t.Fatal(err)
	}
	defer bobLn.Close()
	go func() { _ = http.Serve(bobLn, qkd014.NewServer(bobKME, agility)) }()

	masterClient := qkd014.NewClient("https://"+aliceLn.Addr().String(), protocol.HybridTLSClientConfig(&masterSAECert, pki.CAPool, "localhost"))
	slaveClient := qkd014.NewClient("https://"+bobLn.Addr().String(), protocol.HybridTLSClientConfig(&slaveSAECert, pki.CAPool, "localhost"))

	// Verify ETSI 014 Peer Synchronization + Strict One-Time-Use
	encKeys, err := masterClient.GetEncKeys(ctx, "SAE-SLAVE", 1, 256)
	if err != nil || len(encKeys) != 1 {
		t.Fatalf("enc_keys failed: %v", err)
	}
	decKeys, err := slaveClient.GetDecKeys(ctx, "SAE-MASTER", []string{encKeys[0].KeyID})
	if err != nil || len(decKeys) != 1 {
		t.Fatalf("dec_keys failed: %v", err)
	}
	if encKeys[0].KeyBase64 != decKeys[0].KeyBase64 {
		t.Fatalf("Alice and Bob QKD keys do not match!")
	}
	// Replay must fail (Strict One-Time-Use Zeroization)
	if _, err := slaveClient.GetDecKeys(ctx, "SAE-MASTER", []string{encKeys[0].KeyID}); err == nil {
		t.Fatalf("expected one-time-use violation on replayed key_ID")
	}

	// 5. Verify Go SDK QuantumSafeDialer (Hybrid TLS 1.3 X25519MLKEM768 + QKD PSK)
	appLn, err := tls.Listen("tcp", "127.0.0.1:0", protocol.HybridTLSServerConfig(slaveSAECert, pki.CAPool, true))
	if err != nil {
		t.Fatal(err)
	}
	defer appLn.Close()
	go func() {
		_ = http.Serve(appLn, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("quantum-safe-ok"))
		}))
	}()

	dialer := qsafesdk.NewQuantumSafeDialer(masterClient, "SAE-SLAVE", agility, protocol.HybridTLSClientConfig(&masterSAECert, pki.CAPool, "localhost"))
	req, _ := http.NewRequest(http.MethodGet, "https://"+appLn.Addr().String()+"/health", nil)
	ch, err := dialer.DoQuantumSafe(ctx, req)
	if err != nil {
		t.Fatalf("DoQuantumSafe failed: %v", err)
	}
	ch.Response.Body.Close()
	if !ch.QKDIncluded || !strings.Contains(ch.TLSCurve, "MLKEM") || len(ch.SessionKey) != 32 {
		t.Fatalf("unexpected channel result: curve=%s qkd=%t keyLen=%d", ch.TLSCurve, ch.QKDIncluded, len(ch.SessionKey))
	}
	memsec.Zeroize(ch.SessionKey)

	// 6. Verify Go SDK QuantumKeyProvider (AES-256-GCM TDE + ML-KEM + QKD)
	tde, err := qsafesdk.NewQuantumKeyProvider(agility, masterClient, "SAE-SLAVE")
	if err != nil {
		t.Fatal(err)
	}
	defer tde.Close()
	plaintext := []byte("Top-Secret Quantum-Safe Financial Transaction")
	aad := []byte("tenant=bank-01")
	env, err := tde.EncryptEnvelope(ctx, plaintext, aad)
	if err != nil {
		t.Fatalf("EncryptEnvelope failed: %v", err)
	}
	recovered, err := tde.DecryptEnvelope(ctx, env, aad, slaveClient, "SAE-MASTER")
	if err != nil {
		t.Fatalf("DecryptEnvelope failed: %v", err)
	}
	if !bytes.Equal(plaintext, recovered) {
		t.Fatalf("TDE decrypted plaintext mismatch")
	}

	// 7. Verify Automatic DEGRADED_QKD Failover on Fiber Cut + Pool Exhaustion
	link.InjectFiberCut(true)
	aliceKME.DrainPool()
	req2, _ := http.NewRequest(http.MethodGet, "https://"+appLn.Addr().String()+"/health", nil)
	ch2, err := dialer.DoQuantumSafe(ctx, req2)
	if err != nil {
		t.Fatalf("expected seamless DEGRADED_QKD failover, got error: %v", err)
	}
	ch2.Response.Body.Close()
	if ch2.QKDIncluded || ch2.AgilityState != cryptoagility.StateDegradedQKD {
		t.Fatalf("expected DEGRADED_QKD state without QKD, got state=%s qkd=%t", ch2.AgilityState, ch2.QKDIncluded)
	}
	memsec.Zeroize(ch2.SessionKey)

	// 8. Verify CRYPTO_EMERGENCY Hot-Swap (ML-KEM-768 -> HQC-256-FALLBACK)
	if err := agility.TriggerCryptoEmergency("HQC-256-FALLBACK", "test_emergency"); err != nil {
		t.Fatal(err)
	}
	hs, err := agility.NegotiateHybridSession(nil, "", "emergency-test")
	if err != nil {
		t.Fatal(err)
	}
	if hs.State != cryptoagility.StateCryptoEmergency || hs.KEMUsed != "HQC-256-FALLBACK" {
		t.Fatalf("expected CRYPTO_EMERGENCY with HQC-256-FALLBACK, got %s / %s", hs.State, hs.KEMUsed)
	}
}

func TestIKEv2RFC8784PPKAndRFC9370(t *testing.T) {
	kem := cryptoagility.MLKEM1024Provider{}
	ek, dk, err := kem.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	pqcSS, ct, err := kem.Encapsulate(ek)
	if err != nil {
		t.Fatal(err)
	}
	pqcSS2, err := kem.Decapsulate(dk, ct)
	if err != nil || !bytes.Equal(pqcSS, pqcSS2) {
		t.Fatalf("ML-KEM-1024 decapsulation mismatch")
	}
	cSS, _, err := cryptoagility.PerformClassicECDH("P-384")
	if err != nil {
		t.Fatal(err)
	}
	qkdPPK := bytes.Repeat([]byte{0xA5}, 32)
	sa, err := protocol.DeriveIKEv2PPKKeys(qkdPPK, "qkd-ppk-uuid-001", pqcSS, cSS, "SHA-384")
	if err != nil {
		t.Fatal(err)
	}
	if len(sa.SKei) != 32 || len(sa.SKer) != 32 || sa.Mode != "RFC8784_QKD_PPK+RFC9370_MLKEM_CLASSIC" {
		t.Fatalf("unexpected IKEv2 SA result: mode=%s", sa.Mode)
	}
	sa.Zeroize()
}

func TestSDNControllerRoutingAndFailover(t *testing.T) {
	ctrl := sdn.NewDefaultBackboneTopology()

	// Normal route from Taipei to Kaohsiung
	res, err := ctrl.ExecuteTrustedRelayKeyExchange("KME-TPE", "KME-KHH", 32)
	if err != nil {
		t.Fatalf("Trusted relay failed: %v", err)
	}
	if !res.EndToEndVerified || res.Route.MaxFlowKeys <= 0 {
		t.Fatalf("expected verified OTP relay and positive max-flow")
	}

	// Simulate fiber cut on L-TPE-HSZ and verify dynamic rerouting via KME-TYN
	if err := ctrl.UpdateLinkTelemetry("L-TPE-HSZ", 0.0, 0.0, 0, true); err != nil {
		t.Fatal(err)
	}
	routeAfterCut, err := ctrl.ComputeOptimalRelayPath("KME-TPE", "KME-KHH", 1)
	if err != nil {
		t.Fatalf("expected alternate relay path after single fiber cut: %v", err)
	}
	for _, lid := range routeAfterCut.LinkIDs {
		if lid == "L-TPE-HSZ" {
			t.Fatalf("router used severed link L-TPE-HSZ!")
		}
	}
}

func TestVendorHardwareDriverAdapter(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Spin up an ETSI GS QKD 014 mTLS server acting as a physical vendor appliance (e.g., IDQ Cerberis)
	pki, err := mtls.NewEnterprisePKI("Vendor-HW-Test")
	if err != nil {
		t.Fatal(err)
	}
	ips := []net.IP{net.ParseIP("127.0.0.1")}
	hwCert, _, _, _ := pki.IssueLeafCert("IDQ-CERBERIS-01", []string{"localhost"}, ips, true)
	kmeClientCert, _, _, _ := pki.IssueLeafCert("KME-UPSTREAM", []string{"localhost"}, ips, false)

	simLink := qkd004.NewSimulatedQKDLink(qkd004.DefaultPhysicsConfig("HW-OPTICAL"))
	simKSID, _, _ := simLink.OpenConnect(ctx, "KME-UPSTREAM", "SAE-PEER", qkd004.QoS{KeyChunkSizeBytes: 32})
	hwKME := kms.NewKME(kms.DefaultPoolConfig("IDQ-HW", "PEER-HW", "KME-UPSTREAM", "SAE-PEER"), simLink, simKSID, nil)
	hwKME.Start(ctx)
	defer hwKME.Stop()

	ln, err := tls.Listen("tcp", "127.0.0.1:0", protocol.HybridTLSServerConfig(hwCert, pki.CAPool, true))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() { _ = http.Serve(ln, qkd014.NewServer(hwKME, nil)) }()

	drv, err := qkd004.NewVendorHardwareDriver(qkd004.VendorHardwareConfig{
		VendorName:      "IDQuantique-Cerberis",
		LinkID:          "L-HW-01",
		EndpointURL:     "https://" + ln.Addr().String(),
		TargetPeerSAEID: "SAE-PEER",
		TLSConfig:       protocol.HybridTLSClientConfig(&kmeClientCert, pki.CAPool, "localhost"),
		DistanceKm:      25.0,
	})
	if err != nil {
		t.Fatalf("NewVendorHardwareDriver failed: %v", err)
	}
	ksid, _, err := drv.OpenConnect(ctx, "KME-UPSTREAM", "SAE-PEER", qkd004.QoS{KeyChunkSizeBytes: 32})
	if err != nil {
		t.Fatalf("OpenConnect to hardware appliance failed: %v", err)
	}
	chunk, err := drv.GetKey(ctx, ksid, 0)
	if err != nil || len(chunk.Material) != 32 || chunk.KeyID == "" {
		t.Fatalf("GetKey from hardware appliance failed: err=%v len=%d", err, len(chunk.Material))
	}
	memsec.Zeroize(chunk.Material)
	_ = drv.Close(ctx, ksid)
}
