package security

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"testing"
	"time"

	"qsafe/pkg/kms"
	"qsafe/pkg/mtls"
	"qsafe/pkg/protocol"
	"qsafe/pkg/qkd004"
	"qsafe/pkg/qkd014"
)

// SEC-TLS-01: Air-Gapped Immediate mTLS Certificate Revocation (including Session Resumption).
// Threat ID: T-A3
func TestAirGappedMTLSRevocation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pki, err := mtls.NewEnterprisePKI("SEC-TLS-01-AIRGAP")
	if err != nil {
		t.Fatal(err)
	}
	ips := []net.IP{net.ParseIP("127.0.0.1")}
	kmeCert, _, _, _ := pki.IssueLeafCert("KME-AIRGAP", []string{"localhost"}, ips, true)
	saeCert, _, _, _ := pki.IssueLeafCert("SAE-COMPROMISED", []string{"localhost"}, ips, false)

	saeX509, err := x509.ParseCertificate(saeCert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}

	crl := mtls.NewRevocationList()

	link := qkd004.NewSimulatedQKDLink(qkd004.DefaultPhysicsConfig("SEC-TLS-01"))
	ksid, _, _ := link.OpenConnect(ctx, "SAE-COMPROMISED", "SAE-PEER", qkd004.QoS{KeyChunkSizeBytes: 32})
	kme := kms.NewKME(kms.DefaultPoolConfig("KME-AIRGAP", "KME-PEER", "SAE-COMPROMISED", "SAE-PEER"), link, ksid, nil)
	kme.Start(ctx)
	defer kme.Stop()

	srv := qkd014.NewServer(kme, nil)
	srv.SetCRL(crl)

	ln, err := tls.Listen("tcp", "127.0.0.1:0", protocol.HybridTLSServerConfigWithCRL(kmeCert, pki.CAPool, crl))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() { _ = http.Serve(ln, srv) }()

	// Configure client with ClientSessionCache to explicitly test TLS 1.3 Session Resumption bypass.
	clientTLS := protocol.HybridTLSClientConfig(&saeCert, pki.CAPool, "localhost")
	clientTLS.ClientSessionCache = tls.NewLRUClientSessionCache(16)

	client1 := qkd014.NewClient("https://"+ln.Addr().String(), clientTLS)

	// Step 1: Valid certificate succeeds before revocation.
	if _, err := client1.Status(ctx, "SAE-PEER"); err != nil {
		t.Fatalf("expected valid SAE cert to succeed before revocation, got: %v", err)
	}

	// Step 2: Immediately revoke SAE-COMPROMISED on the local air-gapped CRL.
	crl.RevokeCert(saeX509)

	// Step 3: Force a fresh connection (attempting Session Resumption via cached session) -> MUST be rejected!
	client2 := qkd014.NewClient("https://"+ln.Addr().String(), clientTLS)
	if _, err := client2.GetEncKeys(ctx, "SAE-PEER", 1, 256); err == nil {
		t.Fatalf("SEC-TLS-01 FAIL: revoked mTLS certificate was allowed to fetch /enc_keys!")
	}
}

// SEC-TLS-02: Distributed Clock Skew Tolerance & Rejection Test.
func TestDistributedClockSkewTolerance(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	link := qkd004.NewSimulatedQKDLink(qkd004.DefaultPhysicsConfig("SEC-TLS-02"))
	ksid, _, _ := link.OpenConnect(ctx, "SAE-A", "SAE-B", qkd004.QoS{KeyChunkSizeBytes: 32})

	aliceKME := kms.NewKME(kms.DefaultPoolConfig("KME-ALICE", "KME-BOB", "SAE-A", "SAE-B"), link, ksid, nil)
	bobCfg := kms.DefaultPoolConfig("KME-BOB", "KME-ALICE", "SAE-B", "SAE-A")
	bobCfg.MaxClockSkew = 30 * time.Second
	bobCfg.KeyTTL = 10 * time.Minute
	bobKME := kms.NewKME(bobCfg, link, ksid, nil)

	aliceKME.Start(ctx)
	bobKME.Start(ctx)
	defer aliceKME.Stop()
	defer bobKME.Stop()

	// Helper to fetch a fresh key from Alice and try dec_keys on Bob with a given clock offset.
	tryWithSkew := func(offset time.Duration) error {
		keys, err := aliceKME.GetEncKeys(1, 256)
		if err != nil {
			t.Fatalf("alice enc_keys failed: %v", err)
		}
		bobKME.SetClock(func() time.Time { return time.Now().Add(offset) })
		_, err = bobKME.GetDecKeys(ctx, []string{keys[0].KeyID})
		return err
	}

	// Case 1: +5s skew (within ±30s tolerance) -> MUST succeed.
	if err := tryWithSkew(5 * time.Second); err != nil {
		t.Fatalf("SEC-TLS-02 FAIL: expected +5s skew to succeed, got: %v", err)
	}

	// Case 2: -60s skew (Bob clock 60s behind Alice -> key timestamp ahead of Bob by >30s) -> MUST reject ErrClockSkew.
	if err := tryWithSkew(-60 * time.Second); !errors.Is(err, kms.ErrClockSkew) {
		t.Fatalf("SEC-TLS-02 FAIL: expected ErrClockSkew for -60s skew, got: %v", err)
	}

	// Case 3: +12m skew (Bob clock 12m ahead -> exceeds KeyTTL + MaxClockSkew) -> MUST reject & zeroize!
	if err := tryWithSkew(12 * time.Minute); !errors.Is(err, kms.ErrClockSkew) {
		t.Fatalf("SEC-TLS-02 FAIL: expected ErrClockSkew for +12m expired skew, got: %v", err)
	}
}
