package tests

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"qsafe/pkg/audit"
	"qsafe/pkg/cryptoagility"
	"qsafe/pkg/hsm"
	"qsafe/pkg/kms"
	"qsafe/pkg/memsec"
	"qsafe/pkg/mtls"
	"qsafe/pkg/protocol"
	"qsafe/pkg/qkd004"
	"qsafe/pkg/qkd014"
	"qsafe/pkg/sdn"
	qsafesdk "qsafe/sdk/go"
)

// Gap 1: Multi-Node HA KME Cluster (Consistent Hash + Atomic Cluster-Wide One-Time-Use + Failover)
func TestHAClusterCrossPodOneTimeUseAndFailover(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	link := qkd004.NewSimulatedQKDLink(qkd004.DefaultPhysicsConfig("HA-CLUSTER"))
	ksid, _, _ := link.OpenConnect(ctx, "SAE-A", "SAE-B", qkd004.QoS{KeyChunkSizeBytes: 32})

	podA := kms.NewKME(kms.DefaultPoolConfig("KME-POD-A", "KME-PEER", "SAE-A", "SAE-B"), link, ksid, nil)
	podB := kms.NewKME(kms.DefaultPoolConfig("KME-POD-B", "KME-PEER", "SAE-A", "SAE-B"), link, ksid, nil)
	podA.Start(ctx)
	podB.Start(ctx)
	defer podA.Stop()
	defer podB.Stop()

	cluster := kms.NewHACluster(podA, podB)

	encKeys, owner, err := cluster.GetEncKeys("SAE-A", 1, 256)
	if err != nil || len(encKeys) != 1 || owner == "" {
		t.Fatalf("HA GetEncKeys failed: err=%v owner=%s", err, owner)
	}

	// Fetch decryption key via cluster (routes to synchronized replica)
	decKeys, err := cluster.GetDecKeys(ctx, []string{encKeys[0].KeyID})
	if err != nil || len(decKeys) != 1 || decKeys[0].KeyBase64 != encKeys[0].KeyBase64 {
		t.Fatalf("HA GetDecKeys mismatch: err=%v", err)
	}

	// Cross-pod replay MUST be rejected atomically
	if _, err := cluster.GetDecKeys(ctx, []string{encKeys[0].KeyID}); !errors.Is(err, kms.ErrKeyAlreadyUsed) {
		t.Fatalf("expected cluster-wide ErrKeyAlreadyUsed on replay, got: %v", err)
	}

	// Simulate Pod-A crash -> cluster fails over transparently to Pod-B
	cluster.RemoveNode("KME-POD-A")
	failoverKeys, newOwner, err := cluster.GetEncKeys("SAE-A", 1, 256)
	if err != nil || len(failoverKeys) != 1 || newOwner != "KME-POD-B" {
		t.Fatalf("expected seamless failover to KME-POD-B, got owner=%s err=%v", newOwner, err)
	}
}

// Gap 2: Enterprise HSM (SoftLockedHSM + Vault Transit API v1) & Zero-Downtime PKI Reload
func TestHSMSoftLockedVaultAndReloadablePKI(t *testing.T) {
	ctx := context.Background()

	// 1. SoftLockedHSM Wrap/Unwrap + KEK Rotation
	soft := hsm.NewSoftLockedHSM()
	defer soft.Close()

	secret := []byte("super-secret-dek-32-bytes-length")
	wrappedV1, v1, err := soft.WrapKey(ctx, "core-db-kek", secret)
	if err != nil || v1 != 1 {
		t.Fatalf("SoftLockedHSM WrapKey v1 failed: %v", err)
	}
	v2, err := soft.RotateKEK(ctx, "core-db-kek")
	if err != nil || v2 != 2 {
		t.Fatalf("SoftLockedHSM RotateKEK failed: %v", err)
	}
	wrappedV2, ver2, err := soft.WrapKey(ctx, "core-db-kek", secret)
	if err != nil || ver2 != 2 {
		t.Fatalf("SoftLockedHSM WrapKey v2 failed: %v", err)
	}
	// Both v1 and v2 ciphertexts must unwrap cleanly after rotation
	u1, err := soft.UnwrapKey(ctx, "core-db-kek", wrappedV1)
	if err != nil || !bytes.Equal(u1, secret) {
		t.Fatalf("UnwrapKey v1 failed: %v", err)
	}
	u2, err := soft.UnwrapKey(ctx, "core-db-kek", wrappedV2)
	if err != nil || !bytes.Equal(u2, secret) {
		t.Fatalf("UnwrapKey v2 failed: %v", err)
	}

	// 2. HashiCorp Vault Transit Engine HTTP Contract
	vaultMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != "s.test-token" {
			http.Error(w, "unauthorized", http.StatusForbidden)
			return
		}
		var req map[string]string
		_ = json.NewDecoder(r.Body).Decode(&req)
		switch {
		case strings.Contains(r.URL.Path, "/encrypt/"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{"ciphertext": "vault:v1:" + req["plaintext"], "key_version": 1},
			})
		case strings.Contains(r.URL.Path, "/decrypt/"):
			pt := strings.TrimPrefix(req["ciphertext"], "vault:v1:")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{"plaintext": pt},
			})
		case strings.Contains(r.URL.Path, "/rotate"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{"latest_version": 2},
			})
		}
	}))
	defer vaultMock.Close()

	vhsm, err := hsm.NewVaultTransitHSM(hsm.VaultTransitConfig{Address: vaultMock.URL, Token: "s.test-token"})
	if err != nil {
		t.Fatal(err)
	}
	vct, _, err := vhsm.WrapKey(ctx, "qsafe-kek", secret)
	if err != nil || !strings.HasPrefix(vct, "vault:v1:") {
		t.Fatalf("Vault WrapKey failed: %v", err)
	}
	vpt, err := vhsm.UnwrapKey(ctx, "qsafe-kek", vct)
	if err != nil || !bytes.Equal(vpt, secret) {
		t.Fatalf("Vault UnwrapKey mismatch: %v", err)
	}

	// 3. Reloadable Enterprise PKI from PEM files
	tmpDir := t.TempDir()
	pki, _ := mtls.NewEnterprisePKI("Reload-PKI")
	_, certPEM, keyPEM, _ := pki.IssueLeafCert("KME-PROD", []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, true)
	caPath := filepath.Join(tmpDir, "ca.pem")
	certPath := filepath.Join(tmpDir, "cert.pem")
	keyPath := filepath.Join(tmpDir, "key.pem")
	_ = os.WriteFile(caPath, pki.CAPEM, 0o600)
	_ = os.WriteFile(certPath, certPEM, 0o600)
	_ = os.WriteFile(keyPath, keyPEM, 0o600)

	mgr, err := mtls.NewReloadableCertManager(caPath, certPath, keyPath)
	if err != nil || mgr.CAPool() == nil {
		t.Fatalf("ReloadableCertManager init failed: %v", err)
	}
	if err := mgr.Reload(); err != nil {
		t.Fatalf("ReloadableCertManager hot-reload failed: %v", err)
	}
}

// Gap 3 & Red Line 1: FIPS-Validated SignatureProvider (No Roll-Your-Own Crypto) & strongSwan RFC 8784 Export
func TestFIPSSignatureProviderAndStrongSwanPPK(t *testing.T) {
	msg := []byte("QSAFE-POLICY-V2026-APPROVED-DIGEST")

	signer, err := cryptoagility.GetSignatureProvider("ECDSA-P384")
	if err != nil || !signer.FIPSValidated() {
		t.Fatalf("expected FIPS-validated ECDSA-P384 provider: %v", err)
	}
	pub, priv, err := signer.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}
	sig, err := signer.Sign(priv, msg)
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}
	if !signer.Verify(pub, msg, sig) {
		t.Fatalf("Verify failed on valid message")
	}
	if signer.Verify(pub, []byte("TAMPERED"), sig) {
		t.Fatalf("Verify accepted tampered message!")
	}

	// strongSwan swanctl.conf atomic PPK export
	sa, err := protocol.DeriveIKEv2PPKKeys(bytes.Repeat([]byte{0x42}, 32), "qkd-ppk-prod-01", bytes.Repeat([]byte{0x11}, 32), bytes.Repeat([]byte{0x22}, 32), "SHA-384")
	if err != nil {
		t.Fatal(err)
	}
	defer sa.Zeroize()

	outPath := filepath.Join(t.TempDir(), "swanctl.d", "qsafe-ppk.conf")
	if err := protocol.WriteStrongSwanPPKConfig(outPath, "dc-taipei-kaohsiung", sa); err != nil {
		t.Fatalf("WriteStrongSwanPPKConfig failed: %v", err)
	}
	data, err := os.ReadFile(outPath)
	if err != nil || !strings.Contains(string(data), "ppk_id = \"qkd-ppk-prod-01\"") {
		t.Fatalf("strongSwan config missing expected ppk_id: %s", string(data))
	}
}

// Gap 4: ETSI GS QKD 015 RESTCONF / YANG Northbound & Southbound Control Plane
func TestSDNRESTCONFYANGControlPlane(t *testing.T) {
	ctrl := sdn.NewDefaultBackboneTopology()
	rc := sdn.NewRESTCONFHandler(ctrl)

	// GET YANG interfaces
	rec := httptest.NewRecorder()
	rc.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/restconf/data/etsi-qkd-sdn-node:qkd_node/qkd_interfaces", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Type"), "yang-data+json") {
		t.Fatalf("RESTCONF GET interfaces failed: %d", rec.Code)
	}

	// POST compute-path RPC
	rpcBody := strings.NewReader(`{"src_node":"KME-TPE","dst_node":"KME-KHH","required_keys":1}`)
	rec2 := httptest.NewRecorder()
	rc.ServeHTTP(rec2, httptest.NewRequest(http.MethodPost, "/restconf/operations/etsi-qkd-sdn-node:compute-path", rpcBody))
	if rec2.Code != http.StatusOK || !strings.Contains(rec2.Body.String(), "KME-KHH") {
		t.Fatalf("RESTCONF compute-path failed: %d %s", rec2.Code, rec2.Body.String())
	}
}

// Gap 5 & Gap 6: ScrubbedBufferPool Zeroization + Hash-Chained SIEM Audit + RBAC + TraceID
func TestScrubbedPoolSIEMAuditAndRBAC(t *testing.T) {
	// 1. ScrubbedBufferPool
	pool := memsec.NewScrubbedBufferPool(1024)
	buf := pool.Get()
	buf.WriteString(base64.StdEncoding.EncodeToString([]byte("SENSITIVE-KEY-BUFFER-TEST-012345")))
	backing := buf.Bytes()[:cap(buf.Bytes())]
	pool.Put(buf)
	for i, b := range backing {
		if b != 0 {
			t.Fatalf("ScrubbedBufferPool did not zeroize byte %d", i)
		}
	}

	// 2. Hash-Chained SIEM Audit Logger
	var sink bytes.Buffer
	siem := audit.NewSIEMLogger(&sink)
	siem.Record("trace-1", "KMS", "INFO", "SAE-BANK", "enc_keys", "OK", nil)
	siem.Record("trace-2", "CRYPTO_AGILITY", "WARN", "admin", "policy_reload", "REJECTED", nil)
	if err := siem.VerifyChain(); err != nil {
		t.Fatalf("SIEM hash chain verification failed: %v", err)
	}

	// 3. RBAC Auditor denied /enc_keys (HTTP 403) + W3C TraceID propagation
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	link := qkd004.NewSimulatedQKDLink(qkd004.DefaultPhysicsConfig("RBAC-TEST"))
	ksid, _, _ := link.OpenConnect(ctx, "SAE-A", "SAE-B", qkd004.QoS{KeyChunkSizeBytes: 32})
	kme := kms.NewKME(kms.DefaultPoolConfig("KME-RBAC", "KME-PEER", "SAE-A", "SAE-B"), link, ksid, nil)
	kme.Start(ctx)
	defer kme.Stop()

	rbac := qkd014.NewRBACGuard(100, 50)
	rbac.AssignRole("SAE-AUDITOR", qkd014.RoleAuditor, 100, 50)

	srv := qkd014.NewServer(kme, nil)
	srv.SetRBAC(rbac)
	srv.SetSIEM(siem)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/SAE-B/enc_keys", strings.NewReader(`{"number":1,"size":256}`))
	req.Header.Set("X-Caller-SAE-ID", "SAE-AUDITOR")
	req.Header.Set("X-Trace-ID", "trace-rbac-99")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || rec.Header().Get("X-Trace-ID") != "trace-rbac-99" {
		t.Fatalf("expected RBAC 403 with trace propagation, got code=%d trace=%s", rec.Code, rec.Header().Get("X-Trace-ID"))
	}
}

// Performance Optimization: SDK Session Key Caching & Rotation avoids per-request KME RTT
func TestSDKSessionKeyCachingHighQPS(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pki, _ := mtls.NewEnterprisePKI("SDK-CACHE")
	ips := []net.IP{net.ParseIP("127.0.0.1")}
	kmeCert, _, _, _ := pki.IssueLeafCert("KME-ALICE", []string{"localhost"}, ips, true)
	appCert, _, _, _ := pki.IssueLeafCert("SAE-APP", []string{"localhost"}, ips, true)
	cliCert, _, _, _ := pki.IssueLeafCert("SAE-CLIENT", []string{"localhost"}, ips, false)

	link := qkd004.NewSimulatedQKDLink(qkd004.DefaultPhysicsConfig("SDK-CACHE"))
	ksid, _, _ := link.OpenConnect(ctx, "SAE-CLIENT", "SAE-APP", qkd004.QoS{KeyChunkSizeBytes: 32})
	kme := kms.NewKME(kms.DefaultPoolConfig("KME-ALICE", "KME-BOB", "SAE-CLIENT", "SAE-APP"), link, ksid, nil)
	kme.Start(ctx)
	defer kme.Stop()

	kmeLn, _ := tls.Listen("tcp", "127.0.0.1:0", protocol.HybridTLSServerConfig(kmeCert, pki.CAPool, true))
	defer kmeLn.Close()
	go func() { _ = http.Serve(kmeLn, qkd014.NewServer(kme, nil)) }()

	appLn, _ := tls.Listen("tcp", "127.0.0.1:0", protocol.HybridTLSServerConfig(appCert, pki.CAPool, true))
	defer appLn.Close()
	go func() {
		_ = http.Serve(appLn, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	}()

	kmeClient := qkd014.NewClient("https://"+kmeLn.Addr().String(), protocol.HybridTLSClientConfig(&cliCert, pki.CAPool, "localhost"))
	agility, _ := cryptoagility.NewEngine("")
	dialer := qsafesdk.NewQuantumSafeDialer(kmeClient, "SAE-APP", agility, protocol.HybridTLSClientConfig(&cliCert, pki.CAPool, "localhost"))
	dialer.EnableSessionCaching(5*time.Minute, 100)
	defer dialer.Close()

	var firstKeyID string
	for i := 0; i < 15; i++ {
		req, _ := http.NewRequest(http.MethodGet, "https://"+appLn.Addr().String()+"/api/fast", nil)
		ch, err := dialer.DoQuantumSafe(ctx, req)
		if err != nil {
			t.Fatalf("cached DoQuantumSafe #%d failed: %v", i, err)
		}
		ch.Response.Body.Close()
		memsec.Zeroize(ch.SessionKey)
		if i == 0 {
			firstKeyID = ch.QKDKeyID
		} else if ch.QKDKeyID != firstKeyID {
			t.Fatalf("expected cached QKDKeyID %s on req #%d, got %s", firstKeyID, i, ch.QKDKeyID)
		}
	}
	if consumed := kme.Status().TotalConsumed; consumed != 1 {
		t.Fatalf("expected exactly 1 KME key consumed across 15 cached requests, got %d", consumed)
	}
}
