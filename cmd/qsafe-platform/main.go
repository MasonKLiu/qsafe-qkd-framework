package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"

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

func main() {
	demoMode := flag.Bool("demo", false, "Run end-to-end automated architecture demonstration and exit")
	runMode := flag.String("mode", "qkd-enterprise", "Deployment mode: pqc-only (zero-hardware SaaS/enterprise) | qkd-enterprise (full 4-layer QKD)")
	fipsStrict := flag.Bool("fips-strict", false, "Fail-closed at startup if Go FIPS 140-3 module is not active")
	policyPath := flag.String("policy", "configs/crypto_policy.json", "Path to hot-reloadable crypto policy JSON")
	uiAddr := flag.String("ui", "127.0.0.1:8080", "Control plane web dashboard & RESTCONF address")
	auditLogPath := flag.String("audit-log", "", "Optional append-only NDJSON SIEM audit log file path")
	siemAnchorURL := flag.String("siem-anchor-url", "", "Optional external WORM/SIEM HTTPS endpoint for hash-root anchoring (Red Line 4)")
	siemAnchorToken := flag.String("siem-anchor-token", "", "Bearer token for external WORM/SIEM anchor endpoint")
	vaultAddr := flag.String("vault-addr", "", "Optional HashiCorp Vault Transit HSM URL (e.g. https://vault:8200)")
	vaultToken := flag.String("vault-token", "", "HashiCorp Vault token (or set VAULT_TOKEN env)")
	driverMode := flag.String("driver", "simulated", "QKD Layer-1 driver: simulated | etsi-hardware")
	hwEndpoint := flag.String("hw-endpoint", "", "Real QKD hardware ETSI 014/004 mTLS URL (when --driver=etsi-hardware)")
	hwPeerSAE := flag.String("hw-peer-sae", "SAE-SLAVE-APP", "Peer SAE ID on physical QKD appliance")
	hwCA := flag.String("hw-ca", "", "CA cert PEM path for physical QKD appliance")
	hwCert := flag.String("hw-cert", "", "Client mTLS cert PEM path for physical QKD appliance")
	hwKey := flag.String("hw-key", "", "Client mTLS key PEM path for physical QKD appliance")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// 0. Enforce Go FIPS 140-3 runtime gate when --fips-strict is enabled (Red Line 3)
	if *fipsStrict {
		if err := cryptoagility.RequireFIPS140(); err != nil {
			log.Fatalf("FIPS 140-3 fail-closed startup check failed: %v", err)
		}
		log.Printf("Go FIPS 140-3 cryptographic module: ACTIVE")
	}

	// 1. Initialize Enterprise X.509 mTLS PKI
	pki, err := mtls.NewEnterprisePKI("QSafe-Enterprise")
	if err != nil {
		log.Fatalf("PKI init failed: %v", err)
	}
	loopbackIPs := []net.IP{net.ParseIP("127.0.0.1")}
	aliceKMECert, _, _, _ := pki.IssueLeafCert("KME-ALICE", []string{"localhost", "kme-alice.local"}, loopbackIPs, true)
	bobKMECert, _, _, _ := pki.IssueLeafCert("KME-BOB", []string{"localhost", "kme-bob.local"}, loopbackIPs, true)
	masterSAECert, _, _, _ := pki.IssueLeafCert("SAE-MASTER-APP", []string{"localhost"}, loopbackIPs, false)
	slaveSAECert, _, _, _ := pki.IssueLeafCert("SAE-SLAVE-APP", []string{"localhost"}, loopbackIPs, true)

	// 2. Initialize Immutable Hash-Chained SIEM Audit Logger & HSM Backend
	var siem *audit.SIEMLogger
	if *auditLogPath != "" {
		var auditFile *os.File
		siem, auditFile, err = audit.NewFileSIEMLogger(*auditLogPath)
		if err != nil {
			log.Fatalf("SIEM audit log init failed: %v", err)
		}
		defer auditFile.Close()
	} else {
		siem = audit.NewSIEMLogger(nil)
	}
	if *siemAnchorURL != "" {
		anchorSink := audit.NewHTTPWORMAnchorSink(*siemAnchorURL, *siemAnchorToken, true, nil)
		siem.SetAnchorSink("qsafe-kme-0", anchorSink, 1)
	}

	var hsmBackend hsm.Provider = hsm.NewSoftLockedHSM()
	if *vaultAddr != "" {
		tok := *vaultToken
		if tok == "" {
			tok = os.Getenv("VAULT_TOKEN")
		}
		vHSM, vErr := hsm.NewVaultTransitHSM(hsm.VaultTransitConfig{Address: *vaultAddr, Token: tok})
		if vErr != nil {
			log.Fatalf("Vault Transit HSM init failed: %v", vErr)
		}
		hsmBackend = vHSM
	}
	defer hsmBackend.Close()
	siem.Record("boot", "HSM", "INFO", "qsafe-platform", "init", "OK", map[string]any{"backend": hsmBackend.Name(), "mode": *runMode})

	// 2b. Initialize Crypto-Agility Engine (with policy hot-reload)
	agility, err := cryptoagility.NewEngine(*policyPath)
	if err != nil {
		log.Fatalf("Crypto-Agility init failed: %v", err)
	}
	if *runMode == "pqc-only" {
		agility.UpdateQKDHealth(false, "pqc_only_zero_hardware_mode")
	}

	// 3. Layer 1: QKD Optical Link Driver (Simulated Physics OR Real ETSI Hardware Appliance)
	qLink := qkd004.NewSimulatedQKDLink(qkd004.DefaultPhysicsConfig("L-TPE-TYN"))
	var activeDriver qkd004.Driver = qLink
	if *driverMode == "etsi-hardware" {
		hwDrv, hwErr := qkd004.NewVendorHardwareDriver(qkd004.VendorHardwareConfig{
			VendorName:      "ETSI-Hardware-QKD",
			LinkID:          "L-TPE-TYN-HW",
			EndpointURL:     *hwEndpoint,
			TargetPeerSAEID: *hwPeerSAE,
			CACertPath:      *hwCA,
			ClientCertPath:  *hwCert,
			ClientKeyPath:   *hwKey,
			DistanceKm:      25.0,
		})
		if hwErr != nil {
			log.Fatalf("Real QKD hardware driver init failed: %v", hwErr)
		}
		activeDriver = hwDrv
		log.Printf("Layer-1 QKD Driver: REAL HARDWARE (%s)", *hwEndpoint)
	}
	ksid, _, err := activeDriver.OpenConnect(ctx, "SAE-MASTER-APP", "SAE-SLAVE-APP", qkd004.QoS{
		KeyChunkSizeBytes: 32,
		MinBPS:            10000,
	})
	if err != nil {
		log.Fatalf("QKD 004 OpenConnect failed: %v", err)
	}

	// 4. Layer 2: Dual Synchronized KMEs (Alice & Bob) with Locked Memory & Watermarks
	onAlert := func(kmeID string, level kms.WatermarkLevel, fillPct float64, reason string) {
		log.Printf("[P1-ALERT] KME=%s watermark=%s fill=%.1f%% reason=%s", kmeID, level, fillPct, reason)
		if level == kms.WatermarkCritical {
			agility.UpdateQKDHealth(false, fmt.Sprintf("%s_critical_watermark:%s", kmeID, reason))
		} else if level == kms.WatermarkOptimal {
			agility.UpdateQKDHealth(true, fmt.Sprintf("%s_recovered:%s", kmeID, reason))
		}
	}

	aliceKME := kms.NewKME(kms.DefaultPoolConfig("KME-ALICE", "KME-BOB", "SAE-MASTER-APP", "SAE-SLAVE-APP"), activeDriver, ksid, onAlert)
	bobKME := kms.NewKME(kms.DefaultPoolConfig("KME-BOB", "KME-ALICE", "SAE-SLAVE-APP", "SAE-MASTER-APP"), activeDriver, ksid, onAlert)
	aliceKME.Start(ctx)
	bobKME.Start(ctx)
	defer aliceKME.Stop()
	defer bobKME.Stop()

	// 5. Layer 4: Start ETSI GS QKD 014 mTLS (X25519MLKEM768) Servers with CRL, RBAC & SIEM
	crl := mtls.NewRevocationList()
	rbac := qkd014.NewRBACGuard(200, 100)
	rbac.AssignRole("SAE-MASTER-APP", qkd014.RolePrioritySAE, 500, 200)
	rbac.AssignRole("SAE-SLAVE-APP", qkd014.RolePrioritySAE, 500, 200)

	aliceSrv := qkd014.NewServer(aliceKME, agility)
	aliceSrv.SetCRL(crl)
	aliceSrv.SetRBAC(rbac)
	aliceSrv.SetSIEM(siem)

	bobSrv := qkd014.NewServer(bobKME, agility)
	bobSrv.SetCRL(crl)
	bobSrv.SetRBAC(rbac)
	bobSrv.SetSIEM(siem)

	aliceLn, err := tls.Listen("tcp", "127.0.0.1:0", protocol.HybridTLSServerConfigWithCRL(aliceKMECert, pki.CAPool, crl))
	if err != nil {
		log.Fatalf("Alice KME listen failed: %v", err)
	}
	defer aliceLn.Close()
	go func() { _ = http.Serve(aliceLn, aliceSrv) }()

	bobLn, err := tls.Listen("tcp", "127.0.0.1:0", protocol.HybridTLSServerConfigWithCRL(bobKMECert, pki.CAPool, crl))
	if err != nil {
		log.Fatalf("Bob KME listen failed: %v", err)
	}
	defer bobLn.Close()
	go func() { _ = http.Serve(bobLn, bobSrv) }()

	// 6. Layer 2: ETSI GS QKD 015 SDN Control Plane
	sdnCtrl := sdn.NewDefaultBackboneTopology()

	// Build mTLS ETSI 014 Clients for Master & Slave SAEs
	masterClient := qkd014.NewClient("https://"+aliceLn.Addr().String(), protocol.HybridTLSClientConfig(&masterSAECert, pki.CAPool, "localhost"))
	slaveClient := qkd014.NewClient("https://"+bobLn.Addr().String(), protocol.HybridTLSClientConfig(&slaveSAECert, pki.CAPool, "localhost"))

	if *demoMode {
		runAutomatedDemo(ctx, masterClient, slaveClient, aliceKME, qLink, agility, sdnCtrl, pki, &masterSAECert, slaveSAECert)
		return
	}

	// Interactive Control Plane, ETSI 015 RESTCONF, Metrics & Live Dashboard Server
	mux := http.NewServeMux()
	mux.Handle("/restconf/", sdn.NewRESTCONFHandler(sdnCtrl))
	mux.Handle("/metrics", aliceSrv)
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(dashboardHTML))
	})
	mux.HandleFunc("/api/overview", func(w http.ResponseWriter, _ *http.Request) {
		stAlice := aliceKME.Status()
		stBob := bobKME.Status()
		_ = sdnCtrl.UpdateLinkTelemetry("L-TPE-TYN", stAlice.LinkTelemetry.QBER, stAlice.LinkTelemetry.KeyRateBPS, stAlice.StoredKeyCount, stAlice.LinkTelemetry.FiberCut)
		nodes, links := sdnCtrl.TopologySnapshot()
		route, _ := sdnCtrl.ComputeOptimalRelayPath("KME-TPE", "KME-KHH", 1)
		kem, state, pol := agility.ActiveProvider()

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"alice_kme":      stAlice,
			"bob_kme":        stBob,
			"agility_state":  state,
			"active_kem":     kem.Name(),
			"policy":         pol,
			"events":         agility.Events(),
			"cbom":           agility.GenerateCBOM(),
			"sdn_nodes":      nodes,
			"sdn_links":      links,
			"sdn_route":      route,
			"alice_kme_mtls": "https://" + aliceLn.Addr().String(),
			"bob_kme_mtls":   "https://" + bobLn.Addr().String(),
		})
	})
	mux.HandleFunc("/api/action", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST required", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Action string `json:"action"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		switch req.Action {
		case "fiber_cut":
			qLink.InjectFiberCut(true)
			aliceKME.DrainPool()
		case "fiber_restore":
			qLink.InjectFiberCut(false)
			qLink.InjectQBERNoise(0)
			agility.ClearEmergency(true)
		case "qber_attack":
			qLink.InjectQBERNoise(0.14) // Exceeds 11% BB84 threshold!
			aliceKME.DrainPool()
		case "crypto_emergency_hqc":
			_ = agility.TriggerCryptoEmergency("HQC-256-FALLBACK", "operator_emergency_lattice_CVE")
		case "crypto_cnsa2":
			pol := agility.Policy()
			pol.CNSA2Strict = true
			pol.ModeOverride = "AUTO"
			agility.ApplyPolicy(pol, "operator_cnsa2_strict_upgrade")
		case "test_handshake":
			keys, err := masterClient.GetEncKeys(r.Context(), "SAE-SLAVE-APP", 1, 256)
			var qkdBytes []byte
			var keyID string
			if err == nil && len(keys) > 0 {
				qkdBytes, _ = qkd014.DecodeKeyMaterial(keys[0].KeyBase64)
				keyID = keys[0].KeyID
				_, _ = slaveClient.GetDecKeys(r.Context(), "SAE-MASTER-APP", []string{keyID})
			}
			res, _ := agility.NegotiateHybridSession(qkdBytes, keyID, "dashboard-live-test")
			memsec.Zeroize(qkdBytes)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(res)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok", "action": req.Action})
	})

	log.Printf("==================================================================")
	log.Printf(" QSAFE Quantum-Safe Enterprise Platform (Go 1.26 FIPS 203/TLS1.3)")
	log.Printf(" Alice KME (ETSI 014 mTLS) : https://%s", aliceLn.Addr().String())
	log.Printf(" Bob   KME (ETSI 014 mTLS) : https://%s", bobLn.Addr().String())
	log.Printf(" Live Control Dashboard    : http://%s", *uiAddr)
	log.Printf("==================================================================")

	srv := &http.Server{Addr: *uiAddr, Handler: mux}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("Dashboard server error: %v", err)
	}
}

func runAutomatedDemo(
	ctx context.Context,
	masterClient, slaveClient *qkd014.Client,
	aliceKME *kms.KME,
	qLink *qkd004.SimulatedQKDLink,
	agility *cryptoagility.Engine,
	sdnCtrl *sdn.Controller,
	pki *mtls.Bundle,
	masterCert *tls.Certificate,
	slaveCert tls.Certificate,
) {
	fmt.Println("=== [1] ETSI GS QKD 014 mTLS Key Synchronization (Alice -> Bob) ===")
	st, err := masterClient.Status(ctx, "SAE-SLAVE-APP")
	if err != nil {
		log.Fatalf("Status failed: %v", err)
	}
	fmt.Printf("Alice KME Pool: %d/%d keys (%.1f%%, Watermark=%s, LockedRAM=%t, QBER=%.3f%%, R_key=%.1f kbps)\n",
		st.StoredKeyCount, st.MaxKeyCount, st.FillPercent, st.Watermark,
		st.LockedMemoryActive, st.LinkTelemetry.QBER*100, st.LinkTelemetry.KeyRateBPS/1000)

	encKeys, err := masterClient.GetEncKeys(ctx, "SAE-SLAVE-APP", 1, 256)
	if err != nil {
		log.Fatalf("enc_keys failed: %v", err)
	}
	decKeys, err := slaveClient.GetDecKeys(ctx, "SAE-MASTER-APP", []string{encKeys[0].KeyID})
	if err != nil {
		log.Fatalf("dec_keys failed: %v", err)
	}
	fmt.Printf("Synchronized KeyID=%s | Alice==Bob: %t (Strict One-Time-Use Zeroized)\n",
		encKeys[0].KeyID, encKeys[0].KeyBase64 == decKeys[0].KeyBase64)

	fmt.Println("\n=== [2] Go SDK QuantumSafeDialer (Hybrid TLS 1.3 X25519MLKEM768 + QKD PSK) ===")
	appLn, _ := tls.Listen("tcp", "127.0.0.1:0", protocol.HybridTLSServerConfig(slaveCert, pki.CAPool, true))
	defer appLn.Close()
	go func() {
		_ = http.Serve(appLn, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintf(w, "OK key_id=%s mode=%s", r.Header.Get("X-QKD-Key-ID"), r.Header.Get("X-QSAFE-Mode"))
		}))
	}()

	dialer := qsafesdk.NewQuantumSafeDialer(masterClient, "SAE-SLAVE-APP", agility, protocol.HybridTLSClientConfig(masterCert, pki.CAPool, "localhost"))
	req, _ := http.NewRequest(http.MethodGet, "https://"+appLn.Addr().String()+"/api/transfer", nil)
	ch, err := dialer.DoQuantumSafe(ctx, req)
	if err != nil {
		log.Fatalf("QuantumSafeDialer failed: %v", err)
	}
	ch.Response.Body.Close()
	fmt.Printf("TLS 1.3 Curve=%s | State=%s | QKDIncluded=%t | SessionKeyBits=%d\n",
		ch.TLSCurve, ch.AgilityState, ch.QKDIncluded, len(ch.SessionKey)*8)
	memsec.Zeroize(ch.SessionKey)

	fmt.Println("\n=== [3] Go SDK QuantumKeyProvider (Database TDE AES-256-GCM + ML-KEM + QKD) ===")
	tde, err := qsafesdk.NewQuantumKeyProvider(agility, masterClient, "SAE-SLAVE-APP")
	if err != nil {
		log.Fatalf("TDE provider init failed: %v", err)
	}
	defer tde.Close()
	env, err := tde.EncryptEnvelope(ctx, []byte("SENSITIVE_CORE_BANKING_LEDGER_ROW_#99281"), []byte("table=accounts"))
	if err != nil {
		log.Fatalf("EncryptEnvelope failed: %v", err)
	}
	plain, err := tde.DecryptEnvelope(ctx, env, []byte("table=accounts"), slaveClient, "SAE-MASTER-APP")
	if err != nil {
		log.Fatalf("DecryptEnvelope failed: %v", err)
	}
	fmt.Printf("TDE Envelope Algorithm=%s | KEM=%s | QKD=%t | Decrypted=%q\n", env.Algorithm, env.KEMAlgorithm, env.QKDIncluded, string(plain))

	fmt.Println("\n=== [4] Crypto-Agility Failover (Fiber Cut -> DEGRADED_QKD -> CRYPTO_EMERGENCY) ===")
	qLink.InjectFiberCut(true)
	aliceKME.DrainPool()
	req2, _ := http.NewRequest(http.MethodGet, "https://"+appLn.Addr().String()+"/api/transfer", nil)
	ch2, err := dialer.DoQuantumSafe(ctx, req2)
	if err != nil {
		log.Fatalf("Degraded dial failed: %v", err)
	}
	ch2.Response.Body.Close()
	fmt.Printf("During Fiber Cut: State=%s | QKDIncluded=%t | TLS=%s (Zero Downtime!)\n",
		ch2.AgilityState, ch2.QKDIncluded, ch2.TLSCurve)
	memsec.Zeroize(ch2.SessionKey)

	_ = agility.TriggerCryptoEmergency("HQC-256-FALLBACK", "simulated_lattice_zero_day")
	hsEmerg, _ := agility.NegotiateHybridSession(nil, "", "emergency-check")
	fmt.Printf("Emergency Hot-Swap: State=%s | ActiveKEM=%s | KDF=%s\n", hsEmerg.State, hsEmerg.KEMUsed, hsEmerg.KDFHash)

	fmt.Println("\n=== [5] ETSI GS QKD 015 SDN Control Plane & ITU-T Y.3800 Trusted Relay ===")
	relay, err := sdnCtrl.ExecuteTrustedRelayKeyExchange("KME-TPE", "KME-KHH", 32)
	if err != nil {
		log.Fatalf("SDN relay failed: %v", err)
	}
	fmt.Printf("Route TPE->KHH: %v | Distance=%.0f km | Hops=%d | MaxFlow=%d keys | OTP-Verified=%t\n",
		relay.Route.HopNodes, relay.Route.TotalDistanceKm, relay.HopsExecuted, relay.Route.MaxFlowKeys, relay.EndToEndVerified)
}

const dashboardHTML = `<!DOCTYPE html>
<html lang="zh-Hant">
<head>
<meta charset="utf-8"/>
<title>QSAFE — Quantum-Safe Control Plane</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; background: #0b1120; color: #e2e8f0; margin: 0; padding: 24px; }
  h1 { margin: 0 0 8px; font-size: 22px; color: #38bdf8; }
  .sub { color: #94a3b8; font-size: 13px; margin-bottom: 20px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 16px; }
  .card { background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 16px; }
  .card h2 { margin: 0 0 12px; font-size: 15px; color: #7dd3fc; text-transform: uppercase; letter-spacing: 0.5px; }
  .badge { display: inline-block; padding: 3px 9px; border-radius: 999px; font-size: 12px; font-weight: 600; }
  .OPTIMAL { background: #064e3b; color: #6ee7b7; }
  .DEGRADED_QKD { background: #78350f; color: #fcd34d; }
  .CRYPTO_EMERGENCY { background: #7f1d1d; color: #fca5a5; }
  .btn-row { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 18px; }
  button { background: #0284c7; color: #fff; border: 0; border-radius: 6px; padding: 8px 12px; cursor: pointer; font-weight: 600; font-size: 13px; }
  button.warn { background: #b45309; }
  button.danger { background: #dc2626; }
  button.ok { background: #059669; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid #334155; }
  .bar { height: 10px; background: #0f172a; border-radius: 6px; overflow: hidden; margin: 6px 0; }
  .bar > div { height: 100%; background: linear-gradient(90deg, #06b6d4, #22c55e); transition: width 0.3s; }
  pre { background: #0f172a; padding: 10px; border-radius: 6px; font-size: 12px; overflow-x: auto; }
</style>
</head>
<body>
  <h1>QSAFE Quantum-Safe Software Engineering Platform</h1>
  <div class="sub">ETSI GS QKD 014/004/015 · NIST FIPS 203 (ML-KEM) · IETF Hybrid TLS 1.3 (X25519MLKEM768) · NSA CNSA 2.0</div>
  <div class="btn-row">
    <button onclick="act('test_handshake')">Run Triple-Hybrid Handshake</button>
    <button class="warn" onclick="act('fiber_cut')">Inject Fiber Cut (Degrade)</button>
    <button class="danger" onclick="act('qber_attack')">Inject Eve QBER Attack (>11%)</button>
    <button class="danger" onclick="act('crypto_emergency_hqc')">Crypto Emergency (Swap to HQC)</button>
    <button onclick="act('crypto_cnsa2')">Enable CNSA 2.0 Strict (ML-KEM-1024)</button>
    <button class="ok" onclick="act('fiber_restore')">Restore Optimal State</button>
  </div>
  <div class="grid">
    <div class="card"><h2>Crypto-Agility State</h2><div id="agility"></div></div>
    <div class="card"><h2>Alice KME Key Pool (Locked RAM)</h2><div id="kme"></div></div>
    <div class="card"><h2>SDN Control Plane (ETSI 015)</h2><div id="sdn"></div></div>
    <div class="card" style="grid-column: 1 / -1;"><h2>Cryptographic Bill of Materials (CBOM)</h2><div id="cbom"></div></div>
  </div>
<script>
async function act(action) {
  const res = await fetch('/api/action', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({action})});
  const data = await res.json();
  if (action === 'test_handshake') alert('Handshake Result:\n' + JSON.stringify(data, null, 2));
  refresh();
}
async function refresh() {
  const d = await (await fetch('/api/overview')).json();
  document.getElementById('agility').innerHTML =
    '<span class="badge ' + d.agility_state + '">' + d.agility_state + '</span>' +
    '<p>Active KEM: <b>' + d.active_kem + '</b> | Classic: <b>' + d.policy.active_classic_kex + '</b></p>' +
    '<p>KDF: <b>HKDF-' + d.policy.kdf_hash + '</b> | CNSA 2.0 Strict: <b>' + d.policy.cnsa2_strict + '</b></p>';
  const a = d.alice_kme;
  document.getElementById('kme').innerHTML =
    '<div>Pool: <b>' + a.stored_key_count + ' / ' + a.max_key_count + '</b> (' + a.fill_percent.toFixed(1) + '%) · ' + a.watermark + '</div>' +
    '<div class="bar"><div style="width:' + a.fill_percent + '%"></div></div>' +
    '<div>QBER: <b>' + (a.link_telemetry.qber*100).toFixed(2) + '%</b> · R_key: <b>' + (a.link_telemetry.key_rate_bps/1000).toFixed(1) + ' kbps</b></div>' +
    '<div>Locked RAM: <b>' + a.locked_memory_active + '</b> · Zeroized: <b>' + a.total_zeroized + '</b></div>';
  const r = d.sdn_route;
  document.getElementById('sdn').innerHTML = r
    ? '<p>Optimal Relay TPE → KHH: <b>' + r.hop_nodes.join(' → ') + '</b></p>' +
      '<p>Distance: <b>' + r.total_distance_km + ' km</b> · Hops: <b>' + r.hop_count + '</b> · MaxFlow: <b>' + r.max_flow_keys + ' keys</b></p>'
    : '<p>No active quantum relay path</p>';
  let rows = '<table><tr><th>Component</th><th>Algorithm</th><th>Standard</th><th>CNSA 2.0</th></tr>';
  for (const c of d.cbom) {
    rows += '<tr><td>' + c.component + '</td><td>' + c.algorithm + '</td><td>' + c.standard + '</td><td>' + (c.cnsa2_compliant ? 'YES' : 'HYBRID') + '</td></tr>';
  }
  document.getElementById('cbom').innerHTML = rows + '</table>';
}
refresh();
setInterval(refresh, 1500);
</script>
</body>
</html>`
