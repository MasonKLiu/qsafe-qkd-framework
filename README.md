# QSAFE — 企業級量子安全通訊與應用層介接生產框架

[![Go 1.26](https://img.shields.io/badge/Go-1.26%20Native%20FIPS%20203-00ADD8?logo=go)](https://go.dev/)
[![Python 3.15](https://img.shields.io/badge/Python-3.15%20Simulator%20%26%20SDK-3776AB?logo=python)](https://www.python.org/)
[![ETSI QKD 004/014/015](https://img.shields.io/badge/ETSI-GS%20QKD%20004%20%7C%20014%20%7C%20015-1f6feb)](https://www.etsi.org/)
[![NIST FIPS 203/205](https://img.shields.io/badge/NIST-FIPS%20203%20%26%20205-059669)](https://csrc.nist.gov/)
[![NSA CNSA 2.0](https://img.shields.io/badge/NSA-CNSA%202.0%20Ready-7c3aed)](https://www.nsa.gov/)

**QSAFE** 是一套面向正式上線環境設計的**企業級後量子（PQC）與量子密鑰分發（QKD）雙軌安全框架**。專案同時支援：
- **路線 A（普通企業 / SaaS / B2B 微服務 — 零硬體開箱即用）**：直接嵌入 Hybrid TLS 1.3 (`X25519MLKEM768`)、密碼敏捷性熱更新、資料庫 TDE 信封加密與鎖定記憶體保護，零硬體成本防範「先竊取、後解密（HNDL）」攻擊。
- **路線 B（金融核心 / 電信骨幹 / 政務與半導體專線 — 完整 QKD 企業級架構）**：補齊多節點 HA KME 叢集、HashiCorp Vault Transit HSM、實體硬體 ETSI 014/004 mTLS 驅動、ETSI 015 RESTCONF/YANG SDN 控制平面、strongSwan IPsec RFC 8784 PPK 輪換、零拷貝擦除緩衝池、RBAC 與 SHA3-256 雜湊鏈 SIEM 不可竄改稽核。

---

## 1. 引用的套件、模組、工具與搭建環境

### 1.1 執行環境與工具鏈需求

| 工具 / 元件 | 最低 / 推薦版本 | 用途說明 |
| :--- | :--- | :--- |
| **Go** | `1.26+`（推薦 `1.26.3`） | 核心平台、KMS、SDN、Hybrid TLS 1.3、SDK 與安全測試（**零第三方 Go 套件依賴**） |
| **Python** | `3.11+`（推薦 `3.15`） | 離散事件量子網路壓力模擬器、Python SDK、記憶體鑑識掃描腳本（**零第三方 pip 依賴**） |
| **Docker / Compose** | Docker `24+` / Compose `v2` | 建置 Distroless 非 root 容器並一鍵啟動 Prometheus + Grafana 監控堆疊 |
| **Kubernetes** | `1.28+` | 生產叢集部署（支援 `IPC_LOCK` 鎖定記憶體、ConfigMap 熱更新、HPA 與 NetworkPolicy） |
| **HashiCorp Vault**（選用） | `1.15+`（Transit Engine） | 企業級外部 HSM / KEK 金鑰包裝與自動輪換（未設定時自動採用 `SoftLockedHSM`） |
| **strongSwan**（選用） | `5.9.11+` / `6.0+` | Linux IPsec IKEv2 VPN 閘道器，載入本專案匯出的 RFC 8784 PPK 設定檔 |
| **Prometheus + Grafana** | Prom `v3.2` / Grafana `11.5` | 即時監控 QBER、$R_{key}$、金鑰池水位、零值銷毀次數與密碼敏捷性狀態 |

### 1.2 核心密碼與系統套件（零外部供應鏈依賴）

為最大化金融與政務環境的供應鏈安全，本專案核心程式碼**完全使用 Go 1.26 原生標準庫與作業系統原生介面**：
- **後量子金鑰封裝**：Go 1.26 原生 `crypto/mlkem`（NIST FIPS 203 `ML-KEM-768`、`ML-KEM-1024`）
- **抗量子雜湊數位簽章**：自研純 Go `WOTS+` over `crypto/sha3.NewSHAKE256`（FIPS 205 核心雜湊簽章原語）+ `ECDSA-P384` 複合簽章（[signatures.go](pkg/cryptoagility/signatures.go)）
- **混合傳輸層協定**：Go 1.26 原生 `crypto/tls`（`tls.X25519MLKEM768`、`tls.SecP384r1MLKEM1024`、`tls.SecP256r1MLKEM768`）+ RFC 5705 `ExportKeyingMaterial`
- **混合金鑰衍生與對稱加密**：`crypto/hkdf`、`crypto/sha3`、`crypto/sha512`（SHA-384）、`crypto/ecdh`（X25519 / P-384）、`crypto/aes`（AES-256-GCM）
- **作業系統記憶體鎖定**：Windows `kernel32.dll` (`VirtualLock` / `VirtualUnlock`) 與 Linux/Unix `syscall.Mlock` / `Munlock`

### 1.3 企業上線關鍵模組與 6 大工程缺口補齊清單

| 模組路徑 | 解決的企業級生產課題 | 核心功能 |
| :--- | :--- | :--- |
| `pkg/kms/ha_cluster.go` | **缺口 1：多節點 HA 與狀態同步** | 一致性雜湊（SHA3-256）路由、跨 Pod 原子一次性消費防重放（`globalUsed`）、節點故障自動切換 |
| `pkg/hsm/hsm.go`<br>`pkg/mtls/loader.go` | **缺口 2：HSM 與企業 PKI 輪換** | 支援 **HashiCorp Vault Transit Engine** 與 OS 鎖定記憶體 `SoftLockedHSM`（版本化 KEK 輪換）；支援 cert-manager / SPIFFE 憑證熱重載 |
| `pkg/cryptoagility/signatures.go`<br>`pkg/protocol/ikev2_strongswan.go` | **缺口 3：抗量子簽章與真實 VPN 串接** | 真實雜湊抗量子簽章 `WOTS+ (SHAKE256)` + `ECDSA-P384` 複合簽章；原子寫入 Linux `strongSwan swanctl` RFC 8784 PPK 設定（`0600`） |
| `pkg/sdn/restconf.go` | **缺口 4：SDN 真實南北向協定** | 完整 **ETSI GS QKD 015 RESTCONF / YANG JSON** API（拓撲查詢、遙測推送、路徑計算與中繼 RPC） |
| `pkg/memsec/pool.go` | **缺口 5：Go Heap 記憶體殘留控制** | `ScrubbedBufferPool` 每次歸還緩衝區皆強制 `Zeroize` 全容量覆寫，大幅降低 JSON/Base64 序列化殘留 |
| `pkg/audit/siem.go`<br>`pkg/qkd014/rbac.go` | **缺口 6：不可竄改稽核、RBAC 與追蹤** | SHA3-256 雜湊鏈 NDJSON SIEM 稽核日誌（`VerifyChain` 驗證防竄改）、角色權限（Admin/Priority/Standard/Auditor）、Token-Bucket 限流與 W3C `X-Trace-ID` |
| `sdk/go/sdk.go` | **效能優化：高併發 Session Key 快取** | `EnableSessionCaching(ttl, maxRequests)` 將衍生金鑰鎖定於 RAM 快取並定時輪換，消除逐次請求的 KME RTT，支援數萬 QPS |

---

## 2. 專案 Clone 後的建置與驗證方法

```bash
# 1. 下載專案
git clone https://github.com/MasonKLiu/qsafe-qkd-framework.git
cd qsafe-qkd-framework

# 2. 靜態檢查與執行全套測試（含 E2E、6 大生產缺口測試與 12 項 STRIDE 攻防測試）
go vet ./...
go test -v -count=1 ./tests/...

# 3. 編譯單一靜態執行檔
go build -o bin/qsafe-platform ./cmd/qsafe-platform

# 4. 執行端對端四層自動化示範（無需任何外部服務即可體驗完整流程）
./bin/qsafe-platform --demo
```

---

## 3. 路線 A：普通企業 PQC-Only 零硬體開箱即用（立刻升級現有服務）

如果您是一般企業（SaaS、電商、金融周邊、B2B API），**完全不需要購買 QKD 硬體**，只需取用本專案的 **Layer 3 + Layer 4 軟體模組**，即可在 10 分鐘內完成抗量子升級：

### 3.1 直接啟動零硬體控制平面與 CBOM 服務
```bash
./bin/qsafe-platform \
  --mode=pqc-only \
  --policy=configs/crypto_policy.json \
  --audit-log=./qsafe-siem.ndjson \
  --ui=127.0.0.1:8080
```
開啟 `http://127.0.0.1:8080` 可即時檢視 CBOM 合規清單、觸發 NSA CNSA 2.0 嚴格模式（`ML-KEM-1024` + `SHA-384`）或演算法熱切換。

### 3.2 哪些模組可直接嵌入現有 Go 微服務立刻升級？

1. **升級現有 HTTPS / gRPC 伺服器至 Hybrid TLS 1.3（`pkg/protocol` + `pkg/mtls`）**：
   ```go
   mgr, _ := mtls.NewReloadableCertManager("/certs/ca.pem", "/certs/tls.crt", "/certs/tls.key")
   crl := mtls.NewRevocationList()
   tlsCfg := protocol.HybridTLSServerConfigWithCRL(tls.Certificate{}, mgr.CAPool(), crl)
   tlsCfg.GetCertificate = mgr.GetCertificate // 支援 cert-manager 零停機熱輪換
   // 立即啟用 IETF X25519MLKEM768 + SecP384r1MLKEM1024 混合抗量子 TLS 1.3！
   ```
2. **升級微服務間呼叫與高併發快取（`sdk/go`）**：
   ```go
   // kmeClient 傳 nil 即為純 PQC+Classic 零硬體模式；日後接入 QKD 只需傳入 kmeClient 即可無痛升級
   dialer := qsafesdk.NewQuantumSafeDialer(nil, "SVC-ORDER", agilityEngine, clientTLSCfg)
   dialer.EnableSessionCaching(5*time.Minute, 10000) // 高 QPS 快取輪換
   defer dialer.Close()
   ch, err := dialer.DoQuantumSafe(ctx, req)
   ```
3. **升級資料庫欄位 / 檔案靜態加密 TDE（`sdk/go` + `pkg/hsm`）**：
   ```go
   tde, _ := qsafesdk.NewQuantumKeyProvider(agilityEngine, nil, "")
   defer tde.Close()
   envelope, _ := tde.EncryptEnvelope(ctx, sensitiveRecord, []byte("table=customers"))
   ```
4. **為軟體發佈、策略檔或合約加上抗量子複合簽章（`pkg/cryptoagility`）**：
   ```go
   sig, _ := cryptoagility.SignComposite(ecdsaPrivKey, artifactBytes) // ECDSA-P384 + WOTS+ SHAKE256
   ok := cryptoagility.VerifyComposite(&ecdsaPrivKey.PublicKey, artifactBytes, sig)
   ```

---

## 4. 路線 B：QKD 正式專業企業級架構（補齊所有缺口的上線部署）

適用於具備實體 QKD 光纖設備（ID Quantique Cerberis XGR、Toshiba QKD、QNu Armos）或租用電信商 QaaS 專線之金融核心、電信骨幹與政務機房。

### 4.1 正式上線啟動參數（實體硬體 + Vault HSM + SIEM 不可竄改稽核）
```bash
export VAULT_TOKEN="hvs.your-short-lived-vault-token"

./bin/qsafe-platform \
  --mode=qkd-enterprise \
  --driver=etsi-hardware \
  --hw-endpoint=https://10.10.0.10:8443 \
  --hw-peer-sae=SAE-DR-SITE-KAOHSIUNG \
  --hw-ca=/etc/qsafe/certs/qkd-ca.pem \
  --hw-cert=/etc/qsafe/certs/kme-client.pem \
  --hw-key=/etc/qsafe/certs/kme-client.key \
  --vault-addr=https://vault.corp.internal:8200 \
  --audit-log=/var/log/qsafe/siem-audit.ndjson \
  --policy=/etc/qsafe/crypto_policy.json \
  --ui=0.0.0.0:8080
```

### 4.2 專業級各子系統整合介面

- **多節點 HA KME 叢集（`pkg/kms/ha_cluster.go`）**：使用 `kms.NewHACluster(podA, podB, ...)` 搭配一致性雜湊路由與跨節點原子消費鎖，確保任一節點故障自動切換且嚴禁跨 Pod 重放。
- **ETSI GS QKD 015 SDN 控制平面（RESTCONF / YANG JSON）**：
  - `GET /restconf/data/etsi-qkd-sdn-node:qkd_node/qkd_interfaces` — 查詢全網節點與鏈路遙測
  - `POST /restconf/data/etsi-qkd-sdn-node:qkd_node/telemetry` — 南向接收各機房即時 QBER / $R_{key}$
  - `POST /restconf/operations/etsi-qkd-sdn-node:compute-path` — 改良版 Dijkstra + Edmonds-Karp 最大流算路
  - `POST /restconf/operations/etsi-qkd-sdn-node:execute-relay` — 執行 ITU-T Y.3800 逐跳 OTP 信任中繼
- **IPsec VPN 閘道器對接（`pkg/protocol/ikev2_strongswan.go`）**：呼叫 `protocol.WriteStrongSwanPPKConfig("/etc/swanctl/conf.d/qsafe-ppk.conf", "dc-vpn", saKeys)` 並由排程執行 `swanctl --load-creds`，即可實現 RFC 8784 QKD PPK 動態輪換。
- **Python 微服務 / AI 管線整合（`sdk/python/qsafe_sdk.py`）**：直接透過 `ETSIQKD014Client` 搭配 mTLS 呼叫 KME，並自動支援斷纖降級。
- **容器化與 Kubernetes 雲原生部署**：
  ```bash
  # Docker Compose（一鍵啟動 QSAFE + Prometheus + Grafana 預建 QBER/金鑰池儀表板）
  docker compose up --build -d

  # Kubernetes 生產部署（含 IPC_LOCK 鎖定記憶體、只讀根目錄、ConfigMap 熱更新、HPA 與 Zero-Trust NetworkPolicy）
  kubectl apply -f deploy/k8s/qsafe-deployment.yaml
  ```

---

## 5. 自動化資安檢測、壓力模擬與 CI/CD 資安門檻

本專案內建 12 項 STRIDE 攻擊測試與 5 道 GitHub Actions CI 門檻（`.github/workflows/security-gate.yml`）：

```bash
# 1. 全套資安攻防測試（涵蓋 mlock Fail-Closed、1000 併發重放、QBER 欺騙、策略竄改、DoS 限流、斷纖帳務與 mTLS 吊銷）
go test -v -race -count=1 ./tests/...

# 2. ETSI GS QKD 014 原生模糊測試（驗證 0 Panic / 0 OOM）
go test -fuzz=FuzzQKD014Handlers -fuzztime=60s ./tests/security/...

# 3. 跨平台記憶體 Canary 殘留鑑識掃描（Windows ReadProcessMemory / Linux /proc/<pid>/mem）
python3 tests/security/scripts/mem_forensics_scan.py --target-bin ./bin/qsafe-platform

# 4. 離散事件量子網路與千級微服務壓力模擬器（驗證水位閾值與光纖中斷 SLA）
python3 simulator/qkd_network_sim.py --distance-km 25 --microservices 1200 --duration 60
```

---

## 6. 國際標準與權威參考文獻引用

1. **NIST FIPS 203 (2024)** — *Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)*. <https://doi.org/10.6028/NIST.FIPS.203>
2. **NIST FIPS 204 (2024)** — *Module-Lattice-Based Digital Signature Standard (ML-DSA)*. <https://doi.org/10.6028/NIST.FIPS.204>
3. **NIST FIPS 205 (2024)** — *Stateless Hash-Based Digital Signature Standard (SLH-DSA / WOTS+)*. <https://doi.org/10.6028/NIST.FIPS.205>
4. **NIST FIPS 202 (2015)** — *SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions (SHA3-256 / SHAKE256)*.
5. **ETSI GS QKD 004 / 014 / 015** — *Application Interface, REST-based Key Delivery API, and Control Interface for SDN (YANG/RESTCONF)*.
6. **ITU-T Y.3800 Series** — *Overview on Networks Supporting Quantum Key Distribution (QKDN) & Trusted Relay Architecture*.
7. **IETF Hybrid TLS 1.3 (`X25519MLKEM768` / `SecP384r1MLKEM1024`)**, **RFC 8446**, **RFC 5705**, **RFC 5869**, **RFC 8784** (IKEv2 PPK), **RFC 9370** (IKEv2 Multiple Key Exchanges).
8. **NSA CNSA 2.0** — *Commercial National Security Algorithm Suite 2.0* (AES-256, SHA-384/512, ML-KEM-1024, ML-DSA-87).
9. **Bennett & Brassard (1984)** (BB84); **Shor & Preskill (2000)** — *Simple Proof of Security of the BB84 QKD Protocol*, Phys. Rev. Lett. 85, 441 (QBER 11% 理論界限).
