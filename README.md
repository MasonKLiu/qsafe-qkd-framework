# QSAFE — 企業級量子安全通訊與應用層介接框架

[![Go 1.26](https://img.shields.io/badge/Go-1.26%20Native%20FIPS%20203-00ADD8?logo=go)](https://go.dev/)
[![Python 3.15](https://img.shields.io/badge/Python-3.15%20DES%20Simulator%20%26%20SDK-3776AB?logo=python)](https://www.python.org/)
[![ETSI QKD 014/004/015](https://img.shields.io/badge/ETSI-GS%20QKD%20004%20%7C%20014%20%7C%20015-1f6feb)](https://www.etsi.org/)
[![NIST FIPS 203](https://img.shields.io/badge/NIST-FIPS%20203%20ML--KEM-059669)](https://csrc.nist.gov/)
[![NSA CNSA 2.0](https://img.shields.io/badge/NSA-CNSA%202.0%20Ready-7c3aed)](https://www.nsa.gov/)

**QSAFE** 是一套面向企業高機密通訊（金融核心、政務骨幹、跨資料中心專線）的**量子軟體工程與應用層介接參考實作框架**。專案完整打通從底層量子密鑰分發（QKD）硬體驅動、鎖定記憶體密鑰管理系統（KMS）、軟體定義網路（SDN）多跳中繼控制平面、密碼敏捷性（Crypto-Agility）與三重混合密碼協定，到企業微服務 SDK、離散事件模擬器與雲原生（Docker / Kubernetes / Prometheus / Grafana）部署的完整生命週期。

核心密碼層直接採用 **Go 1.26 官方標準庫**（`crypto/mlkem`、`crypto/tls` 原生 `X25519MLKEM768` / `SecP384r1MLKEM1024`、`crypto/hkdf`、`crypto/sha3`、`crypto/ecdh`），**零第三方供應鏈依賴**即可編譯、測試與上線。

---

## 1. 核心概念與系統架構 (Core Concepts)

### 1.1 為什麼需要「三重混合防禦」與「四層解耦」？

1. **對抗「先竊取、後解密（Harvest Now, Decrypt Later, HNDL）」威脅**：攻擊者今日可截獲並儲存傳統 RSA/ECDH 加密流量，待未來具備容錯能力的量子電腦出現後，以秀爾演算法（Shor's Algorithm）一次性解密長期機密資料。
2. **三重混合防禦（Triple-Hybrid Defense）**：實體 QKD 可能面臨光纖中斷或物理距離限制，而純數學的後量子密碼（PQC）未來亦可能面臨新型數學或 AI 輔助分析突破。因此 QSAFE 強制透過抗量子雜湊衍生函數結合三種獨立熵源：

$$K_{session} = \text{HKDF-Expand}\Big(\text{HKDF-Extract}\big(\text{Salt},\; K_{QKD} \parallel K_{PQC} \parallel K_{Classic}\big),\; \text{ContextInfo},\; L\Big)$$

只要物理層 $K_{QKD}$、後量子格密碼 $K_{PQC}$（ML-KEM-768 / 1024）與傳統橢圓曲線 $K_{Classic}$（X25519 / P-384）之中**至少有一種未被攻破**，最終會話金鑰 $K_{session}$ 在密碼學上即保持完全安全。

### 1.2 四層解耦架構圖

```mermaid
flowchart TB
    subgraph L4["Layer 4: 企業應用介接層 (Application Integration)"]
        APP["微服務 / 資料庫 TDE / VPN 閘道"]
        SDK["Go SDK (QuantumSafeDialer / QuantumKeyProvider) & Python SDK"]
        API["ETSI GS QKD 014 RESTful API over mTLS (X25519MLKEM768)"]
        APP --> SDK --> API
    end

    subgraph L3["Layer 3: 密碼敏捷性與混合協定層 (Crypto-Agility & Protocols)"]
        CA["Crypto-Agility 狀態機 (OPTIMAL / DEGRADED_QKD / CRYPTO_EMERGENCY)"]
        KDF["Triple-Hybrid HKDF-SHA3-256 / SHA-384"]
        PROTO["Hybrid TLS 1.3 (RFC 5705 EKM + QKD PSK) & IPsec IKEv2 (RFC 8784/9370)"]
        CBOM["即時 CBOM 與 NSA CNSA 2.0 合規盤點"]
        CA --> KDF --> PROTO
    end

    subgraph L2["Layer 2: 密鑰管理與 SDN 控制層 (KMS & SDN Control Plane)"]
        KME["KME 金鑰池 (Producer-Consumer + VirtualLock/mlock + 嚴格一次性 Zeroize)"]
        SDN["ETSI GS QKD 015 SDN 控制器 (改良版 Dijkstra + Edmonds-Karp 最大流 + ITU-T Y.3800 信任中繼)"]
    end

    subgraph L1["Layer 1: 物理與量子硬體層 (Quantum Hardware Layer)"]
        DRV["ETSI GS QKD 004 驅動介面 (Simulated Physics / Real Vendor Hardware mTLS)"]
        HW["實體 QKD 設備 (ID Quantique / Toshiba / QNu) & QRNG"]
        DRV --> HW
    end

    API --> KME
    SDK --> CA
    KME --> DRV
    SDN <--> KME
```

### 1.3 關鍵軟體工程機制

- **鎖定記憶體與嚴格一次性零值覆寫 (`pkg/memsec`, `pkg/kms`)**：
  - 量子金鑰進入 KME 後即透過 Windows `VirtualLock` 或 Unix `mlock` 鎖定於實體 RAM，防止作業系統將機密金鑰交換（Swap）至硬碟。
  - Master SAE 呼叫 `/enc_keys` 取得 `(key_ID, key)` 後，僅將 `key_ID` 經由傳統網路傳給 Slave SAE；Slave SAE 憑 `key_ID` 向本地 KME 呼叫 `/dec_keys` 取得相同金鑰（金鑰本體絕不經過公網）。任一金鑰一經取出即以抗編譯器最佳化的方式覆寫零值（Zeroization），重放請求將直接回傳 `HTTP 410 Gone`。
- **三段水位控制與自動容錯狀態機 (`pkg/kms`, `pkg/cryptoagility`)**：
  - **高水位 $W_{high}$ (80%) / 低水位 $W_{low}$ (30%) / 危險水位 $W_{crit}$ (10%)**：當金鑰池低於 $W_{low}$ 時告警並節流非關鍵輪換；若光纖中斷、QBER 超過 BB84 安全界限（11%）或金鑰池跌破 $W_{crit}$，自動無縫切換至 `DEGRADED_QKD`（`PQC + Classic` 雙重混合），確保上層業務 **100% 零停機**。
  - **演算法緊急撤換 (`CRYPTO_EMERGENCY`)**：透過 `configs/crypto_policy.json` 或控制平面 API 熱更新（Hot-Reload），無需重編譯或重啟服務，即可瞬間將底層 KEM 由 `ML-KEM-768` 切換為 `ML-KEM-1024`（CNSA 2.0 嚴格模式）或非格密碼備援（`HQC-256-FALLBACK`）。
- **SDN 跨節點信任中繼路由 (`pkg/sdn`)**：
  - 針對超過 100 公里的廣域量子骨幹網，採用改良版 Dijkstra（綜合考量跳數、金鑰池稀缺度 $\text{Cap}/\text{Avail}$ 與 QBER 懲罰權重）搭配 Edmonds-Karp 最大流演算法計算最佳路徑，並支援 ITU-T Y.3800 逐跳 OTP（One-Time Pad）加密中繼驗證與斷纖即時改道。

---

## 2. 專案目錄結構

```text
.
├── cmd/qsafe-platform/          # 統一啟動入口（自動化示範 --demo、即時 Web 儀表板、雙端 mTLS KME）
├── configs/crypto_policy.json   # 支援熱更新的密碼敏捷性與 NSA CNSA 2.0 策略設定檔
├── pkg/
│   ├── memsec/                  # OS 鎖定記憶體 (Windows VirtualLock / Unix mlock) 與零值覆寫 Zeroize
│   ├── qkd004/                  # Layer 1: ETSI GS QKD 004 介面、物理層模擬驅動、真實硬體 mTLS 驅動
│   ├── kms/                     # Layer 2: KME 金鑰池、水位告警、嚴格一次性使用與雙端同步
│   ├── sdn/                     # Layer 2: ETSI GS QKD 015 SDN 控制器、改良版 Dijkstra 與最大流中繼
│   ├── cryptoagility/           # Layer 3: Triple-Hybrid KDF、FIPS 203 ML-KEM、HQC 備援、狀態機與 CBOM
│   ├── protocol/                # Layer 3: Hybrid TLS 1.3 (X25519MLKEM768) 與 IPsec IKEv2 (RFC 8784/9370)
│   ├── qkd014/                  # Layer 4: ETSI GS QKD 014 mTLS REST Server/Client 與 Prometheus /metrics
│   └── mtls/                    # 企業級 X.509 mTLS PKI 憑證簽發模組
├── sdk/
│   ├── go/                      # Go 企業 SDK (QuantumSafeDialer 與 QuantumKeyProvider TDE)
│   └── python/                  # Python 3.15 企業 SDK (ETSI 014 mTLS Client 與 Hybrid KDF)
├── simulator/qkd_network_sim.py # Python 離散事件量子網路與千級微服務壓力模擬器
├── deploy/
│   ├── prometheus/              # Prometheus 指標抓取設定
│   ├── grafana/                 # Grafana Datasource 與 QKD/QBER 觀測儀表板 JSON
│   └── k8s/                     # Kubernetes Namespace, ConfigMap, Deployment (IPC_LOCK), HPA, NetworkPolicy
├── Dockerfile                   # 多階段 Distroless 非 root 生產映像檔
├── docker-compose.yml           # 本機一鍵啟動 QSAFE + Prometheus + Grafana 觀測堆疊
└── tests/e2e_test.go            # 全四層整合與密碼驗證測試套件
```

---

## 3. 使用指南 (Usage Guide)

### 環境需求
- **Go 1.26+**（內建 `crypto/mlkem` 與 `tls.X25519MLKEM768`）
- **Python 3.11+**（建議 Python 3.15，模擬器與 SDK 均零外部套件依賴）
- **Docker / Kubernetes**（選用，用於容器化與監控堆疊部署）

### 3.1 執行完整單元與端對端整合測試
```powershell
go test -v ./tests/...
```

### 3.2 執行四層架構自動化示範（CLI）
```powershell
go run ./cmd/qsafe-platform --demo
```
此模式將自動演練：Alice/Bob KME mTLS 金鑰同步與零值銷毀 → `QuantumSafeDialer` (`X25519MLKEM768` + QKD PSK) → `QuantumKeyProvider` (AES-256-GCM TDE) → 光纖中斷降級 `DEGRADED_QKD` → `CRYPTO_EMERGENCY` 熱切換 HQC → SDN 台北至高雄 232km 三跳 OTP 信任中繼。

### 3.3 啟動即時 Web 控制平面儀表板
```powershell
go run ./cmd/qsafe-platform --ui 127.0.0.1:8080
```
開啟瀏覽器前往 `http://127.0.0.1:8080`，即可即時監控金鑰池水位、QBER、SDN 最佳路徑與 CBOM 清單，並可一鍵注入光纖中斷、竊聽攻擊（QBER > 11%）、切換 CNSA 2.0 嚴格模式或觸發演算法緊急撤換。

### 3.4 介接真實實體 QKD 硬體設備
支援任何遵循 ETSI GS QKD 014 / 004 mTLS 介面的實體量子設備（如 ID Quantique Cerberis XGR、Toshiba QKD、QNu Armos）：
```powershell
go run ./cmd/qsafe-platform \
  --driver=etsi-hardware \
  --hw-endpoint=https://10.10.0.10:8443 \
  --hw-peer-sae=SAE-SLAVE-APP \
  --hw-ca=/etc/qsafe/certs/ca.pem \
  --hw-cert=/etc/qsafe/certs/client.pem \
  --hw-key=/etc/qsafe/certs/client.key
```

### 3.5 企業應用層 SDK 整合範例

**Go 微服務（透明抗量子 HTTP 呼叫與資料庫 TDE 信封加密）**：
```go
// 1. 透明微服務連線（自動完成 X25519MLKEM768 + ETSI 014 + 斷纖無縫降級）
dialer := qsafesdk.NewQuantumSafeDialer(kmeClient, "SAE-SLAVE-APP", agilityEngine, tlsCfg)
ch, err := dialer.DoQuantumSafe(ctx, req)
defer memsec.Zeroize(ch.SessionKey)

// 2. 資料庫靜態加密 TDE（AES-256-GCM + ML-KEM + QKD 金鑰包裝）
tde, _ := qsafesdk.NewQuantumKeyProvider(agilityEngine, kmeClient, "SAE-SLAVE-APP")
defer tde.Close()
envelope, _ := tde.EncryptEnvelope(ctx, plaintext, []byte("table=accounts"))
```

**Python 微服務（ETSI 014 Client 與三重混合衍生）**：
```python
from sdk.python.qsafe_sdk import ETSIQKD014Client, QuantumKeyProvider

kme = ETSIQKD014Client("https://kme-alice:8443", ca_cert_path="ca.pem", client_cert_path="sae.pem", client_key_path="sae.key")
provider = QuantumKeyProvider(kme, slave_sae_id="SAE-SLAVE-APP")
session_key, key_id, mode = provider.derive_session_key(k_pqc, k_classic, salt)
```

### 3.6 執行量子網路離散事件壓力模擬器
```powershell
python simulator/qkd_network_sim.py --distance-km 25 --microservices 1200 --duration 60
```
可調整 `--distance-km`、`--microservices`、`--pool-capacity` 與 `--json-out report.json`，在採購硬體前驗證光纖衰減與 KMS 水位閾值設定。

### 3.7 容器化與 Kubernetes 雲原生部署
- **Docker Compose（含 Prometheus + Grafana 監控堆疊）**：
  ```powershell
  docker compose up --build -d
  # QSAFE Dashboard: http://localhost:8080
  # Prometheus:      http://localhost:9090
  # Grafana:         http://localhost:3000 (admin / qsafe-admin)
  ```
- **Kubernetes 生產部署（含 `IPC_LOCK` 鎖定記憶體權限、ConfigMap 熱更新、HPA 與 Zero-Trust NetworkPolicy）**：
  ```powershell
  kubectl apply -f deploy/k8s/qsafe-deployment.yaml
  ```

### 3.8 自動化資安檢測與多方位攻擊測試（STRIDE 資安門檻）
專案於 `tests/security/` 完整實作 11 項攻防測試與記憶體鑑識腳本（涵蓋 `SEC-MEM-01~03`、`SEC-AGI-01~03`、`SEC-KMS-01~02`、`SEC-SDN-01`、`SEC-TLS-01~02`、`SEC-FUZZ-01`），並已整合至 `.github/workflows/security-gate.yml`：
```powershell
# 執行全數安全與邊界攻擊測試（Linux/CI 建議加掛 -race）
go test -v -count=1 ./tests/security/...

# 執行 ETSI GS QKD 014 原生模糊測試 (Go Fuzzing)
go test -fuzz=FuzzQKD014Handlers -fuzztime=60s ./tests/security/...

# 執行外部行程記憶體 Canary 殘留鑑識掃描
python tests/security/scripts/mem_forensics_scan.py --target-bin ./qsafe-platform
```

---

## 4. 國際標準與參考文獻引用 (Standards & Citations)

本框架之架構設計、演算法選型與協定規範嚴格對齊以下國際權威標準與學術理論：

1. **NIST FIPS 203 (2024)** — *Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM / CRYSTALS-Kyber)*. National Institute of Standards and Technology. <https://doi.org/10.6028/NIST.FIPS.203>
2. **NIST FIPS 204 (2024)** — *Module-Lattice-Based Digital Signature Standard (ML-DSA / CRYSTALS-Dilithium)*. National Institute of Standards and Technology. <https://doi.org/10.6028/NIST.FIPS.204>
3. **NIST FIPS 205 (2024)** — *Stateless Hash-Based Digital Signature Standard (SLH-DSA / SPHINCS+)*. National Institute of Standards and Technology. <https://doi.org/10.6028/NIST.FIPS.205>
4. **NIST FIPS 202 (2015)** — *SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions (SHA3-256 / SHAKE256)*. <https://doi.org/10.6028/NIST.FIPS.202>
5. **NIST Post-Quantum Cryptography Standardization (Round 4 Selection, 2025)** — *HQC (Hamming Quasi-Cyclic)* Code-Based KEM Backup Standard.
6. **ETSI GS QKD 014 (V1.1.1)** — *Quantum Key Distribution (QKD); Protocol and Data Format of REST-based Key Delivery API*. European Telecommunications Standards Institute.
7. **ETSI GS QKD 004 (V2.1.1)** — *Quantum Key Distribution (QKD); Application Interface*. European Telecommunications Standards Institute.
8. **ETSI GS QKD 015 (V2.1.1)** — *Quantum Key Distribution (QKD); Control Interface for Software Defined Networks (SDN)*. European Telecommunications Standards Institute.
9. **ITU-T Y.3800 Series (Y.3800–Y.3804)** — *Overview on Networks Supporting Quantum Key Distribution (QKDN) & Trusted Relay Architecture*. International Telecommunication Union.
10. **IETF Hybrid Key Exchange in TLS 1.3 (`X25519MLKEM768` / `SecP384r1MLKEM1024`)** — *draft-ietf-tls-ecdhe-mlkem* & **RFC 8446** (TLS 1.3) & **RFC 5705** (Keying Material Exporters for TLS).
11. **IETF RFC 8784** — *Mixing Preshared Keys in the Internet Key Exchange Protocol Version 2 (IKEv2) for Post-Quantum Security (PPK)*.
12. **IETF RFC 9370** — *Multiple Key Exchanges in the Internet Key Exchange Protocol Version 2 (IKEv2)*.
13. **IETF RFC 5869** — *HMAC-based Extract-and-Expand Key Derivation Function (HKDF)*.
14. **NSA CNSA 2.0 (2022–2025)** — *Commercial National Security Algorithm Suite 2.0 and Quantum Computing FAQ* (AES-256, SHA-384/512, ML-KEM-1024, ML-DSA-87).
15. **Bennett, C. H., & Brassard, G. (1984)** — *Quantum Cryptography: Public Key Distribution and Coin Tossing (BB84)*; **Shor, P. W., & Preskill, J. (2000)** — *Simple Proof of Security of the BB84 Quantum Key Distribution Protocol*, Phys. Rev. Lett. 85, 441 (QBER 11% 安全界限).
