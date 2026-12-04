package qsafesdk

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"qsafe/pkg/cryptoagility"
	"qsafe/pkg/memsec"
	"qsafe/pkg/protocol"
	"qsafe/pkg/qkd014"
)

type cachedSessionKey struct {
	keyBuf    *memsec.LockedBuffer
	keyID     string
	qkdOK     bool
	expiresAt time.Time
	uses      int
}

// QuantumSafeDialer provides transparent Quantum-Safe HTTP/gRPC transport for
// enterprise microservices. It completely hides ETSI GS QKD 014 enc_keys/dec_keys,
// Hybrid TLS 1.3 (X25519MLKEM768), Triple-Hybrid KDF binding, automatic DEGRADED_QKD
// failover, and optional high-throughput Session Key caching & rotation.
type QuantumSafeDialer struct {
	kmeClient    *qkd014.Client
	peerSAEID    string
	agility      *cryptoagility.Engine
	httpClient   *http.Client
	maxRetries   int

	cacheMu      sync.Mutex
	cacheEnabled bool
	cacheTTL     time.Duration
	cacheMaxUses int
	cached       *cachedSessionKey
}

// EnableSessionCaching activates high-throughput QKD/PQC session key caching in
// OS-locked RAM with automatic TTL and request-count rotation, eliminating per-request
// KME RTT overhead for high-QPS enterprise microservices.
func (d *QuantumSafeDialer) EnableSessionCaching(ttl time.Duration, maxRequests int) {
	d.cacheMu.Lock()
	defer d.cacheMu.Unlock()
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	if maxRequests <= 0 {
		maxRequests = 10000
	}
	d.cacheEnabled = true
	d.cacheTTL = ttl
	d.cacheMaxUses = maxRequests
}

// Close zeroizes any cached session key held in OS-locked RAM.
func (d *QuantumSafeDialer) Close() {
	d.cacheMu.Lock()
	defer d.cacheMu.Unlock()
	if d.cached != nil && d.cached.keyBuf != nil {
		d.cached.keyBuf.Destroy()
		d.cached = nil
	}
}

// NewQuantumSafeDialer creates a transparent Quantum-Safe client dialer.
func NewQuantumSafeDialer(kmeClient *qkd014.Client, peerSAEID string, agility *cryptoagility.Engine, targetTLSCfg *tls.Config) *QuantumSafeDialer {
	return &QuantumSafeDialer{
		kmeClient: kmeClient,
		peerSAEID: peerSAEID,
		agility:   agility,
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig:   targetTLSCfg,
				ForceAttemptHTTP2: true,
			},
		},
		maxRetries: 2,
	}
}

// EstablishedChannel holds the negotiated Triple-Hybrid session key and metadata.
type EstablishedChannel struct {
	Response      *http.Response
	QKDKeyID      string
	QKDIncluded   bool
	TLSCurve      string
	AgilityState  cryptoagility.AgilityState
	SessionKey    []byte // Caller must memsec.Zeroize after use
}

// DoQuantumSafe executes an HTTP request over Hybrid TLS 1.3 (X25519MLKEM768),
// injects ONLY the QKD key_ID in X-QKD-Key-ID (never the raw key), and derives a
// Triple-Hybrid session key bound to the TLS 1.3 connection. If QKD is unavailable
// or depleted, it seamlessly degrades to PQC+Classic without failing the request.
func (d *QuantumSafeDialer) DoQuantumSafe(ctx context.Context, req *http.Request) (*EstablishedChannel, error) {
	var qkdKey []byte
	var qkdKeyID string
	var qkdOK bool

	// Step 1: Resolve a QKD key — either from OS-locked Session Cache (high-QPS mode)
	// or by fetching a fresh 256-bit QKD key from the local Master KME.
	if d.kmeClient != nil {
		if cachedKey, cachedID, hit := d.tryCachedQKDKey(); hit {
			qkdKey = cachedKey
			qkdKeyID = cachedID
			qkdOK = true
		} else {
			for attempt := 0; attempt <= d.maxRetries; attempt++ {
				keys, err := d.kmeClient.GetEncKeys(ctx, d.peerSAEID, 1, 256)
				if err == nil && len(keys) > 0 {
					raw, decErr := qkd014.DecodeKeyMaterial(keys[0].KeyBase64)
					if decErr == nil {
						qkdKey = raw
						qkdKeyID = keys[0].KeyID
						qkdOK = true
						d.storeCachedQKDKey(raw, qkdKeyID)
						if d.agility != nil {
							d.agility.UpdateQKDHealth(true, "sdk_enc_keys_ok")
						}
						break
					}
				}
				time.Sleep(15 * time.Millisecond)
			}
		}
	}
	if !qkdOK && d.agility != nil {
		d.agility.UpdateQKDHealth(false, "sdk_enc_keys_unavailable_auto_failover")
	}
	defer memsec.Zeroize(qkdKey)

	// Step 2: Send ONLY key_ID (metadata) over the Hybrid TLS 1.3 channel.
	if qkdOK {
		req.Header.Set("X-QKD-Key-ID", qkdKeyID)
		req.Header.Set("X-QSAFE-Mode", string(cryptoagility.StateOptimal))
	} else {
		req.Header.Set("X-QSAFE-Mode", string(cryptoagility.StateDegradedQKD))
	}

	resp, err := d.httpClient.Do(req.WithContext(ctx))
	if err != nil {
		return nil, err
	}

	// Step 3: Bind QKD key + live TLS 1.3 X25519MLKEM768 ExportKeyingMaterial.
	hashAlg := "SHA3-256"
	state := cryptoagility.StateOptimal
	if d.agility != nil {
		pol := d.agility.Policy()
		hashAlg = pol.KDFHash
		state = d.agility.State()
	}
	if !qkdOK {
		state = cryptoagility.StateDegradedQKD
	}

	var sessionKey []byte
	tlsCurve := "PLAIN"
	if resp.TLS != nil {
		tlsCurve = resp.TLS.CurveID.String()
		sessionKey, err = protocol.BindQKDToTLS13Session(*resp.TLS, qkdKey, qkdKeyID, hashAlg)
		if err != nil {
			resp.Body.Close()
			return nil, err
		}
	}

	return &EstablishedChannel{
		Response:     resp,
		QKDKeyID:     qkdKeyID,
		QKDIncluded:  qkdOK,
		TLSCurve:     tlsCurve,
		AgilityState: state,
		SessionKey:   sessionKey,
	}, nil
}

func (d *QuantumSafeDialer) tryCachedQKDKey() ([]byte, string, bool) {
	d.cacheMu.Lock()
	defer d.cacheMu.Unlock()
	if !d.cacheEnabled || d.cached == nil || d.cached.keyBuf == nil {
		return nil, "", false
	}
	if time.Now().After(d.cached.expiresAt) || d.cached.uses >= d.cacheMaxUses {
		d.cached.keyBuf.Destroy()
		d.cached = nil
		return nil, "", false
	}
	cp, ok := d.cached.keyBuf.BytesCopy()
	if !ok {
		return nil, "", false
	}
	d.cached.uses++
	return cp, d.cached.keyID, true
}

func (d *QuantumSafeDialer) storeCachedQKDKey(raw []byte, keyID string) {
	d.cacheMu.Lock()
	defer d.cacheMu.Unlock()
	if !d.cacheEnabled || len(raw) == 0 {
		return
	}
	if d.cached != nil && d.cached.keyBuf != nil {
		d.cached.keyBuf.Destroy()
	}
	d.cached = &cachedSessionKey{
		keyBuf:    memsec.NewLockedBuffer(raw),
		keyID:     keyID,
		qkdOK:     true,
		expiresAt: time.Now().Add(d.cacheTTL),
		uses:      1,
	}
}

// QuantumEnvelope represents a database TDE / Data-at-Rest encrypted record using
// AES-256-GCM with ML-KEM + QKD Triple-Hybrid key wrapping.
type QuantumEnvelope struct {
	Algorithm      string `json:"algorithm"`       // AES-256-GCM
	KEMAlgorithm   string `json:"kem_algorithm"`   // ML-KEM-768 / ML-KEM-1024 / HQC-256
	QKDKeyID       string `json:"qkd_key_id,omitempty"`
	QKDIncluded    bool   `json:"qkd_included"`
	KEMCiphertext  string `json:"kem_ciphertext"`  // Base64 PQC KEM ciphertext
	Salt           string `json:"salt"`            // Base64 HKDF salt
	Nonce          string `json:"nonce"`           // Base64 96-bit GCM nonce
	Ciphertext     string `json:"ciphertext"`      // Base64 AES-256-GCM ciphertext + tag
}

// QuantumKeyProvider implements transparent Data-at-Rest / Database TDE encryption
// (AES-256-GCM + ML-KEM Key Wrapping + optional QKD physical entropy mixing).
type QuantumKeyProvider struct {
	agility   *cryptoagility.Engine
	kmeClient *qkd014.Client
	peerSAEID string
	encapKey  []byte
	decapKey  *memsec.LockedBuffer
	kemName   string
}

// NewQuantumKeyProvider initializes a TDE / Envelope Encryption provider using the
// active PQC KEM from the Crypto-Agility Engine.
func NewQuantumKeyProvider(agility *cryptoagility.Engine, kmeClient *qkd014.Client, peerSAEID string) (*QuantumKeyProvider, error) {
	kem, _, _ := agility.ActiveProvider()
	ek, dk, err := kem.GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	lockedDK := memsec.NewLockedBuffer(dk)
	memsec.Zeroize(dk)
	return &QuantumKeyProvider{
		agility:   agility,
		kmeClient: kmeClient,
		peerSAEID: peerSAEID,
		encapKey:  ek,
		decapKey:  lockedDK,
		kemName:   kem.Name(),
	}, nil
}

// Close zeroizes the provider's PQC decapsulation private key in locked memory.
func (p *QuantumKeyProvider) Close() {
	if p.decapKey != nil {
		p.decapKey.Destroy()
	}
}

// EncryptEnvelope wraps a per-record Data Encryption Key (DEK) using active PQC KEM
// + QKD (if available) + HKDF, then encrypts plaintext with AES-256-GCM.
func (p *QuantumKeyProvider) EncryptEnvelope(ctx context.Context, plaintext, aad []byte) (*QuantumEnvelope, error) {
	kem, _, pol := p.agility.ActiveProvider()
	// If Crypto-Agility hot-swapped the KEM algorithm, rotate provider keypair automatically.
	if kem.Name() != p.kemName {
		ek, dk, err := kem.GenerateKeyPair()
		if err != nil {
			return nil, err
		}
		p.decapKey.Destroy()
		p.encapKey = ek
		p.decapKey = memsec.NewLockedBuffer(dk)
		memsec.Zeroize(dk)
		p.kemName = kem.Name()
	}

	pqcSS, kemCT, err := kem.Encapsulate(p.encapKey)
	if err != nil {
		return nil, err
	}
	defer memsec.Zeroize(pqcSS)

	var qkdKey []byte
	var qkdKeyID string
	if p.kmeClient != nil {
		if keys, err := p.kmeClient.GetEncKeys(ctx, p.peerSAEID, 1, 256); err == nil && len(keys) > 0 {
			if raw, err := qkd014.DecodeKeyMaterial(keys[0].KeyBase64); err == nil {
				qkdKey = raw
				qkdKeyID = keys[0].KeyID
			}
		}
	}
	defer memsec.Zeroize(qkdKey)

	salt := make([]byte, 32)
	_, _ = rand.Read(salt)

	dek, err := cryptoagility.DeriveTripleHybridKey(
		pol.KDFHash,
		salt,
		qkdKey,
		pqcSS,
		nil,
		"QSAFE-TDE-ENVELOPE-AES256GCM|"+kem.Name(),
		32,
	)
	if err != nil {
		return nil, err
	}
	defer memsec.Zeroize(dek)

	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	_, _ = rand.Read(nonce)
	ct := gcm.Seal(nil, nonce, plaintext, aad)

	return &QuantumEnvelope{
		Algorithm:     "AES-256-GCM",
		KEMAlgorithm:  kem.Name(),
		QKDKeyID:      qkdKeyID,
		QKDIncluded:   len(qkdKey) > 0,
		KEMCiphertext: base64.StdEncoding.EncodeToString(kemCT),
		Salt:          base64.StdEncoding.EncodeToString(salt),
		Nonce:         base64.StdEncoding.EncodeToString(nonce),
		Ciphertext:    base64.StdEncoding.EncodeToString(ct),
	}, nil
}

// DecryptEnvelope decapsulates the PQC KEM ciphertext, resolves the QKD key (when
// present) from the Slave KME using only key_ID, reconstructs the AES-256-GCM DEK,
// and decrypts the record.
func (p *QuantumKeyProvider) DecryptEnvelope(ctx context.Context, env *QuantumEnvelope, aad []byte, slaveKME *qkd014.Client, masterSAEID string) ([]byte, error) {
	kem, _, pol := p.agility.ActiveProvider()
	if env.KEMAlgorithm != p.kemName {
		return nil, fmt.Errorf("sdk: envelope encrypted with %s, active keypair is %s", env.KEMAlgorithm, p.kemName)
	}
	dk, ok := p.decapKey.BytesCopy()
	if !ok {
		return nil, errors.New("sdk: provider decapsulation key has been zeroized")
	}
	defer memsec.Zeroize(dk)

	kemCT, err := base64.StdEncoding.DecodeString(env.KEMCiphertext)
	if err != nil {
		return nil, err
	}
	pqcSS, err := kem.Decapsulate(dk, kemCT)
	if err != nil {
		return nil, err
	}
	defer memsec.Zeroize(pqcSS)

	var qkdKey []byte
	if env.QKDIncluded && env.QKDKeyID != "" {
		if slaveKME == nil {
			return nil, errors.New("sdk: slave KME client required to resolve QKD key_ID")
		}
		keys, err := slaveKME.GetDecKeys(ctx, masterSAEID, []string{env.QKDKeyID})
		if err != nil || len(keys) == 0 {
			return nil, fmt.Errorf("sdk: failed to fetch QKD dec_key %s: %w", env.QKDKeyID, err)
		}
		qkdKey, err = qkd014.DecodeKeyMaterial(keys[0].KeyBase64)
		if err != nil {
			return nil, err
		}
	}
	defer memsec.Zeroize(qkdKey)

	salt, err := base64.StdEncoding.DecodeString(env.Salt)
	if err != nil {
		return nil, err
	}
	nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil {
		return nil, err
	}
	ct, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return nil, err
	}

	dek, err := cryptoagility.DeriveTripleHybridKey(
		pol.KDFHash,
		salt,
		qkdKey,
		pqcSS,
		nil,
		"QSAFE-TDE-ENVELOPE-AES256GCM|"+env.KEMAlgorithm,
		32,
	)
	if err != nil {
		return nil, err
	}
	defer memsec.Zeroize(dek)

	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nonce, ct, aad)
}
