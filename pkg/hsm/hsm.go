package hsm

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"qsafe/pkg/memsec"
)

// Provider abstracts Enterprise Hardware Security Modules (PKCS#11 / KMIP) and
// Cloud/Vault KMS (HashiCorp Vault Transit Engine) so KEKs never live unprotected
// in application memory (Gap 2).
type Provider interface {
	Name() string
	WrapKey(ctx context.Context, keyName string, plaintextKey []byte) (wrappedCiphertext string, version int, err error)
	UnwrapKey(ctx context.Context, keyName string, wrappedCiphertext string) (plaintextKey []byte, err error)
	RotateKEK(ctx context.Context, keyName string) (newVersion int, err error)
	Close()
}

// SoftLockedHSM is a FIPS-aligned software HSM backed by OS-locked RAM (VirtualLock/mlock)
// for single-node deployments, CI/CD, and offline air-gapped environments without an external Vault.
type SoftLockedHSM struct {
	mu   sync.RWMutex
	keks map[string][]*memsec.LockedBuffer // keyName -> versioned 256-bit KEKs
}

// NewSoftLockedHSM initializes an OS-locked in-memory HSM with versioned KEK rotation.
func NewSoftLockedHSM() *SoftLockedHSM {
	return &SoftLockedHSM{
		keks: make(map[string][]*memsec.LockedBuffer),
	}
}

func (s *SoftLockedHSM) Name() string { return "SoftLockedHSM (OS-Locked RAM AES-256-GCM)" }

func (s *SoftLockedHSM) ensureKEKLocked(keyName string) (int, *memsec.LockedBuffer, error) {
	versions := s.keks[keyName]
	if len(versions) == 0 {
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			return 0, nil, err
		}
		lb, err := memsec.AllocLocked(raw)
		memsec.Zeroize(raw)
		if err != nil {
			return 0, nil, err
		}
		s.keks[keyName] = []*memsec.LockedBuffer{lb}
		return 1, lb, nil
	}
	return len(versions), versions[len(versions)-1], nil
}

func (s *SoftLockedHSM) WrapKey(_ context.Context, keyName string, plaintextKey []byte) (string, int, error) {
	s.mu.Lock()
	ver, kekBuf, err := s.ensureKEKLocked(keyName)
	s.mu.Unlock()
	if err != nil {
		return "", 0, err
	}
	kek, ok := kekBuf.BytesCopy()
	if !ok {
		return "", 0, errors.New("hsm: KEK destroyed")
	}
	defer memsec.Zeroize(kek)

	block, err := aes.NewCipher(kek)
	if err != nil {
		return "", 0, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", 0, err
	}
	nonce := make([]byte, gcm.NonceSize())
	_, _ = rand.Read(nonce)
	ct := gcm.Seal(nonce, nonce, plaintextKey, []byte(fmt.Sprintf("qsafe-hsm:%s:v%d", keyName, ver)))
	return fmt.Sprintf("qsafe:v%d:%s", ver, base64.StdEncoding.EncodeToString(ct)), ver, nil
}

func (s *SoftLockedHSM) UnwrapKey(_ context.Context, keyName string, wrapped string) ([]byte, error) {
	parts := strings.SplitN(wrapped, ":", 3)
	if len(parts) != 3 || parts[0] != "qsafe" || !strings.HasPrefix(parts[1], "v") {
		return nil, errors.New("hsm: invalid wrapped ciphertext format")
	}
	var ver int
	if _, err := fmt.Sscanf(parts[1], "v%d", &ver); err != nil || ver <= 0 {
		return nil, errors.New("hsm: invalid KEK version")
	}

	s.mu.RLock()
	versions := s.keks[keyName]
	if ver > len(versions) {
		s.mu.RUnlock()
		return nil, fmt.Errorf("hsm: KEK %s v%d not found", keyName, ver)
	}
	kekBuf := versions[ver-1]
	s.mu.RUnlock()

	kek, ok := kekBuf.BytesCopy()
	if !ok {
		return nil, errors.New("hsm: KEK destroyed")
	}
	defer memsec.Zeroize(kek)

	raw, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(raw) < gcm.NonceSize() {
		return nil, errors.New("hsm: truncated wrapped key")
	}
	nonce, ct := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	return gcm.Open(nil, nonce, ct, []byte(fmt.Sprintf("qsafe-hsm:%s:v%d", keyName, ver)))
}

func (s *SoftLockedHSM) RotateKEK(_ context.Context, keyName string) (int, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return 0, err
	}
	lb, err := memsec.AllocLocked(raw)
	memsec.Zeroize(raw)
	if err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keks[keyName] = append(s.keks[keyName], lb)
	return len(s.keks[keyName]), nil
}

func (s *SoftLockedHSM) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, list := range s.keks {
		for _, lb := range list {
			lb.Destroy()
		}
	}
	s.keks = make(map[string][]*memsec.LockedBuffer)
}

// VaultTransitConfig configures a production HashiCorp Vault Transit Engine client.
type VaultTransitConfig struct {
	Address    string // e.g. "https://vault.corp.internal:8200"
	Token      string // Vault auth token (or short-lived K8s ServiceAccount token)
	MountPath  string // Default "transit"
	TLSConfig  *tls.Config
	Timeout    time.Duration
}

// VaultTransitHSM connects directly to HashiCorp Vault's Transit Secrets Engine
// over Hybrid TLS 1.3 so KEKs remain strictly inside Vault/HSM hardware boundaries.
type VaultTransitHSM struct {
	cfg    VaultTransitConfig
	client *http.Client
}

// NewVaultTransitHSM creates a production Vault Transit HSM client.
func NewVaultTransitHSM(cfg VaultTransitConfig) (*VaultTransitHSM, error) {
	if strings.TrimSpace(cfg.Address) == "" || strings.TrimSpace(cfg.Token) == "" {
		return nil, errors.New("hsm: vault address and token are required")
	}
	if cfg.MountPath == "" {
		cfg.MountPath = "transit"
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 5 * time.Second
	}
	return &VaultTransitHSM{
		cfg: cfg,
		client: &http.Client{
			Timeout: cfg.Timeout,
			Transport: &http.Transport{
				TLSClientConfig:   cfg.TLSConfig,
				ForceAttemptHTTP2: true,
			},
		},
	}, nil
}

func (v *VaultTransitHSM) Name() string { return "HashiCorp-Vault-Transit-HSM" }

func (v *VaultTransitHSM) doVault(ctx context.Context, method, path string, body any) (map[string]any, error) {
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	url := fmt.Sprintf("%s/v1/%s/%s", strings.TrimRight(v.cfg.Address, "/"), strings.Trim(v.cfg.MountPath, "/"), strings.TrimLeft(path, "/"))
	req, err := http.NewRequestWithContext(ctx, method, url, r)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Vault-Token", v.cfg.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := v.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("hsm vault HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var out struct {
		Data map[string]any `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return out.Data, nil
}

func (v *VaultTransitHSM) WrapKey(ctx context.Context, keyName string, plaintextKey []byte) (string, int, error) {
	data, err := v.doVault(ctx, http.MethodPost, "encrypt/"+keyName, map[string]string{
		"plaintext": base64.StdEncoding.EncodeToString(plaintextKey),
	})
	if err != nil {
		return "", 0, err
	}
	ct, _ := data["ciphertext"].(string)
	ver := 1
	if vf, ok := data["key_version"].(float64); ok {
		ver = int(vf)
	}
	return ct, ver, nil
}

func (v *VaultTransitHSM) UnwrapKey(ctx context.Context, keyName string, wrapped string) ([]byte, error) {
	data, err := v.doVault(ctx, http.MethodPost, "decrypt/"+keyName, map[string]string{
		"ciphertext": wrapped,
	})
	if err != nil {
		return nil, err
	}
	b64, _ := data["plaintext"].(string)
	return base64.StdEncoding.DecodeString(b64)
}

func (v *VaultTransitHSM) RotateKEK(ctx context.Context, keyName string) (int, error) {
	data, err := v.doVault(ctx, http.MethodPost, "keys/"+keyName+"/rotate", nil)
	if err != nil {
		return 0, err
	}
	if vf, ok := data["latest_version"].(float64); ok {
		return int(vf), nil
	}
	return 0, nil
}

func (v *VaultTransitHSM) Close() {}
