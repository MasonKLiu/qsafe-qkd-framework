package qkd004

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// VendorProfile encodes vendor-specific ETSI GS QKD 014 interoperability quirks
// (Red Line 3: ID Quantique Cerberis XGR, Toshiba QKD, Generic ETSI-014).
type VendorProfile struct {
	Name              string
	CustomHeaders     map[string]string
	MaxRetries429     int
	RetryBackoff      time.Duration
	Treat400AsEmpty   bool // Some appliances return HTTP 400 when pool is momentarily empty
}

var (
	ProfileGenericETSI014 = VendorProfile{
		Name:          "ETSI-Generic-014",
		MaxRetries429: 2,
		RetryBackoff:  50 * time.Millisecond,
	}
	ProfileIDQuantiqueCerberis = VendorProfile{
		Name:            "IDQuantique-Cerberis-XGR",
		CustomHeaders:   map[string]string{"Accept": "application/json"},
		MaxRetries429:   3,
		RetryBackoff:    100 * time.Millisecond,
		Treat400AsEmpty: false,
	}
	ProfileToshibaQKD = VendorProfile{
		Name:            "Toshiba-QKD-Multiplexed",
		CustomHeaders:   map[string]string{"Accept": "application/json"},
		MaxRetries429:   3,
		RetryBackoff:    100 * time.Millisecond,
		Treat400AsEmpty: true,
	}
)

// VendorHardwareConfig configures a real physical QKD appliance driver
// (compatible with ID Quantique Cerberis XGR, Toshiba QKD, QNu Armos, and
// any vendor exposing an ETSI GS QKD 014 / 004 HTTPS+mTLS interface).
type VendorHardwareConfig struct {
	VendorName      string        // e.g., "IDQuantique-Cerberis", "Toshiba-QKD", "ETSI-Generic"
	Profile         VendorProfile // Optional vendor IOP profile (defaults to ProfileGenericETSI014)
	LinkID          string        // Logical link ID for SDN telemetry
	EndpointURL     string        // e.g., "https://10.10.0.10:8443"
	TargetPeerSAEID string        // Peer SAE ID registered on the physical KME
	CACertPath      string        // Root CA PEM for verifying hardware appliance cert
	ClientCertPath  string        // Local SAE X.509 mTLS certificate PEM
	ClientKeyPath   string        // Local SAE X.509 mTLS private key PEM
	TLSConfig       *tls.Config   // Optional pre-built tls.Config (overrides PEM paths when set)
	RequestTimeout  time.Duration // Default 5s
	DistanceKm      float64       // Physical fiber distance for telemetry annotation
}

// VendorHardwareDriver implements qkd004.Driver backed by a real physical QKD
// hardware terminal over mTLS (TLS 1.3 X25519MLKEM768).
type VendorHardwareDriver struct {
	cfg        VendorHardwareConfig
	httpClient *http.Client

	mu        sync.RWMutex
	sessions  map[string]QoS
	telemetry LinkTelemetry
	seq       uint64
}

// NewVendorHardwareDriver initializes a production hardware driver with mTLS.
func NewVendorHardwareDriver(cfg VendorHardwareConfig) (*VendorHardwareDriver, error) {
	if strings.TrimSpace(cfg.EndpointURL) == "" {
		return nil, errors.New("qkd004: vendor EndpointURL is required")
	}
	if cfg.TargetPeerSAEID == "" {
		return nil, errors.New("qkd004: vendor TargetPeerSAEID is required")
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = 5 * time.Second
	}
	if cfg.LinkID == "" {
		cfg.LinkID = "HW-" + cfg.VendorName
	}
	if cfg.Profile.Name == "" {
		cfg.Profile = ProfileGenericETSI014
	}
	if cfg.Profile.RetryBackoff <= 0 {
		cfg.Profile.RetryBackoff = 50 * time.Millisecond
	}

	tlsCfg := cfg.TLSConfig
	if tlsCfg == nil {
		var err error
		tlsCfg, err = loadHardwareMTLS(cfg.CACertPath, cfg.ClientCertPath, cfg.ClientKeyPath)
		if err != nil {
			return nil, fmt.Errorf("qkd004: load vendor mTLS certs: %w", err)
		}
	}

	return &VendorHardwareDriver{
		cfg: cfg,
		httpClient: &http.Client{
			Timeout: cfg.RequestTimeout,
			Transport: &http.Transport{
				TLSClientConfig:   tlsCfg,
				ForceAttemptHTTP2: true,
			},
		},
		sessions: make(map[string]QoS),
		telemetry: LinkTelemetry{
			LinkID:             cfg.LinkID,
			DistanceKm:         cfg.DistanceKm,
			AttenuationDBPerKm: 0.20,
			TotalLossDB:        cfg.DistanceKm * 0.20,
			UpdatedAt:          time.Now().UTC(),
		},
	}, nil
}

func loadHardwareMTLS(caPath, certPath, keyPath string) (*tls.Config, error) {
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.SecP384r1MLKEM1024,
			tls.X25519,
		},
	}
	if caPath != "" {
		caPEM, err := os.ReadFile(caPath)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("invalid CA PEM")
		}
		tlsCfg.RootCAs = pool
	}
	if certPath != "" && keyPath != "" {
		cert, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return nil, err
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}
	return tlsCfg, nil
}

// OpenConnect validates connectivity to the physical QKD appliance via ETSI 014 /status
// and allocates a logical Key Stream ID (KSID).
func (d *VendorHardwareDriver) OpenConnect(ctx context.Context, _ string, _ string, qos QoS) (string, QoS, error) {
	if qos.KeyChunkSizeBytes <= 0 {
		qos.KeyChunkSizeBytes = 32
	}
	if err := d.refreshStatus(ctx); err != nil {
		return "", QoS{}, fmt.Errorf("qkd004: vendor appliance unreachable: %w", err)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.seq++
	ksid := fmt.Sprintf("hw-ksid-%s-%06d", d.cfg.LinkID, d.seq)
	d.sessions[ksid] = qos
	return ksid, qos, nil
}

type etsiEncReq struct {
	Number int `json:"number"`
	Size   int `json:"size"`
}

type etsiKeyResp struct {
	Keys []struct {
		KeyID string `json:"key_ID"`
		Key   string `json:"key"`
	} `json:"keys"`
}

type etsiStatusResp struct {
	StoredKeyCount int `json:"stored_key_count"`
	KeySize        int `json:"key_size"`
	LinkTelemetry  *struct {
		QBER       float64 `json:"qber"`
		KeyRateBPS float64 `json:"key_rate_bps"`
		FiberCut   bool    `json:"fiber_cut"`
	} `json:"link_telemetry,omitempty"`
}

// GetKey pulls a fresh quantum key chunk from the physical QKD appliance over mTLS.
func (d *VendorHardwareDriver) GetKey(ctx context.Context, ksid string, index uint64) (KeyChunk, error) {
	d.mu.RLock()
	qos, ok := d.sessions[ksid]
	d.mu.RUnlock()
	if !ok {
		return KeyChunk{}, ErrSessionNotFound
	}

	url := fmt.Sprintf("%s/api/v1/keys/%s/enc_keys", strings.TrimRight(d.cfg.EndpointURL, "/"), d.cfg.TargetPeerSAEID)
	payload, _ := json.Marshal(etsiEncReq{
		Number: 1,
		Size:   qos.KeyChunkSizeBytes * 8,
	})
	var resp *http.Response
	for attempt := 0; attempt <= d.cfg.Profile.MaxRetries429; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
		if err != nil {
			return KeyChunk{}, err
		}
		req.Header.Set("Content-Type", "application/json")
		for hk, hv := range d.cfg.Profile.CustomHeaders {
			req.Header.Set(hk, hv)
		}
		resp, err = d.httpClient.Do(req)
		if err != nil {
			d.markLinkDown()
			return KeyChunk{}, fmt.Errorf("%w: %v", ErrFiberCut, err)
		}
		if resp.StatusCode == http.StatusTooManyRequests && attempt < d.cfg.Profile.MaxRetries429 {
			resp.Body.Close()
			time.Sleep(d.cfg.Profile.RetryBackoff)
			continue
		}
		break
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusServiceUnavailable || resp.StatusCode == http.StatusTooManyRequests {
		d.markLinkDown()
		return KeyChunk{}, ErrRateLimited
	}
	if resp.StatusCode == http.StatusBadRequest && d.cfg.Profile.Treat400AsEmpty {
		return KeyChunk{}, ErrRateLimited
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return KeyChunk{}, fmt.Errorf("qkd004: vendor enc_keys HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var parsed etsiKeyResp
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return KeyChunk{}, err
	}
	if len(parsed.Keys) == 0 {
		return KeyChunk{}, ErrRateLimited
	}
	raw, err := base64.StdEncoding.DecodeString(parsed.Keys[0].Key)
	if err != nil {
		return KeyChunk{}, fmt.Errorf("qkd004: invalid base64 key from hardware: %w", err)
	}

	d.mu.Lock()
	d.telemetry.FiberCut = false
	d.telemetry.UpdatedAt = time.Now().UTC()
	d.mu.Unlock()

	return KeyChunk{
		KeyID:     parsed.Keys[0].KeyID,
		Index:     index,
		Material:  raw,
		Timestamp: time.Now().UTC(),
	}, nil
}

func (d *VendorHardwareDriver) refreshStatus(ctx context.Context) error {
	url := fmt.Sprintf("%s/api/v1/keys/%s/status", strings.TrimRight(d.cfg.EndpointURL, "/"), d.cfg.TargetPeerSAEID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := d.httpClient.Do(req)
	if err != nil {
		d.markLinkDown()
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status HTTP %d", resp.StatusCode)
	}
	var st etsiStatusResp
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		return err
	}

	d.mu.Lock()
	d.telemetry.FiberCut = false
	d.telemetry.UpdatedAt = time.Now().UTC()
	if st.LinkTelemetry != nil {
		d.telemetry.QBER = st.LinkTelemetry.QBER
		d.telemetry.KeyRateBPS = st.LinkTelemetry.KeyRateBPS
		d.telemetry.FiberCut = st.LinkTelemetry.FiberCut
	}
	d.mu.Unlock()
	return nil
}

func (d *VendorHardwareDriver) markLinkDown() {
	d.mu.Lock()
	d.telemetry.FiberCut = true
	d.telemetry.KeyRateBPS = 0
	d.telemetry.UpdatedAt = time.Now().UTC()
	d.mu.Unlock()
}

func (d *VendorHardwareDriver) Close(_ context.Context, ksid string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.sessions, ksid)
	return nil
}

func (d *VendorHardwareDriver) Telemetry() LinkTelemetry {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.telemetry
}
