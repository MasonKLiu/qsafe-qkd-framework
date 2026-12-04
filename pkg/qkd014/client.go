package qkd014

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"qsafe/pkg/kms"
)

// Client is a standards-compliant ETSI GS QKD 014 HTTPS (mTLS) client.
type Client struct {
	baseURL    string
	httpClient *http.Client
}

// NewClient creates an ETSI GS QKD 014 client configured with Hybrid TLS 1.3 + mTLS.
func NewClient(baseURL string, tlsCfg *tls.Config) *Client {
	return &Client{
		baseURL: strings.TrimRight(baseURL, "/"),
		httpClient: &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig:   tlsCfg,
				ForceAttemptHTTP2: true,
			},
		},
	}
}

// Status queries GET /api/v1/keys/{slaveSAEID}/status.
func (c *Client) Status(ctx context.Context, slaveSAEID string) (*kms.PoolStatus, error) {
	url := fmt.Sprintf("%s/api/v1/keys/%s/status", c.baseURL, slaveSAEID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("qkd014 status HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var st kms.PoolStatus
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		return nil, err
	}
	return &st, nil
}

// GetEncKeys calls POST /api/v1/keys/{slaveSAEID}/enc_keys and returns decoded key bytes + key_IDs.
func (c *Client) GetEncKeys(ctx context.Context, slaveSAEID string, number, sizeBits int) ([]kms.DeliveredKey, error) {
	url := fmt.Sprintf("%s/api/v1/keys/%s/enc_keys", c.baseURL, slaveSAEID)
	payload, _ := json.Marshal(EncKeysRequest{Number: number, Size: sizeBits})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("qkd014 enc_keys HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var container KeyContainer
	if err := json.NewDecoder(resp.Body).Decode(&container); err != nil {
		return nil, err
	}
	return container.Keys, nil
}

// GetDecKeys calls POST /api/v1/keys/{masterSAEID}/dec_keys with key_IDs received from Master SAE.
func (c *Client) GetDecKeys(ctx context.Context, masterSAEID string, keyIDs []string) ([]kms.DeliveredKey, error) {
	url := fmt.Sprintf("%s/api/v1/keys/%s/dec_keys", c.baseURL, masterSAEID)
	items := make([]KeyIDItem, 0, len(keyIDs))
	for _, id := range keyIDs {
		items = append(items, KeyIDItem{KeyID: id})
	}
	payload, _ := json.Marshal(DecKeysRequest{KeyIDs: items})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("qkd014 dec_keys HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var container KeyContainer
	if err := json.NewDecoder(resp.Body).Decode(&container); err != nil {
		return nil, err
	}
	return container.Keys, nil
}

// DecodeKeyMaterial decodes a Base64 ETSI GS QKD 014 key string into raw bytes.
func DecodeKeyMaterial(b64 string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(b64)
}
