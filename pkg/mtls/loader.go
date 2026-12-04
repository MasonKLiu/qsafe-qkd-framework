package mtls

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
	"sync"
)

// ReloadableCertManager loads enterprise PKI certificates from PEM files (e.g.,
// Kubernetes cert-manager / SPIFFE CSI mounts) and supports zero-downtime hot-reload
// via tls.Config.GetCertificate / GetClientCertificate (Gap 2).
type ReloadableCertManager struct {
	mu       sync.RWMutex
	certPath string
	keyPath  string
	caPath   string
	cert     *tls.Certificate
	caPool   *x509.CertPool
}

// NewReloadableCertManager loads initial cert, key, and CA bundle from disk.
func NewReloadableCertManager(caPath, certPath, keyPath string) (*ReloadableCertManager, error) {
	m := &ReloadableCertManager{
		certPath: certPath,
		keyPath:  keyPath,
		caPath:   caPath,
	}
	if err := m.Reload(); err != nil {
		return nil, err
	}
	return m, nil
}

// Reload atomically re-reads the certificate and private key from disk without dropping connections.
func (m *ReloadableCertManager) Reload() error {
	c, err := tls.LoadX509KeyPair(m.certPath, m.keyPath)
	if err != nil {
		return err
	}
	var pool *x509.CertPool
	if m.caPath != "" {
		pemBytes, err := os.ReadFile(m.caPath)
		if err != nil {
			return err
		}
		pool = x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return errors.New("mtls: invalid CA bundle PEM")
		}
	}
	m.mu.Lock()
	m.cert = &c
	if pool != nil {
		m.caPool = pool
	}
	m.mu.Unlock()
	return nil
}

// GetCertificate satisfies tls.Config.GetCertificate for zero-downtime server cert rotation.
func (m *ReloadableCertManager) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cert, nil
}

// GetClientCertificate satisfies tls.Config.GetClientCertificate for zero-downtime mTLS client rotation.
func (m *ReloadableCertManager) GetClientCertificate(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cert, nil
}

// CAPool returns the current Root CA pool.
func (m *ReloadableCertManager) CAPool() *x509.CertPool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.caPool
}
