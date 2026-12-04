package mtls

import (
	"crypto/x509"
	"math/big"
	"sync"
)

// RevocationList implements an air-gapped, thread-safe local Certificate Revocation
// List (CRL / Deny-List) for immediate mTLS SAE certificate revocation without
// external OCSP internet access (SEC-TLS-01).
type RevocationList struct {
	mu      sync.RWMutex
	revoked map[string]struct{}
}

// NewRevocationList creates an empty local CRL.
func NewRevocationList() *RevocationList {
	return &RevocationList{
		revoked: make(map[string]struct{}),
	}
}

// RevokeSerial immediately adds a certificate serial number to the deny-list.
func (r *RevocationList) RevokeSerial(serial *big.Int) {
	if r == nil || serial == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.revoked[serial.Text(16)] = struct{}{}
}

// RevokeCert immediately revokes the given X.509 certificate by serial number.
func (r *RevocationList) RevokeCert(cert *x509.Certificate) {
	if cert == nil {
		return
	}
	r.RevokeSerial(cert.SerialNumber)
}

// IsRevoked reports whether the given X.509 certificate has been revoked.
func (r *RevocationList) IsRevoked(cert *x509.Certificate) bool {
	if r == nil || cert == nil || cert.SerialNumber == nil {
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, found := r.revoked[cert.SerialNumber.Text(16)]
	return found
}
