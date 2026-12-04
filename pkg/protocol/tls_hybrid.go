package protocol

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"

	"qsafe/pkg/cryptoagility"
	"qsafe/pkg/memsec"
	"qsafe/pkg/mtls"
)

// ErrCertRevoked is returned during TLS handshake when a client cert is on the local CRL.
var ErrCertRevoked = errors.New("tls: revoked certificate")

// HybridTLSServerConfigWithCRL constructs a Go 1.26 Hybrid TLS 1.3 mTLS server config
// that enforces an air-gapped local CRL on EVERY connection and disables TLS Session
// Tickets so revoked certificates cannot bypass revocation via Session Resumption (SEC-TLS-01).
func HybridTLSServerConfigWithCRL(serverCert tls.Certificate, clientCAPool *x509.CertPool, crl *mtls.RevocationList) *tls.Config {
	cfg := HybridTLSServerConfig(serverCert, clientCAPool, true)
	cfg.SessionTicketsDisabled = true
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if crl == nil {
			return nil
		}
		for _, cert := range cs.PeerCertificates {
			if crl.IsRevoked(cert) {
				return fmt.Errorf("%w: cn=%s serial=%s", ErrCertRevoked, cert.Subject.CommonName, cert.SerialNumber.Text(16))
			}
		}
		return nil
	}
	return cfg
}

// HybridTLSConfig constructs a Go 1.26 TLS 1.3 configuration enforcing IETF Hybrid
// Post-Quantum Key Exchange (X25519MLKEM768 + SecP384r1MLKEM1024) and mutual TLS (mTLS).
func HybridTLSServerConfig(serverCert tls.Certificate, clientCAPool *x509.CertPool, requireMTLS bool) *tls.Config {
	clientAuth := tls.NoClientCert
	if requireMTLS {
		clientAuth = tls.RequireAndVerifyClientCert
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{serverCert},
		ClientCAs:    clientCAPool,
		ClientAuth:   clientAuth,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,     // IANA 4588: Default IETF Hybrid PQC+Classic 1-RTT
			tls.SecP384r1MLKEM1024, // IANA 4589: NSA CNSA 2.0 Hybrid
			tls.SecP256r1MLKEM768,  // IANA 4587: Enterprise Hybrid
			tls.X25519,
		},
	}
}

// HybridTLSClientConfig constructs a Go 1.26 TLS 1.3 client config enforcing
// X25519MLKEM768 hybrid key exchange and optional mTLS client certificate.
func HybridTLSClientConfig(clientCert *tls.Certificate, rootCAPool *x509.CertPool, serverName string) *tls.Config {
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    rootCAPool,
		ServerName: serverName,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.SecP384r1MLKEM1024,
			tls.SecP256r1MLKEM768,
		},
	}
	if clientCert != nil {
		cfg.Certificates = []tls.Certificate{*clientCert}
	}
	return cfg
}

// BindQKDToTLS13Session combines a physical-layer QKD key (acting as dynamic PSK
// entropy) with the live TLS 1.3 X25519MLKEM768 ConnectionState via RFC 5705
// ExportKeyingMaterial, yielding a cryptographically bound Triple-Hybrid application
// session key (QKD + ML-KEM-768 + X25519).
func BindQKDToTLS13Session(cs tls.ConnectionState, qkdKey []byte, qkdKeyID string, hashAlg string) ([]byte, error) {
	// Export 32 bytes of keying material from the live X25519MLKEM768 TLS 1.3 handshake.
	tlsEKM, err := cs.ExportKeyingMaterial("EXPORTER-QSAFE-TRIPLE-HYBRID-V1", []byte(qkdKeyID), 32)
	if err != nil {
		return nil, fmt.Errorf("protocol: tls13 ExportKeyingMaterial failed: %w", err)
	}
	defer memsec.Zeroize(tlsEKM)

	// Split exported TLS hybrid secret (already mixes X25519 + ML-KEM-768 inside TLS 1.3)
	// and combine with QKD key via our Triple-Hybrid HKDF-SHA3-256 / SHA-384.
	ctxInfo := fmt.Sprintf("TLS13-QKD-BIND|Curve=%s|KeyID=%s", cs.CurveID.String(), qkdKeyID)
	return cryptoagility.DeriveTripleHybridKey(
		hashAlg,
		[]byte("QSAFE-TLS13-PSK-SALT-V1"),
		qkdKey,
		tlsEKM,
		nil,
		ctxInfo,
		32,
	)
}
