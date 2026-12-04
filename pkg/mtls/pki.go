package mtls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"time"
)

// Bundle holds an ephemeral in-memory enterprise X.509 mTLS PKI
// (Root CA + signed server/client certificates for KMEs and SAEs).
type Bundle struct {
	CAPool  *x509.CertPool
	CACert  *x509.Certificate
	CAKey   *ecdsa.PrivateKey
	CAPEM   []byte
}

// NewEnterprisePKI creates a P-384 Root CA (CNSA-aligned classical anchor; ready for
// composite ML-DSA X.509 certificates as browsers/CAs finalize RFCs).
func NewEnterprisePKI(orgName string) (*Bundle, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{orgName},
			CommonName:   orgName + " Quantum-Safe Root CA",
		},
		NotBefore:             time.Now().Add(-5 * time.Minute),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)

	return &Bundle{
		CAPool: pool,
		CACert: cert,
		CAKey:  caKey,
		CAPEM:  caPEM,
	}, nil
}

// IssueLeafCert mints a signed X.509 certificate for a KME server or SAE client.
// The CommonName carries the SAE_ID or KME_ID so mTLS authenticates entity identity.
func (b *Bundle) IssueLeafCert(commonName string, dnsNames []string, ips []net.IP, isServer bool) (tls.Certificate, []byte, []byte, error) {
	leafKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	extUsage := []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	if isServer {
		extUsage = append(extUsage, x509.ExtKeyUsageServerAuth)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: b.CACert.Subject.Organization,
			CommonName:   commonName,
		},
		NotBefore:   time.Now().Add(-5 * time.Minute),
		NotAfter:    time.Now().Add(90 * 24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: extUsage,
		DNSNames:    dnsNames,
		IPAddresses: ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, b.CACert, &leafKey.PublicKey, b.CAKey)
	if err != nil {
		return tls.Certificate{}, nil, nil, fmt.Errorf("mtls: sign leaf cert %s: %w", commonName, err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return tls.Certificate{}, nil, nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, nil, nil, err
	}
	return tlsCert, certPEM, keyPEM, nil
}
