package cryptoagility

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"errors"
	"fmt"
	"sync"
)

// SignatureProvider abstracts enterprise digital signatures so QSAFE NEVER rolls
// its own cryptographic primitives (Red Line 1).
//
// Built-in default: ECDSA-P384 (Go 1.26 FIPS 140-3 validated crypto/ecdsa + SHA-384).
// External PQC slot: register a FIPS-validated ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)
// provider (e.g., via OpenSSL 3.5+ FIPS Provider or future Go stdlib crypto/mldsa).
type SignatureProvider interface {
	Algorithm() string
	Standard() string
	FIPSValidated() bool
	GenerateKeyPair() (pubKey []byte, privKey []byte, err error)
	Sign(privKey, message []byte) ([]byte, error)
	Verify(pubKey, message, sig []byte) bool
}

var (
	sigRegistryMu sync.RWMutex
	sigRegistry   = map[string]SignatureProvider{
		"ECDSA-P384": ECDSAP384FIPSProvider{},
	}
)

// RegisterSignatureProvider registers an externally audited / FIPS-validated
// signature provider (such as ML-DSA-65 / ML-DSA-87 / SLH-DSA-SHAKE-256f).
func RegisterSignatureProvider(p SignatureProvider) error {
	if p == nil || p.Algorithm() == "" {
		return errors.New("cryptoagility: invalid signature provider")
	}
	if !p.FIPSValidated() {
		return fmt.Errorf("cryptoagility: refusing unvalidated signature provider %q (Roll-Your-Own Crypto prohibited)", p.Algorithm())
	}
	sigRegistryMu.Lock()
	defer sigRegistryMu.Unlock()
	sigRegistry[p.Algorithm()] = p
	return nil
}

// GetSignatureProvider looks up a registered FIPS-validated signature provider.
func GetSignatureProvider(alg string) (SignatureProvider, error) {
	sigRegistryMu.RLock()
	defer sigRegistryMu.RUnlock()
	p, ok := sigRegistry[alg]
	if !ok {
		return nil, fmt.Errorf("cryptoagility: signature provider %q not registered", alg)
	}
	return p, nil
}

// ECDSAP384FIPSProvider implements CNSA-aligned ECDSA P-384 + SHA-384 using Go 1.26's
// native FIPS 140-3 validated standard library.
type ECDSAP384FIPSProvider struct{}

func (ECDSAP384FIPSProvider) Algorithm() string  { return "ECDSA-P384" }
func (ECDSAP384FIPSProvider) Standard() string   { return "NIST FIPS 186-5 / FIPS 140-3 (Go stdlib)" }
func (ECDSAP384FIPSProvider) FIPSValidated() bool { return true }

func (ECDSAP384FIPSProvider) GenerateKeyPair() ([]byte, []byte, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	privDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	return pubDER, privDER, nil
}

func (ECDSAP384FIPSProvider) Sign(privKey, message []byte) ([]byte, error) {
	priv, err := x509.ParseECPrivateKey(privKey)
	if err != nil {
		return nil, err
	}
	digest := sha512.Sum384(message)
	return ecdsa.SignASN1(rand.Reader, priv, digest[:])
}

func (ECDSAP384FIPSProvider) Verify(pubKey, message, sig []byte) bool {
	anyPub, err := x509.ParsePKIXPublicKey(pubKey)
	if err != nil {
		return false
	}
	ecPub, ok := anyPub.(*ecdsa.PublicKey)
	if !ok {
		return false
	}
	digest := sha512.Sum384(message)
	return ecdsa.VerifyASN1(ecPub, digest[:], sig)
}
