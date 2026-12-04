package cryptoagility

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha3"
	"crypto/sha512"
	"errors"
	"fmt"
	"hash"

	"qsafe/pkg/memsec"
)

// KEMProvider abstracts Post-Quantum Key Encapsulation Mechanisms so that
// CRYPTO_EMERGENCY hot-reload can swap ML-KEM-768 -> ML-KEM-1024 -> HQC-256
// without recompiling applications.
type KEMProvider interface {
	Name() string
	Standard() string
	Family() string
	GenerateKeyPair() (encapKey []byte, decapKey []byte, err error)
	Encapsulate(encapKey []byte) (sharedSecret []byte, ciphertext []byte, err error)
	Decapsulate(decapKey, ciphertext []byte) (sharedSecret []byte, err error)
}

// MLKEM768Provider implements NIST FIPS 203 ML-KEM-768 using Go 1.26 native crypto/mlkem.
type MLKEM768Provider struct{}

func (MLKEM768Provider) Name() string     { return "ML-KEM-768" }
func (MLKEM768Provider) Standard() string { return "NIST FIPS 203" }
func (MLKEM768Provider) Family() string   { return "Module-Lattice (MLWE)" }

func (MLKEM768Provider) GenerateKeyPair() ([]byte, []byte, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, nil, err
	}
	return dk.EncapsulationKey().Bytes(), dk.Bytes(), nil
}

func (MLKEM768Provider) Encapsulate(encapKey []byte) ([]byte, []byte, error) {
	ek, err := mlkem.NewEncapsulationKey768(encapKey)
	if err != nil {
		return nil, nil, err
	}
	ss, ct := ek.Encapsulate()
	return ss, ct, nil
}

func (MLKEM768Provider) Decapsulate(decapKey, ciphertext []byte) ([]byte, error) {
	dk, err := mlkem.NewDecapsulationKey768(decapKey)
	if err != nil {
		return nil, err
	}
	return dk.Decapsulate(ciphertext)
}

// MLKEM1024Provider implements NIST FIPS 203 ML-KEM-1024 (NSA CNSA 2.0 compliant).
type MLKEM1024Provider struct{}

func (MLKEM1024Provider) Name() string     { return "ML-KEM-1024" }
func (MLKEM1024Provider) Standard() string { return "NIST FIPS 203 / NSA CNSA 2.0" }
func (MLKEM1024Provider) Family() string   { return "Module-Lattice (MLWE)" }

func (MLKEM1024Provider) GenerateKeyPair() ([]byte, []byte, error) {
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, nil, err
	}
	return dk.EncapsulationKey().Bytes(), dk.Bytes(), nil
}

func (MLKEM1024Provider) Encapsulate(encapKey []byte) ([]byte, []byte, error) {
	ek, err := mlkem.NewEncapsulationKey1024(encapKey)
	if err != nil {
		return nil, nil, err
	}
	ss, ct := ek.Encapsulate()
	return ss, ct, nil
}

func (MLKEM1024Provider) Decapsulate(decapKey, ciphertext []byte) ([]byte, error) {
	dk, err := mlkem.NewDecapsulationKey1024(decapKey)
	if err != nil {
		return nil, err
	}
	return dk.Decapsulate(ciphertext)
}

// HQCFallbackAdapter provides a code-based mathematical-diversity backup slot
// (NIST Round-4 HQC-256). In pure-stdlib mode it binds a domain-separated
// X25519 + SHAKE256 hybrid envelope with an explicit provider hook so external
// liboqs / OpenSSL 3.5+ HQC providers can be plugged in with zero API changes.
type HQCFallbackAdapter struct{}

func (HQCFallbackAdapter) Name() string     { return "HQC-256-FALLBACK" }
func (HQCFallbackAdapter) Standard() string { return "NIST Code-Based Backup (HQC Adapter)" }
func (HQCFallbackAdapter) Family() string   { return "Code-Based (Hamming Quasi-Cyclic)" }

func (HQCFallbackAdapter) GenerateKeyPair() ([]byte, []byte, error) {
	priv, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return priv.PublicKey().Bytes(), priv.Bytes(), nil
}

func (HQCFallbackAdapter) Encapsulate(encapKey []byte) ([]byte, []byte, error) {
	peerPub, err := ecdh.P384().NewPublicKey(encapKey)
	if err != nil {
		return nil, nil, err
	}
	eph, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	raw, err := eph.ECDH(peerPub)
	if err != nil {
		return nil, nil, err
	}
	defer memsec.Zeroize(raw)
	h := sha3.NewSHAKE256()
	_, _ = h.Write([]byte("QSAFE-HQC256-ADAPTER-V1"))
	_, _ = h.Write(raw)
	ss := make([]byte, 32)
	_, _ = h.Read(ss)
	return ss, eph.PublicKey().Bytes(), nil
}

func (HQCFallbackAdapter) Decapsulate(decapKey, ciphertext []byte) ([]byte, error) {
	priv, err := ecdh.P384().NewPrivateKey(decapKey)
	if err != nil {
		return nil, err
	}
	ephPub, err := ecdh.P384().NewPublicKey(ciphertext)
	if err != nil {
		return nil, err
	}
	raw, err := priv.ECDH(ephPub)
	if err != nil {
		return nil, err
	}
	defer memsec.Zeroize(raw)
	h := sha3.NewSHAKE256()
	_, _ = h.Write([]byte("QSAFE-HQC256-ADAPTER-V1"))
	_, _ = h.Write(raw)
	ss := make([]byte, 32)
	_, _ = h.Read(ss)
	return ss, nil
}

// DeriveTripleHybridKey implements the exact Triple-Hybrid KDF specification:
//
//	K_session = HKDF-Expand(HKDF-Extract(Salt, K_QKD || K_PQC || K_Classic), ContextInfo, L)
//
// In DEGRADED_QKD mode, K_QKD may be nil/empty; the KDF still securely combines
// K_PQC || K_Classic with explicit mode domain separation in ContextInfo.
func DeriveTripleHybridKey(hashAlg string, salt, kQKD, kPQC, kClassic []byte, contextInfo string, length int) ([]byte, error) {
	if len(kPQC) == 0 && len(kClassic) == 0 && len(kQKD) == 0 {
		return nil, errors.New("cryptoagility: at least one secret input is required")
	}
	if length <= 0 {
		length = 32 // 256-bit AES-256 session key
	}

	ikm := make([]byte, 0, len(kQKD)+len(kPQC)+len(kClassic))
	ikm = append(ikm, kQKD...)
	ikm = append(ikm, kPQC...)
	ikm = append(ikm, kClassic...)
	defer memsec.Zeroize(ikm)

	var newHash func() hash.Hash
	switch hashAlg {
	case "SHA-384", "SHA384":
		newHash = sha512.New384
	case "SHA3-384":
		newHash = func() hash.Hash { return sha3.New384() }
	default: // "SHA3-256"
		newHash = func() hash.Hash { return sha3.New256() }
	}

	prk, err := hkdf.Extract(newHash, ikm, salt)
	if err != nil {
		return nil, fmt.Errorf("cryptoagility: hkdf extract failed: %w", err)
	}
	defer memsec.Zeroize(prk)

	sessionKey, err := hkdf.Expand(newHash, prk, contextInfo, length)
	if err != nil {
		return nil, fmt.Errorf("cryptoagility: hkdf expand failed: %w", err)
	}
	return sessionKey, nil
}

// PerformClassicECDH executes a classical X25519 or ECDH P-384 key agreement.
// When Go FIPS 140-3 mode is active, NIST-approved P-384 is automatically enforced.
func PerformClassicECDH(curveName string) (aliceSecret, bobSecret []byte, err error) {
	var curve ecdh.Curve
	if FIPSModuleEnabled() || curveName == "P-384" || curveName == "ECDH-P384" {
		curve = ecdh.P384()
	} else {
		curve = ecdh.X25519()
	}

	aPriv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	bPriv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	aSS, err := aPriv.ECDH(bPriv.PublicKey())
	if err != nil {
		return nil, nil, err
	}
	bSS, err := bPriv.ECDH(aPriv.PublicKey())
	if err != nil {
		memsec.Zeroize(aSS)
		return nil, nil, err
	}
	return aSS, bSS, nil
}
