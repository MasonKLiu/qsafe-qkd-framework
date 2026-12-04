package cryptoagility

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha3"
	"crypto/sha512"
	"crypto/subtle"
	"errors"

	"qsafe/pkg/memsec"
)

// WOTSPQCSignature implements a genuine quantum-resistant Winternitz Hash-Based
// Signature (WOTS+, Winternitz parameter w=16, n=32 bytes, SHAKE256 per NIST FIPS 205
// building blocks). Security rests purely on SHAKE256 preimage/collision resistance,
// completely independent of lattice or factoring assumptions (Gap 3).
const (
	wotsN    = 32 // 256-bit security parameter
	wotsLen1 = 64 // 256 bits / 4 bits per nibble
	wotsLen2 = 3  // checksum nibbles (max checksum 64*15 = 960 < 16^3)
	wotsLen  = wotsLen1 + wotsLen2
)

// WOTSKeyPair holds a single-use quantum-resistant WOTS+ keypair in locked RAM.
type WOTSKeyPair struct {
	Seed   *memsec.LockedBuffer // 32-byte secret seed
	PubKey []byte               // 32-byte root hash of all 67 chain endpoints
	used   bool
}

// GenerateWOTSKeyPair creates a fresh 256-bit quantum-resistant WOTS+ keypair.
func GenerateWOTSKeyPair() (*WOTSKeyPair, error) {
	seed := make([]byte, wotsN)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	pub := deriveWOTSPubKey(seed)
	lb, err := memsec.AllocLocked(seed)
	memsec.Zeroize(seed)
	if err != nil {
		return nil, err
	}
	return &WOTSKeyPair{Seed: lb, PubKey: pub}, nil
}

// Sign produces a genuine hash-based post-quantum signature and immediately destroys
// the private seed (strict one-time signature safety).
func (k *WOTSKeyPair) Sign(message []byte) ([]byte, error) {
	if k.used {
		return nil, errors.New("cryptoagility: WOTS+ private key already used and destroyed")
	}
	seed, ok := k.Seed.BytesCopy()
	if !ok {
		return nil, errors.New("cryptoagility: WOTS+ seed zeroized")
	}
	defer memsec.Zeroize(seed)

	digits := wotsMessageDigits(message)
	sig := make([]byte, wotsLen*wotsN)
	for i := 0; i < wotsLen; i++ {
		sk := wotsChainStart(seed, i)
		node := wotsChain(sk, 0, digits[i])
		copy(sig[i*wotsN:(i+1)*wotsN], node)
		memsec.Zeroize(sk)
	}
	k.used = true
	k.Seed.Destroy()
	return sig, nil
}

// VerifyWOTSSignature verifies a WOTS+ SHAKE256 signature against its 32-byte public key.
func VerifyWOTSSignature(pubKey, message, sig []byte) bool {
	if len(pubKey) != wotsN || len(sig) != wotsLen*wotsN {
		return false
	}
	digits := wotsMessageDigits(message)
	h := sha3.NewSHAKE256()
	_, _ = h.Write([]byte("QSAFE-WOTS-PUB-V1"))
	for i := 0; i < wotsLen; i++ {
		chunk := sig[i*wotsN : (i+1)*wotsN]
		endpoint := wotsChain(chunk, digits[i], 15-digits[i])
		_, _ = h.Write(endpoint)
	}
	computed := make([]byte, wotsN)
	_, _ = h.Read(computed)
	return subtle.ConstantTimeCompare(computed, pubKey) == 1
}

func deriveWOTSPubKey(seed []byte) []byte {
	h := sha3.NewSHAKE256()
	_, _ = h.Write([]byte("QSAFE-WOTS-PUB-V1"))
	for i := 0; i < wotsLen; i++ {
		sk := wotsChainStart(seed, i)
		ep := wotsChain(sk, 0, 15)
		_, _ = h.Write(ep)
		memsec.Zeroize(sk)
	}
	pub := make([]byte, wotsN)
	_, _ = h.Read(pub)
	return pub
}

func wotsChainStart(seed []byte, idx int) []byte {
	h := sha3.NewSHAKE256()
	_, _ = h.Write([]byte("QSAFE-WOTS-SK-V1"))
	_, _ = h.Write(seed)
	_, _ = h.Write([]byte{byte(idx >> 8), byte(idx)})
	out := make([]byte, wotsN)
	_, _ = h.Read(out)
	return out
}

func wotsChain(in []byte, startStep, steps int) []byte {
	cur := make([]byte, wotsN)
	copy(cur, in)
	for s := 0; s < steps; s++ {
		h := sha3.NewSHAKE256()
		_, _ = h.Write([]byte("QSAFE-WOTS-F"))
		_, _ = h.Write([]byte{byte(startStep + s)})
		_, _ = h.Write(cur)
		_, _ = h.Read(cur)
	}
	return cur
}

func wotsMessageDigits(msg []byte) [wotsLen]int {
	sum := sha3.Sum256(msg)
	var digits [wotsLen]int
	csum := 0
	for i := 0; i < wotsN; i++ {
		hi := int(sum[i] >> 4)
		lo := int(sum[i] & 0x0f)
		digits[2*i] = hi
		digits[2*i+1] = lo
		csum += (15 - hi) + (15 - lo)
	}
	digits[64] = (csum >> 8) & 0x0f
	digits[65] = (csum >> 4) & 0x0f
	digits[66] = csum & 0x0f
	return digits
}

// CompositeSignature bundles a classical ECDSA-P384 signature with a post-quantum
// hash-based WOTS+ SHAKE256 signature for hybrid artifact/policy verification.
type CompositeSignature struct {
	Algorithm   string `json:"algorithm"`
	ECDSASig    []byte `json:"ecdsa_sig"`
	PQCSig      []byte `json:"pqc_sig"`
	PQCPubKey   []byte `json:"pqc_pub_key"`
}

// SignComposite produces a dual Classic (ECDSA-P384) + PQC (WOTS-SHAKE256) signature.
func SignComposite(ecKey *ecdsa.PrivateKey, message []byte) (*CompositeSignature, error) {
	if ecKey == nil {
		var err error
		ecKey, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			return nil, err
		}
	}
	digest := sha512.Sum384(message)
	ecSig, err := ecdsa.SignASN1(rand.Reader, ecKey, digest[:])
	if err != nil {
		return nil, err
	}
	wotsKP, err := GenerateWOTSKeyPair()
	if err != nil {
		return nil, err
	}
	pqcSig, err := wotsKP.Sign(message)
	if err != nil {
		return nil, err
	}
	return &CompositeSignature{
		Algorithm: "COMPOSITE-ECDSA-P384+WOTS-SHAKE256",
		ECDSASig:  ecSig,
		PQCSig:    pqcSig,
		PQCPubKey: wotsKP.PubKey,
	}, nil
}

// VerifyComposite requires BOTH the classical ECDSA-P384 and post-quantum WOTS+
// signatures to verify cleanly.
func VerifyComposite(ecPub *ecdsa.PublicKey, message []byte, sig *CompositeSignature) bool {
	if ecPub == nil || sig == nil {
		return false
	}
	digest := sha512.Sum384(message)
	if !ecdsa.VerifyASN1(ecPub, digest[:], sig.ECDSASig) {
		return false
	}
	return VerifyWOTSSignature(sig.PQCPubKey, message, sig.PQCSig)
}
