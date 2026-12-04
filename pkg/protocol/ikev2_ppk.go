package protocol

import (
	"crypto/rand"
	"crypto/sha3"
	"encoding/hex"
	"fmt"
	"time"

	"qsafe/pkg/cryptoagility"
	"qsafe/pkg/memsec"
)

// IKEv2SAKeys holds the derived IPsec IKEv2 Security Association keying material
// produced in accordance with RFC 8784 (Post-quantum Preshared Keys, PPK) and
// RFC 9370 (Multiple Key Exchanges: Classic DH + ML-KEM).
type IKEv2SAKeys struct {
	SPIInitiator string    `json:"spi_initiator"`
	SPIResponder string    `json:"spi_responder"`
	PPKIdentity  string    `json:"ppk_identity"` // Maps directly to ETSI QKD 014 key_ID
	Mode         string    `json:"mode"`         // RFC8784_PPK+RFC9370_MLKEM or RFC9370_ONLY
	CreatedAt    time.Time `json:"created_at"`
	SKEYSEED     []byte    `json:"-"`
	SKd          []byte    `json:"-"` // Used for Child SA (ESP) key derivation
	SKai         []byte    `json:"-"` // Integrity initiator
	SKar         []byte    `json:"-"` // Integrity responder
	SKei         []byte    `json:"-"` // AES-256-GCM encryption initiator
	SKer         []byte    `json:"-"` // AES-256-GCM encryption responder
}

// Zeroize scrubs all IPsec SA key material from memory.
func (k *IKEv2SAKeys) Zeroize() {
	memsec.Zeroize(k.SKEYSEED)
	memsec.Zeroize(k.SKd)
	memsec.Zeroize(k.SKai)
	memsec.Zeroize(k.SKar)
	memsec.Zeroize(k.SKei)
	memsec.Zeroize(k.SKer)
}

// DeriveIKEv2PPKKeys implements RFC 8784 (PPK injection of QKD key) + RFC 9370
// (Multiple Key Exchanges combining Classic DH + ML-KEM) to derive IKEv2 SA keys.
//
// Per RFC 8784 Section 3:
//
//	SKEYSEED' = prf(PPK, SKEYSEED)  (modeled via Triple-Hybrid HKDF-SHA3/SHA-384)
//	{SK_d | SK_ai | SK_ar | SK_ei | SK_er} = prf+(SKEYSEED', Ni | Nr | SPIi | SPIr)
func DeriveIKEv2PPKKeys(
	qkdPPK []byte,
	qkdKeyID string,
	pqcSharedSecret []byte,
	classicDHSecret []byte,
	hashAlg string,
) (*IKEv2SAKeys, error) {
	var spiI, spiR [8]byte
	var ni, nr [16]byte
	_, _ = rand.Read(spiI[:])
	_, _ = rand.Read(spiR[:])
	_, _ = rand.Read(ni[:])
	_, _ = rand.Read(nr[:])

	salt := append(append([]byte{}, ni[:]...), nr[:]...)

	mode := "RFC8784_QKD_PPK+RFC9370_MLKEM_CLASSIC"
	if len(qkdPPK) == 0 {
		mode = "RFC9370_MLKEM_CLASSIC_DEGRADED"
	}

	skeyseed, err := cryptoagility.DeriveTripleHybridKey(
		hashAlg,
		salt,
		qkdPPK,
		pqcSharedSecret,
		classicDHSecret,
		fmt.Sprintf("IKEv2-RFC8784-RFC9370|PPK_ID=%s", qkdKeyID),
		32,
	)
	if err != nil {
		return nil, err
	}

	// Expand SKEYSEED into 5 x 32-byte keys (160 bytes total) using SHAKE256 prf+.
	xof := sha3.NewSHAKE256()
	_, _ = xof.Write(skeyseed)
	_, _ = xof.Write(ni[:])
	_, _ = xof.Write(nr[:])
	_, _ = xof.Write(spiI[:])
	_, _ = xof.Write(spiR[:])

	material := make([]byte, 160)
	_, _ = xof.Read(material)

	keys := &IKEv2SAKeys{
		SPIInitiator: hex.EncodeToString(spiI[:]),
		SPIResponder: hex.EncodeToString(spiR[:]),
		PPKIdentity:  qkdKeyID,
		Mode:         mode,
		CreatedAt:    time.Now().UTC(),
		SKEYSEED:     skeyseed,
		SKd:          append([]byte{}, material[0:32]...),
		SKai:         append([]byte{}, material[32:64]...),
		SKar:         append([]byte{}, material[64:96]...),
		SKei:         append([]byte{}, material[96:128]...),
		SKer:         append([]byte{}, material[128:160]...),
	}
	memsec.Zeroize(material)
	return keys, nil
}
