package security

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"qsafe/pkg/audit"
	"qsafe/pkg/cryptoagility"
)

type unvalidatedCustomSigner struct{}

func (unvalidatedCustomSigner) Algorithm() string                  { return "TOY-CUSTOM-SIG" }
func (unvalidatedCustomSigner) Standard() string                   { return "NONE" }
func (unvalidatedCustomSigner) FIPSValidated() bool                { return false }
func (unvalidatedCustomSigner) GenerateKeyPair() ([]byte, []byte, error) { return nil, nil, nil }
func (unvalidatedCustomSigner) Sign(_, _ []byte) ([]byte, error)   { return nil, nil }
func (unvalidatedCustomSigner) Verify(_, _, _ []byte) bool         { return false }

// Red Line 1 Guard: Refuse any unvalidated / roll-your-own signature provider.
func TestRejectUnvalidatedSignatureProvider(t *testing.T) {
	if err := cryptoagility.RegisterSignatureProvider(unvalidatedCustomSigner{}); err == nil {
		t.Fatalf("RED-LINE-1 FAIL: expected unvalidated signature provider to be rejected")
	}
	p, err := cryptoagility.GetSignatureProvider("ECDSA-P384")
	if err != nil || !p.FIPSValidated() {
		t.Fatalf("expected built-in FIPS-validated ECDSA-P384 provider, got err=%v", err)
	}
}

// SEC-AUDIT-01 (Red Line 4): Simulate a Root Compromise where an attacker deletes
// the local SIEM NDJSON log and recomputes a brand-new valid hash chain from 0000...
// Prove that local VerifyChain() is fooled, while VerifyAgainstAnchor() immediately
// catches the forgery against the external WORM/SIEM anchor!
func TestSIEMExternalWORMAnchorDetectsFullChainForgery(t *testing.T) {
	var (
		mu      sync.Mutex
		anchors []audit.AnchorRecord
		wormHdr string
	)
	externalWORM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var rec audit.AnchorRecord
		if err := json.NewDecoder(r.Body).Decode(&rec); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		mu.Lock()
		wormHdr = r.Header.Get("x-amz-object-lock-mode")
		anchors = append(anchors, rec)
		mu.Unlock()
		w.WriteHeader(http.StatusCreated)
	}))
	defer externalWORM.Close()

	// 1. Legitimate production node logs events and anchors hash root externally.
	legit := audit.NewSIEMLogger(nil)
	legit.SetAnchorSink("kme-prod-0", audit.NewHTTPWORMAnchorSink(externalWORM.URL, "write-only-tok", true, nil), 1)
	legit.Record("t-1", "KMS", "INFO", "SAE-BANK", "enc_keys", "OK", nil)
	legit.Record("t-2", "MTLS", "CRITICAL", "SAE-EVIL", "enc_keys", "DENIED_REVOKED_CERT", nil)

	mu.Lock()
	if len(anchors) != 2 || wormHdr != "COMPLIANCE" {
		mu.Unlock()
		t.Fatalf("SEC-AUDIT-01 FAIL: expected 2 external WORM COMPLIANCE anchors, got %d (hdr=%q)", len(anchors), wormHdr)
	}
	externalCheckpoint := anchors[1]
	mu.Unlock()

	// Verify legitimate log matches external anchor.
	if err := legit.VerifyAgainstAnchor(externalCheckpoint); err != nil {
		t.Fatalf("legitimate log failed anchor verification: %v", err)
	}

	// 2. Attacker gains root write access, deletes local log, and recomputes a forged
	//    valid hash chain omitting the CRITICAL intrusion event!
	forged := audit.NewSIEMLogger(nil)
	forged.Record("t-1", "KMS", "INFO", "SAE-BANK", "enc_keys", "OK", nil)
	forged.Record("t-2", "KMS", "INFO", "SAE-BANK", "status", "OK", nil) // Forged benign event

	// Local-only check is fooled because the forged chain is internally self-consistent.
	if err := forged.VerifyChain(); err != nil {
		t.Fatalf("forged chain should appear locally self-consistent: %v", err)
	}

	// External WORM anchor check MUST catch the full-chain forgery immediately!
	if err := forged.VerifyAgainstAnchor(externalCheckpoint); !errors.Is(err, audit.ErrAnchorMismatch) {
		t.Fatalf("SEC-AUDIT-01 FAIL: expected ErrAnchorMismatch on forged chain, got: %v", err)
	}
}
