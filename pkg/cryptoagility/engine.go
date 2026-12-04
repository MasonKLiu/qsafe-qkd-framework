package cryptoagility

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"
)

// AgilityState represents the Crypto-Agility automatic failover state machine.
type AgilityState string

const (
	StateOptimal         AgilityState = "OPTIMAL"          // QKD + PQC + Classic (Triple-Hybrid)
	StateDegradedQKD     AgilityState = "DEGRADED_QKD"     // PQC + Classic (Double-Hybrid, P1 alert)
	StateCryptoEmergency AgilityState = "CRYPTO_EMERGENCY" // Hot-swapped backup PQC algorithm
)

// Policy models configs/crypto_policy.json for hot-reloading without restart.
type Policy struct {
	Version             string   `json:"version"`
	ModeOverride        string   `json:"mode_override"` // AUTO | OPTIMAL | DEGRADED_QKD | CRYPTO_EMERGENCY
	ActiveKEM           string   `json:"active_kem"`
	BackupKEM           string   `json:"backup_kem"`
	ActiveClassicKEX    string   `json:"active_classic_kex"`
	ActiveSignature     string   `json:"active_signature"`
	BackupSignature     string   `json:"backup_signature"`
	KDFHash             string   `json:"kdf_hash"`
	SymmetricCipher     string   `json:"symmetric_cipher"`
	TLSCurvePreferences []string `json:"tls_curve_preferences"`
	QBERAbortThreshold  float64  `json:"qber_abort_threshold"`
	CNSA2Strict         bool     `json:"cnsa2_strict"`
}

// CBOMEntry documents a single cryptographic asset for enterprise CBOM & CNSA 2.0 compliance.
type CBOMEntry struct {
	Component       string `json:"component"`
	Algorithm       string `json:"algorithm"`
	Standard        string `json:"standard"`
	QuantumSafe     bool   `json:"quantum_safe"`
	CNSA2Compliant  bool   `json:"cnsa2_compliant"`
	MigrationStatus string `json:"migration_status"`
}

// StateTransitionEvent records an auditable failover or hot-reload event.
type StateTransitionEvent struct {
	Timestamp time.Time    `json:"timestamp"`
	From      AgilityState `json:"from"`
	To        AgilityState `json:"to"`
	ActiveKEM string       `json:"active_kem"`
	Reason    string       `json:"reason"`
}

// HandshakeResult captures the cryptographic outcome of a session negotiation.
type HandshakeResult struct {
	State          AgilityState `json:"state"`
	KEMUsed        string       `json:"kem_used"`
	ClassicKEXUsed string       `json:"classic_kex_used"`
	QKDIncluded    bool         `json:"qkd_included"`
	QKDKeyID       string       `json:"qkd_key_id,omitempty"`
	KDFHash        string       `json:"kdf_hash"`
	SessionKey     []byte       `json:"-"`
	Salt           []byte       `json:"-"`
	ContextInfo    string       `json:"context_info"`
}

// Engine manages the Crypto-Agility Provider Registry, State Machine, Hot-Reload,
// policy allowlist validation, and CBOM reporting.
type Engine struct {
	mu                  sync.RWMutex
	policy              Policy
	policyPath          string
	state               AgilityState
	providers           map[string]KEMProvider
	events              []StateTransitionEvent
	lastModTime         time.Time
	degradedSince       time.Time
	maxDegradedDuration time.Duration
	tamperAlerts        int
}

var (
	// ErrInvalidPolicy is returned when a tampered, non-PQC, or non-compliant policy is rejected.
	ErrInvalidPolicy = errors.New("cryptoagility: policy rejected by security allowlist (last-known-good preserved)")
)

var allowedKDFHashes = map[string]bool{
	"SHA3-256": true,
	"SHA3-384": true,
	"SHA-384":  true,
	"SHA-512":  true,
}

var allowedClassicKEX = map[string]bool{
	"X25519": true,
	"P-384":  true,
}

var allowedSymmetric = map[string]bool{
	"AES-256-GCM": true,
}

// ValidatePolicy enforces the enterprise PQC / CNSA 2.0 allowlist, blocking
// downgrade attempts to weak/classical-only algorithms (e.g., RSA-1024, SHA1, empty KEM).
func (e *Engine) ValidatePolicy(p Policy) error {
	if p.ActiveKEM == "" {
		return fmt.Errorf("%w: active_kem cannot be empty", ErrInvalidPolicy)
	}
	e.mu.RLock()
	_, activeOK := e.providers[p.ActiveKEM]
	_, backupOK := e.providers[p.BackupKEM]
	e.mu.RUnlock()
	if !activeOK {
		return fmt.Errorf("%w: unsupported or non-PQC active_kem %q", ErrInvalidPolicy, p.ActiveKEM)
	}
	if p.BackupKEM != "" && !backupOK {
		return fmt.Errorf("%w: unsupported backup_kem %q", ErrInvalidPolicy, p.BackupKEM)
	}
	if !allowedKDFHashes[p.KDFHash] {
		return fmt.Errorf("%w: disallowed KDF hash %q (must be SHA3-256/384 or SHA-384/512)", ErrInvalidPolicy, p.KDFHash)
	}
	if !allowedClassicKEX[p.ActiveClassicKEX] {
		return fmt.Errorf("%w: disallowed classic KEX %q", ErrInvalidPolicy, p.ActiveClassicKEX)
	}
	if !allowedSymmetric[p.SymmetricCipher] {
		return fmt.Errorf("%w: disallowed symmetric cipher %q (must be AES-256-GCM)", ErrInvalidPolicy, p.SymmetricCipher)
	}
	if p.QBERAbortThreshold <= 0 || p.QBERAbortThreshold > 0.11 {
		return fmt.Errorf("%w: qber_abort_threshold %.4f exceeds BB84 0.11 bound", ErrInvalidPolicy, p.QBERAbortThreshold)
	}
	return nil
}

// TamperAlerts returns the count of rejected tampered policy reload attempts.
func (e *Engine) TamperAlerts() int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.tamperAlerts
}

// SetMaxDegradedDuration configures the SLA threshold for prolonged QKD degradation alerts.
func (e *Engine) SetMaxDegradedDuration(d time.Duration) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.maxDegradedDuration = d
}

// IsDegradedSLAExceeded reports whether the system has remained in DEGRADED_QKD
// longer than maxDegradedDuration.
func (e *Engine) IsDegradedSLAExceeded() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.state != StateDegradedQKD || e.degradedSince.IsZero() || e.maxDegradedDuration <= 0 {
		return false
	}
	return time.Since(e.degradedSince) >= e.maxDegradedDuration
}

// DefaultPolicy returns a balanced enterprise post-quantum policy.
func DefaultPolicy() Policy {
	return Policy{
		Version:             "2026.12.04-default",
		ModeOverride:        "AUTO",
		ActiveKEM:           "ML-KEM-768",
		BackupKEM:           "HQC-256-FALLBACK",
		ActiveClassicKEX:    "X25519",
		ActiveSignature:     "ML-DSA-65",
		BackupSignature:     "SLH-DSA-SHAKE-256f",
		KDFHash:             "SHA3-256",
		SymmetricCipher:     "AES-256-GCM",
		TLSCurvePreferences: []string{"X25519MLKEM768", "SecP384r1MLKEM1024", "SecP256r1MLKEM768"},
		QBERAbortThreshold:  0.11,
		CNSA2Strict:         false,
	}
}

// NewEngine initializes the Crypto-Agility Engine with registered NIST PQC providers.
func NewEngine(policyPath string) (*Engine, error) {
	e := &Engine{
		policy:     DefaultPolicy(),
		policyPath: policyPath,
		state:      StateOptimal,
		providers: map[string]KEMProvider{
			"ML-KEM-768":       MLKEM768Provider{},
			"ML-KEM-1024":      MLKEM1024Provider{},
			"HQC-256-FALLBACK": HQCFallbackAdapter{},
		},
		events: make([]StateTransitionEvent, 0, 32),
	}
	if policyPath != "" {
		if err := e.ReloadPolicyFromFile(); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	return e, nil
}

// RegisterProvider allows plugging in additional KEM providers (e.g. Classic McEliece).
func (e *Engine) RegisterProvider(p KEMProvider) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.providers[p.Name()] = p
}

// ReloadPolicyFromFile hot-reloads crypto_policy.json without restarting the process.
func (e *Engine) ReloadPolicyFromFile() error {
	if e.policyPath == "" {
		return errors.New("cryptoagility: no policy path configured")
	}
	info, err := os.Stat(e.policyPath)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(e.policyPath)
	if err != nil {
		return err
	}
	var p Policy
	if err := json.Unmarshal(raw, &p); err != nil {
		e.mu.Lock()
		e.tamperAlerts++
		e.recordEventLocked(e.state, e.state, e.activeKEMNameLocked(), "SECURITY_ALERT:malformed_policy_json_rejected")
		e.mu.Unlock()
		return fmt.Errorf("%w: invalid policy JSON: %v", ErrInvalidPolicy, err)
	}
	if err := e.ValidatePolicy(p); err != nil {
		e.mu.Lock()
		e.tamperAlerts++
		e.recordEventLocked(e.state, e.state, e.activeKEMNameLocked(), "SECURITY_ALERT:tampered_policy_rejected:"+err.Error())
		e.mu.Unlock()
		return err
	}
	e.ApplyPolicy(p, "hot_reload_from_file")
	e.mu.Lock()
	e.lastModTime = info.ModTime()
	e.mu.Unlock()
	return nil
}

// ApplyPolicy updates the active cryptographic policy atomically at runtime.
func (e *Engine) ApplyPolicy(p Policy, reason string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	prev := e.state
	e.policy = p
	if p.CNSA2Strict {
		e.policy.ActiveKEM = "ML-KEM-1024"
		e.policy.ActiveClassicKEX = "P-384"
		e.policy.KDFHash = "SHA-384"
		e.policy.ActiveSignature = "ML-DSA-87"
	}
	switch p.ModeOverride {
	case string(StateCryptoEmergency):
		e.state = StateCryptoEmergency
	case string(StateDegradedQKD):
		e.state = StateDegradedQKD
	case string(StateOptimal):
		e.state = StateOptimal
	}
	if prev != e.state || reason != "" {
		e.recordEventLocked(prev, e.state, e.activeKEMNameLocked(), reason)
	}
}

// TriggerCryptoEmergency immediately switches the active KEM to the backup
// mathematically diverse algorithm (e.g. HQC-256 or ML-KEM-1024) with zero downtime.
func (e *Engine) TriggerCryptoEmergency(targetKEM string, reason string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if targetKEM == "" {
		targetKEM = e.policy.BackupKEM
	}
	if _, ok := e.providers[targetKEM]; !ok {
		return fmt.Errorf("cryptoagility: unknown emergency KEM provider %q", targetKEM)
	}
	prev := e.state
	e.policy.BackupKEM = targetKEM
	e.policy.ModeOverride = string(StateCryptoEmergency)
	e.state = StateCryptoEmergency
	e.recordEventLocked(prev, e.state, targetKEM, reason)
	return nil
}

// UpdateQKDHealth transitions between OPTIMAL and DEGRADED_QKD automatically
// based on real-time KMS pool watermarks and physical QBER telemetry.
func (e *Engine) UpdateQKDHealth(qkdHealthy bool, reason string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.state == StateCryptoEmergency && e.policy.ModeOverride == string(StateCryptoEmergency) {
		return // Emergency override takes precedence until cleared
	}
	prev := e.state
	if qkdHealthy {
		e.state = StateOptimal
		e.degradedSince = time.Time{}
	} else {
		e.state = StateDegradedQKD
		if e.degradedSince.IsZero() {
			e.degradedSince = time.Now().UTC()
		}
	}
	if prev != e.state {
		e.recordEventLocked(prev, e.state, e.activeKEMNameLocked(), reason)
	}
}

// ClearEmergency returns the state machine to AUTO mode.
func (e *Engine) ClearEmergency(qkdHealthy bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	prev := e.state
	e.policy.ModeOverride = "AUTO"
	if qkdHealthy {
		e.state = StateOptimal
	} else {
		e.state = StateDegradedQKD
	}
	e.recordEventLocked(prev, e.state, e.activeKEMNameLocked(), "emergency_cleared")
}

func (e *Engine) activeKEMNameLocked() string {
	if e.state == StateCryptoEmergency {
		return e.policy.BackupKEM
	}
	return e.policy.ActiveKEM
}

func (e *Engine) recordEventLocked(from, to AgilityState, kem, reason string) {
	e.events = append(e.events, StateTransitionEvent{
		Timestamp: time.Now().UTC(),
		From:      from,
		To:        to,
		ActiveKEM: kem,
		Reason:    reason,
	})
	if len(e.events) > 100 {
		e.events = e.events[len(e.events)-100:]
	}
}

// ActiveProvider returns the currently selected KEMProvider based on state & policy.
func (e *Engine) ActiveProvider() (KEMProvider, AgilityState, Policy) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	name := e.activeKEMNameLocked()
	p, ok := e.providers[name]
	if !ok {
		p = MLKEM768Provider{}
	}
	return p, e.state, e.policy
}

// NegotiateHybridSession executes a full Triple-Hybrid (or Degraded Double-Hybrid)
// key agreement combining QKD (when available) + active PQC KEM + Classic ECDH.
func (e *Engine) NegotiateHybridSession(qkdKey []byte, qkdKeyID string, contextLabel string) (*HandshakeResult, error) {
	kem, state, pol := e.ActiveProvider()

	// 1. PQC KEM Encapsulate / Decapsulate
	ek, dk, err := kem.GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	pqcSS, ct, err := kem.Encapsulate(ek)
	if err != nil {
		return nil, err
	}
	pqcSSVerify, err := kem.Decapsulate(dk, ct)
	if err != nil {
		return nil, err
	}
	if string(pqcSS) != string(pqcSSVerify) {
		return nil, errors.New("cryptoagility: PQC KEM self-verification mismatch")
	}

	// 2. Classic ECDH (X25519 or P-384)
	classicSS, _, err := PerformClassicECDH(pol.ActiveClassicKEX)
	if err != nil {
		return nil, err
	}

	// 3. Evaluate QKD availability
	qkdIncluded := len(qkdKey) > 0 && state != StateDegradedQKD
	var usedQKD []byte
	if qkdIncluded {
		usedQKD = qkdKey
	} else if state == StateOptimal && len(qkdKey) == 0 {
		// Auto-degrade gracefully for this handshake
		state = StateDegradedQKD
	}

	salt := make([]byte, 32)
	_, _ = rand.Read(salt)

	ctxInfo := fmt.Sprintf("QSAFE-v1|%s|%s|%s|QKD=%t|%s",
		state, kem.Name(), pol.ActiveClassicKEX, qkdIncluded, contextLabel)

	sessionKey, err := DeriveTripleHybridKey(pol.KDFHash, salt, usedQKD, pqcSS, classicSS, ctxInfo, 32)
	if err != nil {
		return nil, err
	}

	return &HandshakeResult{
		State:          state,
		KEMUsed:        kem.Name(),
		ClassicKEXUsed: pol.ActiveClassicKEX,
		QKDIncluded:    qkdIncluded,
		QKDKeyID:       qkdKeyID,
		KDFHash:        pol.KDFHash,
		SessionKey:     sessionKey,
		Salt:           salt,
		ContextInfo:    ctxInfo,
	}, nil
}

// State returns the current AgilityState.
func (e *Engine) State() AgilityState {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.state
}

// Policy returns a copy of the active Policy.
func (e *Engine) Policy() Policy {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.policy
}

// Events returns recent auditable state transitions.
func (e *Engine) Events() []StateTransitionEvent {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]StateTransitionEvent, len(e.events))
	copy(out, e.events)
	return out
}

// GenerateCBOM produces a live Cryptographic Bill of Materials & CNSA 2.0 compliance snapshot.
func (e *Engine) GenerateCBOM() []CBOMEntry {
	kem, _, pol := e.ActiveProvider()
	return []CBOMEntry{
		{
			Component:       "Key Encapsulation (PQC)",
			Algorithm:       kem.Name(),
			Standard:        kem.Standard(),
			QuantumSafe:     true,
			CNSA2Compliant:  kem.Name() == "ML-KEM-1024",
			MigrationStatus: "ACTIVE",
		},
		{
			Component:       "Hybrid TLS 1.3 Key Exchange",
			Algorithm:       "X25519MLKEM768 / SecP384r1MLKEM1024",
			Standard:        "IETF Hybrid TLS 1.3 (Go 1.26 crypto/tls)",
			QuantumSafe:     true,
			CNSA2Compliant:  true,
			MigrationStatus: "ACTIVE",
		},
		{
			Component:       "Quantum Key Distribution",
			Algorithm:       "BB84 Decoy-State + ETSI GS QKD 014/004/015",
			Standard:        "ETSI GS QKD 014 / ITU-T Y.3800",
			QuantumSafe:     true,
			CNSA2Compliant:  true,
			MigrationStatus: "ACTIVE",
		},
		{
			Component:       "Symmetric Bulk & Data-at-Rest",
			Algorithm:       pol.SymmetricCipher,
			Standard:        "NIST FIPS 197 / SP 800-38D",
			QuantumSafe:     true,
			CNSA2Compliant:  pol.SymmetricCipher == "AES-256-GCM",
			MigrationStatus: "ACTIVE",
		},
		{
			Component:       "Hybrid Key Derivation (KDF)",
			Algorithm:       "HKDF-" + pol.KDFHash,
			Standard:        "RFC 5869 / FIPS 202",
			QuantumSafe:     true,
			CNSA2Compliant:  pol.KDFHash == "SHA-384" || pol.KDFHash == "SHA3-384" || pol.KDFHash == "SHA3-256",
			MigrationStatus: "ACTIVE",
		},
		{
			Component:       "Digital Signature (Primary / Backup)",
			Algorithm:       pol.ActiveSignature + " / " + pol.BackupSignature,
			Standard:        "NIST FIPS 204 (ML-DSA) & FIPS 205 (SLH-DSA)",
			QuantumSafe:     true,
			CNSA2Compliant:  pol.ActiveSignature == "ML-DSA-87",
			MigrationStatus: "POLICY_READY",
		},
	}
}
