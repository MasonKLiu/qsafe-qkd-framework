package qkd014

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"unicode/utf8"

	"qsafe/pkg/cryptoagility"
	"qsafe/pkg/kms"
	"qsafe/pkg/mtls"
)

// EncKeysRequest matches ETSI GS QKD 014 Section 5.2 Key request format.
type EncKeysRequest struct {
	Number                int      `json:"number,omitempty"`
	Size                  int      `json:"size,omitempty"`
	AdditionalSlaveSAEIDs []string `json:"additional_slave_SAE_IDs,omitempty"`
}

// DecKeysRequest matches ETSI GS QKD 014 Section 5.3 Key IDs request format.
type DecKeysRequest struct {
	KeyIDs []KeyIDItem `json:"key_IDs"`
}

type KeyIDItem struct {
	KeyID string `json:"key_ID"`
}

// KeyContainer matches ETSI GS QKD 014 Section 5.2/5.3 Response payload.
type KeyContainer struct {
	Keys []kms.DeliveredKey `json:"keys"`
}

// ErrorResponse matches ETSI GS QKD 014 error JSON format.
type ErrorResponse struct {
	Message string `json:"message"`
}

// Server exposes the standard ETSI GS QKD 014 RESTful API plus Prometheus /metrics.
type Server struct {
	kme     *kms.KME
	agility *cryptoagility.Engine
	crl     *mtls.RevocationList
	mux     *http.ServeMux
}

// SetCRL attaches an air-gapped certificate revocation list for defense-in-depth HTTP 403 checks.
func (s *Server) SetCRL(crl *mtls.RevocationList) {
	s.crl = crl
}

// NewServer constructs an ETSI GS QKD 014 HTTP handler backed by a KME.
func NewServer(kme *kms.KME, agility *cryptoagility.Engine) *Server {
	s := &Server{
		kme:     kme,
		agility: agility,
		mux:     http.NewServeMux(),
	}
	s.mux.HandleFunc("/api/v1/keys/", s.handleKeys)
	s.mux.HandleFunc("/metrics", s.handleMetrics)
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

func (s *Server) handleKeys(w http.ResponseWriter, r *http.Request) {
	// Expected paths:
	//   GET  /api/v1/keys/{slave_SAE_ID}/status
	//   POST /api/v1/keys/{slave_SAE_ID}/enc_keys
	//   POST /api/v1/keys/{master_SAE_ID}/dec_keys
	trimmed := strings.TrimPrefix(r.URL.Path, "/api/v1/keys/")
	parts := strings.Split(strings.Trim(trimmed, "/"), "/")
	if len(parts) != 2 {
		writeJSONError(w, http.StatusNotFound, "invalid ETSI GS QKD 014 path")
		return
	}
	peerSAEID := parts[0]
	action := parts[1]

	// Input sanitization (SEC-FUZZ-01): reject non-UTF-8 or overlong SAE identifiers.
	if peerSAEID == "" || len(peerSAEID) > 128 || !utf8.ValidString(peerSAEID) {
		writeJSONError(w, http.StatusBadRequest, "invalid SAE_ID format or length")
		return
	}

	callerSAE := r.Header.Get("X-Caller-SAE-ID")
	// Verify mTLS client certificate identity & defense-in-depth CRL check.
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		leaf := r.TLS.PeerCertificates[0]
		if s.crl != nil && s.crl.IsRevoked(leaf) {
			writeJSONError(w, http.StatusForbidden, "mTLS client certificate has been revoked")
			return
		}
		callerSAE = leaf.Subject.CommonName
		w.Header().Set("X-Authenticated-SAE", callerSAE)
		w.Header().Set("X-TLS-KeyExchange", r.TLS.CurveID.String())
	}

	switch action {
	case "status":
		if r.Method != http.MethodGet {
			writeJSONError(w, http.StatusMethodNotAllowed, "GET required for /status")
			return
		}
		st := s.kme.Status()
		if peerSAEID != "" {
			st.SlaveSAEID = peerSAEID
		}
		writeJSON(w, http.StatusOK, st)

	case "enc_keys":
		if r.Method != http.MethodPost && r.Method != http.MethodGet {
			writeJSONError(w, http.StatusMethodNotAllowed, "POST required for /enc_keys")
			return
		}
		var req EncKeysRequest
		if r.Body != nil && r.ContentLength != 0 {
			limited := io.LimitReader(r.Body, 1<<20) // 1 MB hard cap against OOM
			dec := json.NewDecoder(limited)
			if err := dec.Decode(&req); err != nil && !errors.Is(err, io.EOF) {
				writeJSONError(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
				return
			}
		}
		if req.Number < 0 || req.Number > 32 {
			writeJSONError(w, http.StatusBadRequest, "number must be between 1 and 32")
			return
		}
		if req.Number == 0 {
			req.Number = 1
		}
		if req.Size < 0 || req.Size > 4096 {
			writeJSONError(w, http.StatusBadRequest, "size must be between 128 and 4096 bits")
			return
		}
		if req.Size == 0 {
			req.Size = 256
		}
		keys, err := s.kme.GetEncKeysForSAE(callerSAE, req.Number, req.Size)
		if err != nil {
			if errors.Is(err, kms.ErrRateLimited) {
				writeJSONError(w, http.StatusTooManyRequests, err.Error())
				return
			}
			if errors.Is(err, kms.ErrKeyPoolDepleted) {
				if s.agility != nil {
					s.agility.UpdateQKDHealth(false, "kms_pool_critically_depleted")
				}
				writeJSONError(w, http.StatusServiceUnavailable, err.Error())
				return
			}
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, KeyContainer{Keys: keys})

	case "dec_keys":
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "POST required for /dec_keys")
			return
		}
		var req DecKeysRequest
		limited := io.LimitReader(r.Body, 1<<20)
		if err := json.NewDecoder(limited).Decode(&req); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
			return
		}
		if len(req.KeyIDs) == 0 || len(req.KeyIDs) > 32 {
			writeJSONError(w, http.StatusBadRequest, "key_IDs must contain between 1 and 32 entries")
			return
		}
		ids := make([]string, 0, len(req.KeyIDs))
		for _, item := range req.KeyIDs {
			if item.KeyID == "" || len(item.KeyID) > 128 || !utf8.ValidString(item.KeyID) {
				writeJSONError(w, http.StatusBadRequest, "invalid key_ID entry")
				return
			}
			ids = append(ids, item.KeyID)
		}
		keys, err := s.kme.GetDecKeys(r.Context(), ids)
		if err != nil {
			status := http.StatusNotFound
			if errors.Is(err, kms.ErrKeyAlreadyUsed) {
				status = http.StatusGone
			} else if errors.Is(err, kms.ErrClockSkew) {
				status = http.StatusConflict
			}
			writeJSONError(w, status, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, KeyContainer{Keys: keys})

	default:
		writeJSONError(w, http.StatusNotFound, "unknown ETSI QKD 014 action: "+action)
	}
}

// handleMetrics exposes Prometheus-compatible telemetry for QBER, key pool watermarks,
// zeroization counters, and Crypto-Agility state.
func (s *Server) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	st := s.kme.Status()
	agilityState := "OPTIMAL"
	activeKEM := "ML-KEM-768"
	if s.agility != nil {
		p, state, _ := s.agility.ActiveProvider()
		agilityState = string(state)
		activeKEM = p.Name()
	}

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	fmt.Fprintf(w, "# HELP qkd_key_pool_available Available 256-bit quantum keys in locked memory\n")
	fmt.Fprintf(w, "# TYPE qkd_key_pool_available gauge\n")
	fmt.Fprintf(w, "qkd_key_pool_available{kme=%q} %d\n", st.SourceKMEID, st.StoredKeyCount)

	fmt.Fprintf(w, "# HELP qkd_key_pool_fill_percent Percentage of KMS key pool capacity filled\n")
	fmt.Fprintf(w, "# TYPE qkd_key_pool_fill_percent gauge\n")
	fmt.Fprintf(w, "qkd_key_pool_fill_percent{kme=%q,watermark=%q} %.2f\n", st.SourceKMEID, st.Watermark, st.FillPercent)

	fmt.Fprintf(w, "# HELP qkd_link_qber Real-time Quantum Bit Error Rate (0..1)\n")
	fmt.Fprintf(w, "# TYPE qkd_link_qber gauge\n")
	fmt.Fprintf(w, "qkd_link_qber{link=%q} %.6f\n", st.LinkTelemetry.LinkID, st.LinkTelemetry.QBER)

	fmt.Fprintf(w, "# HELP qkd_link_key_rate_bps Effective secret key generation rate (bps)\n")
	fmt.Fprintf(w, "# TYPE qkd_link_key_rate_bps gauge\n")
	fmt.Fprintf(w, "qkd_link_key_rate_bps{link=%q} %.2f\n", st.LinkTelemetry.LinkID, st.LinkTelemetry.KeyRateBPS)

	fmt.Fprintf(w, "# HELP qkd_keys_zeroized_total Total quantum keys securely zeroized after one-time use\n")
	fmt.Fprintf(w, "# TYPE qkd_keys_zeroized_total counter\n")
	fmt.Fprintf(w, "qkd_keys_zeroized_total{kme=%q} %d\n", st.SourceKMEID, st.TotalZeroized)

	fmt.Fprintf(w, "# HELP qkd_crypto_agility_info Active Crypto-Agility state and KEM provider\n")
	fmt.Fprintf(w, "# TYPE qkd_crypto_agility_info gauge\n")
	fmt.Fprintf(w, "qkd_crypto_agility_info{kme=%q,state=%q,kem=%q} 1\n", st.SourceKMEID, agilityState, activeKEM)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, ErrorResponse{Message: msg})
}
