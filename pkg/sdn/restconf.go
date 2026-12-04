package sdn

import (
	"encoding/json"
	"net/http"
)

// RESTCONFHandler exposes an ETSI GS QKD 015 compliant RESTCONF / YANG JSON
// Northbound & Southbound HTTP control plane (Gap 4).
type RESTCONFHandler struct {
	ctrl *Controller
	mux  *http.ServeMux
}

// NewRESTCONFHandler wraps an SDN Controller with ETSI GS QKD 015 RESTCONF endpoints:
//   GET  /restconf/data/etsi-qkd-sdn-node:qkd_node/qkd_interfaces
//   POST /restconf/data/etsi-qkd-sdn-node:qkd_node/telemetry
//   POST /restconf/operations/etsi-qkd-sdn-node:compute-path
//   POST /restconf/operations/etsi-qkd-sdn-node:execute-relay
func NewRESTCONFHandler(ctrl *Controller) *RESTCONFHandler {
	h := &RESTCONFHandler{ctrl: ctrl, mux: http.NewServeMux()}
	h.mux.HandleFunc("/restconf/data/etsi-qkd-sdn-node:qkd_node/qkd_interfaces", h.handleInterfaces)
	h.mux.HandleFunc("/restconf/data/etsi-qkd-sdn-node:qkd_node/telemetry", h.handleTelemetryPush)
	h.mux.HandleFunc("/restconf/operations/etsi-qkd-sdn-node:compute-path", h.handleComputePath)
	h.mux.HandleFunc("/restconf/operations/etsi-qkd-sdn-node:execute-relay", h.handleExecuteRelay)
	return h
}

func (h *RESTCONFHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mux.ServeHTTP(w, r)
}

func (h *RESTCONFHandler) handleInterfaces(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "GET required", http.StatusMethodNotAllowed)
		return
	}
	nodes, links := h.ctrl.TopologySnapshot()
	w.Header().Set("Content-Type", "application/yang-data+json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"etsi-qkd-sdn-node:qkd_node": map[string]any{
			"nodes":          nodes,
			"qkd_interfaces": links,
		},
	})
}

func (h *RESTCONFHandler) handleTelemetryPush(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		LinkID        string  `json:"link_id"`
		QBER          float64 `json:"qber"`
		KeyRateBPS    float64 `json:"key_rate_bps"`
		AvailableKeys int     `json:"available_keys"`
		FiberCut      bool    `json:"fiber_cut"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid YANG telemetry JSON", http.StatusBadRequest)
		return
	}
	if err := h.ctrl.UpdateLinkTelemetry(req.LinkID, req.QBER, req.KeyRateBPS, req.AvailableKeys, req.FiberCut); err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/yang-data+json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "telemetry_updated", "link_id": req.LinkID})
}

func (h *RESTCONFHandler) handleComputePath(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		SrcNode      string `json:"src_node"`
		DstNode      string `json:"dst_node"`
		RequiredKeys int    `json:"required_keys"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid RPC payload", http.StatusBadRequest)
		return
	}
	route, err := h.ctrl.ComputeOptimalRelayPath(req.SrcNode, req.DstNode, req.RequiredKeys)
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/yang-data+json")
	_ = json.NewEncoder(w).Encode(map[string]any{"etsi-qkd-sdn-node:output": route})
}

func (h *RESTCONFHandler) handleExecuteRelay(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		SrcNode      string `json:"src_node"`
		DstNode      string `json:"dst_node"`
		KeySizeBytes int    `json:"key_size_bytes"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid RPC payload", http.StatusBadRequest)
		return
	}
	res, err := h.ctrl.ExecuteTrustedRelayKeyExchange(req.SrcNode, req.DstNode, req.KeySizeBytes)
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/yang-data+json")
	_ = json.NewEncoder(w).Encode(map[string]any{"etsi-qkd-sdn-node:output": res})
}
