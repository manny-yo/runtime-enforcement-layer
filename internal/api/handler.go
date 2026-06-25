package api

import (
	"encoding/json"
	"net/http"

	"github.com/remit-platform/runtime-enforcement-layer/internal/action"
	"github.com/remit-platform/runtime-enforcement-layer/internal/enforce"
)

type Handler struct {
	pipeline *enforce.Pipeline
}

func NewHandler(p *enforce.Pipeline) *Handler {
	return &Handler{pipeline: p}
}

func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("/health", h.health)
	mux.HandleFunc("/v1/enforce", h.enforce)
	mux.HandleFunc("/v1/intercept", h.intercept)
}

func (h *Handler) health(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"service": "remit-gateway",
	})
}

func (h *Handler) enforce(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req action.EnforceRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	result, err := h.pipeline.Enforce(r.Context(), enforce.Request{
		OrganisationID:   req.OrganisationID,
		SessionID:        req.SessionID,
		PassportID:       req.PassportID,
		TokenJWT:         req.TokenJWT,
		ActionID:         req.ActionID,
		Action:           req.Action,
		PassportManifest: req.PassportManifest,
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (h *Handler) intercept(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req action.InterceptRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	act := action.FromIntercept(req, "")
	result, err := h.pipeline.Enforce(r.Context(), enforce.Request{
		OrganisationID: req.OrganisationID,
		SessionID:      req.SessionID,
		PassportID:     req.PassportID,
		TokenJWT:       req.TokenJWT,
		ActionID:       req.ActionID,
		Action:         act,
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"data": map[string]any{
			"action_id":  result.ActionID,
			"verdict":    result.ToInterceptVerdict(),
			"risk_score": result.RiskScore,
			"reasoning":  result.Reason,
			"executed":   result.Executed,
			"event_id":   result.EventID,
			"capability": result.Capability,
		},
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
