package broker

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"time"
)

// Server exposes the broker over HTTP JSON.
//
//	POST   /v1/secrets              create a sealed secret   (admin)
//	POST   /v1/secrets/{id}/release release with evidence
//	DELETE /v1/secrets/{id}         revoke                   (admin)
//	GET    /v1/audit                audit chain + verification result
//	GET    /healthz
//
// Admin endpoints require header X-Admin-Token matching $ADMIN_TOKEN when
// that variable is set; unset means open (local demo only).
type Server struct {
	B *Broker
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("POST /v1/secrets", s.admin(s.create))
	mux.HandleFunc("POST /v1/secrets/{id}/release", s.release)
	mux.HandleFunc("DELETE /v1/secrets/{id}", s.admin(s.revoke))
	mux.HandleFunc("GET /v1/audit", s.audit)
	return mux
}

func (s *Server) admin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if tok := os.Getenv("ADMIN_TOKEN"); tok != "" && r.Header.Get("X-Admin-Token") != tok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "admin token required"})
			return
		}
		next(w, r)
	}
}

type createRequest struct {
	ID        string `json:"id"`
	Plaintext string `json:"plaintext"`
	Policy    struct {
		Tenant              string   `json:"tenant"`
		AllowedMeasurements []string `json:"allowed_measurements"`
		MinTCBVersion       int      `json:"min_tcb_version"`
		MaxEvidenceAgeSec   int      `json:"max_evidence_age_seconds"`
	} `json:"policy"`
}

func (s *Server) create(w http.ResponseWriter, r *http.Request) {
	var req createRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	maxAge := time.Duration(req.Policy.MaxEvidenceAgeSec) * time.Second
	if maxAge <= 0 {
		maxAge = 2 * time.Minute
	}
	err := s.B.Create(req.ID, []byte(req.Plaintext), Policy{
		Tenant:              req.Policy.Tenant,
		AllowedMeasurements: req.Policy.AllowedMeasurements,
		MinTCBVersion:       req.Policy.MinTCBVersion,
		MaxEvidenceAge:      maxAge,
	})
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"id": req.ID, "status": "sealed"})
}

func (s *Server) release(w http.ResponseWriter, r *http.Request) {
	var ev Evidence
	if err := json.NewDecoder(r.Body).Decode(&ev); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	rel, err := s.B.Release(r.PathValue("id"), ev)
	if err != nil {
		code := http.StatusForbidden
		if errors.Is(err, ErrNotFound) {
			code = http.StatusNotFound
		}
		writeJSON(w, code, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, rel)
}

func (s *Server) revoke(w http.ResponseWriter, r *http.Request) {
	if err := s.B.Revoke(r.PathValue("id")); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"id": r.PathValue("id"), "status": "revoked"})
}

func (s *Server) audit(w http.ResponseWriter, r *http.Request) {
	entries := s.B.Audit()
	writeJSON(w, http.StatusOK, map[string]any{
		"entries":       entries,
		"chain_valid":   VerifyAudit(entries) == 0,
		"first_bad_seq": VerifyAudit(entries),
		"entries_count": len(entries),
		"note":          strings.TrimSpace("hash-chained; any edit breaks verification"),
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
