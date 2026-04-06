package api

import (
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/Mah3sec/phalanx/internal/store"
)

// Server holds the dependencies for all HTTP handlers.
type Server struct {
	store *store.Store
}

// New creates an HTTP server with all routes registered.
func New(st *store.Store) *http.ServeMux {
	s := &Server{store: st}
	mux := http.NewServeMux()

	// Health check — used by load balancers and Docker healthcheck
	mux.HandleFunc("GET /health", s.handleHealth)

	// Alerts feed — primary endpoint consumed by the dashboard
	mux.HandleFunc("GET /api/v1/alerts", s.handleAlerts)

	// Stats summary — for the dashboard header cards
	mux.HandleFunc("GET /api/v1/stats", s.handleStats)

	return mux
}

// handleHealth responds 200 OK with a timestamp.
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"status": "ok",
		"time":   time.Now().UTC().Format(time.RFC3339),
	})
}

// handleAlerts returns recent alerts, optionally filtered by min score.
//
// Query params:
//
//	limit     int  (default 50, max 200)
//	min_score float (default 0)
func (s *Server) handleAlerts(w http.ResponseWriter, r *http.Request) {
	limit := queryInt(r, "limit", 50)
	if limit > 200 {
		limit = 200
	}

	alerts, err := s.store.RecentAlerts(r.Context(), limit)
	if err != nil {
		log.Printf("[api] RecentAlerts error: %v", err)
		writeJSON(w, http.StatusInternalServerError, apiError("failed to fetch alerts"))
		return
	}

	// Convert to API response shape
	type signalResponse struct {
		Type        string  `json:"type"`
		Description string  `json:"description"`
		Weight      float64 `json:"weight"`
		Evidence    string  `json:"evidence"`
	}

	type alertResponse struct {
		ID          int64           `json:"id"`
		Ecosystem   string          `json:"ecosystem"`
		Package     string          `json:"package"`
		Version     string          `json:"version"`
		PrevVersion string          `json:"prev_version,omitempty"`
		Score       float64         `json:"score"`
		Severity    string          `json:"severity"`
		Signals     []signalResponse `json:"signals"`
		CreatedAt   time.Time       `json:"created_at"`
	}

	var resp []alertResponse
	for _, a := range alerts {
		ar := alertResponse{
			ID:          a.ID,
			Ecosystem:   a.Ecosystem,
			Package:     a.Package,
			Version:     a.Version,
			PrevVersion: a.PrevVersion,
			Score:       a.Score,
			Severity:    severity(a.Score),
			CreatedAt:   a.CreatedAt,
		}
		for _, sig := range a.Signals {
			ar.Signals = append(ar.Signals, signalResponse{
				Type:        sig.Type,
				Description: sig.Description,
				Weight:      sig.Weight,
				Evidence:    sig.Evidence,
			})
		}
		resp = append(resp, ar)
	}

	if resp == nil {
		resp = []alertResponse{} // return [] not null
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"alerts": resp,
		"count":  len(resp),
	})
}

// handleStats returns 24h summary counts.
func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	stats, err := s.store.Stats(r.Context())
	if err != nil {
		log.Printf("[api] Stats error: %v", err)
		writeJSON(w, http.StatusInternalServerError, apiError("failed to fetch stats"))
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

// ── Helpers ──────────────────────────────────────────────────────────────────

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Access-Control-Allow-Origin", "*") // allow dashboard on different port
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("[api] json encode error: %v", err)
	}
}

func apiError(msg string) map[string]string {
	return map[string]string{"error": msg}
}

func queryInt(r *http.Request, key string, defaultVal int) int {
	s := r.URL.Query().Get(key)
	if s == "" {
		return defaultVal
	}
	v, err := strconv.Atoi(s)
	if err != nil {
		return defaultVal
	}
	return v
}

func severity(score float64) string {
	switch {
	case score >= 70:
		return "critical"
	case score >= 40:
		return "medium"
	default:
		return "low"
	}
}
