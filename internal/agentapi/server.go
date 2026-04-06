package agentapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Mah3sec/phalanx/internal/analyzer"
	"github.com/Mah3sec/phalanx/internal/aiscan"
	"github.com/Mah3sec/phalanx/internal/poller"
	"github.com/Mah3sec/phalanx/internal/signatures"
)

// CheckResponse is what the agent API returns.
type CheckResponse struct {
	Package   string   `json:"package"`
	Version   string   `json:"version"`
	Ecosystem string   `json:"ecosystem"`
	Safe      bool     `json:"safe"`
	Score     float64  `json:"score"`
	Verdict   string   `json:"verdict"`
	Signals   []string `json:"signals"`
	Message   string   `json:"message"`
	Action    string   `json:"action"` // "install" | "block" | "warn"
	ScannedAt string   `json:"scanned_at"`
}

// Server is the agent-facing HTTP API.
type Server struct {
	port      int
	threshold float64
	sigLib    *signatures.Library
	aiScanner *aiscan.Scanner
	cache     map[string]*CheckResponse
	cacheMu   sync.RWMutex
}

// New creates a new agent API server.
func New(port int, threshold float64, sigDir string, anthropicKey string) *Server {
	lib, _ := signatures.Load(sigDir)
	var scanner *aiscan.Scanner
	if anthropicKey != "" {
		scanner = aiscan.New(anthropicKey)
	}

	return &Server{
		port:      port,
		threshold: threshold,
		sigLib:    lib,
		aiScanner: scanner,
		cache:     make(map[string]*CheckResponse),
	}
}

// Start starts the agent API server.
func (s *Server) Start() error {
	mux := http.NewServeMux()
	mux.HandleFunc("/check", s.handleCheck)
	mux.HandleFunc("/scan", s.handleScan)
	mux.HandleFunc("/health", s.handleHealth)
	mux.HandleFunc("/", s.handleRoot)

	addr := fmt.Sprintf(":%d", s.port)
	srv := &http.Server{
		Addr:         addr,
		Handler:      corsMiddleware(mux),
		ReadTimeout:  60 * time.Second,
		WriteTimeout: 60 * time.Second,
	}

	fmt.Printf("\n  phalanx agent API running on http://localhost%s\n\n", addr)
	fmt.Printf("  endpoints:\n")
	fmt.Printf("    GET  /check?pkg=axios&ver=1.14.1&eco=npm   fast behavioral check\n")
	fmt.Printf("    GET  /scan?pkg=axios&ver=1.14.1&eco=npm    deep AI analysis\n")
	fmt.Printf("    GET  /health                               status\n\n")
	fmt.Printf("  for AI agents (Claude Code, Cursor, etc):\n")
	fmt.Printf("    before every install, call /check\n")
	fmt.Printf("    if safe=false, do not install\n\n")

	return srv.ListenAndServe()
}

// handleCheck is the fast behavioral check — no AI, just rules and signatures.
func (s *Server) handleCheck(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	pkg := q.Get("pkg")
	version := q.Get("ver")
	eco := q.Get("eco")
	if eco == "" {
		eco = "npm"
	}

	if pkg == "" {
		http.Error(w, `{"error":"pkg parameter required"}`, http.StatusBadRequest)
		return
	}

	// Check cache
	cacheKey := eco + ":" + pkg + "@" + version
	if cached := s.getCached(cacheKey); cached != nil {
		writeJSON(w, cached)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	resp := s.performCheck(ctx, eco, pkg, version)
	s.setCached(cacheKey, resp)
	writeJSON(w, resp)
}

// handleScan is the deep AI-powered scan.
func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	pkg := q.Get("pkg")
	version := q.Get("ver")
	eco := q.Get("eco")
	if eco == "" {
		eco = "npm"
	}

	if pkg == "" {
		http.Error(w, `{"error":"pkg parameter required"}`, http.StatusBadRequest)
		return
	}

	if s.aiScanner == nil {
		http.Error(w, `{"error":"AI scanner not configured — set ANTHROPIC_API_KEY"}`, http.StatusServiceUnavailable)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()

	var aiResult *aiscan.AIResult
	var err error

	if eco == "pypi" {
		aiResult, err = s.aiScanner.ScanPypi(ctx, pkg, version)
	} else {
		aiResult, err = s.aiScanner.ScanNpm(ctx, pkg, version)
	}

	if err != nil {
		http.Error(w, fmt.Sprintf(`{"error":"%s"}`, err.Error()), http.StatusInternalServerError)
		return
	}

	writeJSON(w, aiResult)
}

func (s *Server) performCheck(ctx context.Context, eco, pkg, version string) *CheckResponse {
	resp := &CheckResponse{
		Package:   pkg,
		Version:   version,
		Ecosystem: eco,
		Safe:      true,
		Action:    "install",
		ScannedAt: time.Now().UTC().Format(time.RFC3339),
	}

	// Fetch real metadata and analyze
	var snap poller.PackageSnapshot
	var fetchErr error

	if eco == "npm" {
		snap, fetchErr = fetchNpmSnap(ctx, pkg, version)
	} else {
		snap, fetchErr = fetchPypiSnap(ctx, pkg, version)
	}

	if fetchErr == nil {
		finding := analyzer.Analyze(snap)
		resp.Score = finding.Score
		resp.Version = snap.Version

		for _, sig := range finding.Signals {
			resp.Signals = append(resp.Signals,
				fmt.Sprintf("%s (+%.0f pts)", sig.Type, sig.Weight))
		}
	}

	// Check signatures
	if s.sigLib != nil {
		matches := s.sigLib.MatchPackage(eco, pkg, resp.Version)
		for _, m := range matches {
			resp.Score = min100(resp.Score + 30)
			resp.Signals = append(resp.Signals, "sig:"+m.Signature.ID)
		}
	}

	// Set verdict
	switch {
	case resp.Score >= 70:
		resp.Verdict = "CRITICAL"
		resp.Safe = false
		resp.Action = "block"
		resp.Message = fmt.Sprintf(
			"DO NOT INSTALL: %s@%s scored %.0f/100. Signals: %s. Run: phalanx scan %s",
			pkg, resp.Version, resp.Score,
			strings.Join(resp.Signals, ", "), pkg)
	case resp.Score >= 40:
		resp.Verdict = "WARNING"
		resp.Safe = false
		resp.Action = "warn"
		resp.Message = fmt.Sprintf(
			"REVIEW BEFORE INSTALLING: %s@%s scored %.0f/100. Check: phalanx scan %s",
			pkg, resp.Version, resp.Score, pkg)
	default:
		resp.Verdict = "CLEAN"
		resp.Safe = true
		resp.Action = "install"
		resp.Message = fmt.Sprintf("%s@%s looks clean (score %.0f/100)", pkg, resp.Version, resp.Score)
	}

	return resp
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]any{
		"status":     "ok",
		"version":    "phalanx",
		"signatures": s.sigLib.Count(),
		"ai_enabled": s.aiScanner != nil,
		"threshold":  s.threshold,
	})
}

func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]any{
		"name":    "phalanx agent API",
		"docs":    "https://github.com/Mah3sec/phalanx",
		"endpoints": []string{
			"GET /check?pkg=PACKAGE&ver=VERSION&eco=npm|pypi",
			"GET /scan?pkg=PACKAGE&ver=VERSION&eco=npm|pypi",
			"GET /health",
		},
		"usage": "call /check before every npm install or pip install",
	})
}

func (s *Server) getCached(key string) *CheckResponse {
	s.cacheMu.RLock()
	defer s.cacheMu.RUnlock()
	r, ok := s.cache[key]
	if !ok {
		return nil
	}
	t, _ := time.Parse(time.RFC3339, r.ScannedAt)
	if time.Since(t) > 5*time.Minute {
		return nil
	}
	return r
}

func (s *Server) setCached(key string, r *CheckResponse) {
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	s.cache[key] = r
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.Encode(v)
}

func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		if r.Method == "OPTIONS" {
			w.WriteHeader(http.StatusOK)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func min100(v float64) float64 {
	if v > 100 {
		return 100
	}
	return v
}

func fetchNpmSnap(ctx context.Context, pkg, version string) (poller.PackageSnapshot, error) {
	url := fmt.Sprintf("https://registry.npmjs.org/%s", pkg)
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	req.Header.Set("Accept", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return poller.PackageSnapshot{}, err
	}
	defer resp.Body.Close()

	var meta poller.NpmPackageMeta
	if err := json.NewDecoder(resp.Body).Decode(&meta); err != nil {
		return poller.PackageSnapshot{}, err
	}

	if version == "" {
		version = meta.DistTags["latest"]
	}

	detail, ok := meta.Versions[version]
	if !ok {
		return poller.PackageSnapshot{}, fmt.Errorf("version not found")
	}

	prevVersion := ""
	var prevDetail poller.NpmVersionDetail
	targetTime, _ := time.Parse(time.RFC3339, meta.Time[version])
	var prevT time.Time
	for v, ts := range meta.Time {
		if v == "created" || v == "modified" || v == version {
			continue
		}
		t, err := time.Parse(time.RFC3339, ts)
		if err != nil {
			continue
		}
		if t.Before(targetTime) && t.After(prevT) {
			prevT = t
			prevVersion = v
		}
	}
	if prevVersion != "" {
		prevDetail = meta.Versions[prevVersion]
	}

	publishedAt, _ := time.Parse(time.RFC3339, meta.Time[version])

	return poller.PackageSnapshot{
		Ecosystem:   "npm",
		Name:        pkg,
		Version:     version,
		PrevVersion: prevVersion,
		Detail:      detail,
		PrevDetail:  prevDetail,
		PublishedAt: publishedAt,
		FetchedAt:   time.Now(),
	}, nil
}

func fetchPypiSnap(ctx context.Context, pkg, version string) (poller.PackageSnapshot, error) {
	url := fmt.Sprintf("https://pypi.org/pypi/%s/json", pkg)
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return poller.PackageSnapshot{}, err
	}
	defer resp.Body.Close()

	var meta poller.PypiPackageMeta
	if err := json.NewDecoder(resp.Body).Decode(&meta); err != nil {
		return poller.PackageSnapshot{}, err
	}

	return poller.PackageSnapshot{
		Ecosystem: "pypi",
		Name:      pkg,
		Version:   meta.Info.Version,
		FetchedAt: time.Now(),
	}, nil
}
