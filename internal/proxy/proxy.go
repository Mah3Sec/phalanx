package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Mah3sec/phalanx/internal/analyzer"
	"github.com/Mah3sec/phalanx/internal/poller"
	"github.com/Mah3sec/phalanx/internal/signatures"
)

// Config holds proxy configuration.
type Config struct {
	Port         int
	Threshold    float64 // score >= threshold = block
	SigDir       string
	Verbose      bool
	DryRun       bool   // warn but don't block
	AllowList    []string
}

// Result is what we store per package scan.
type Result struct {
	Package  string
	Version  string
	Score    float64
	Blocked  bool
	Signals  []string
	ScannedAt time.Time
}

// Proxy is the local npm/pip intercept server.
type Proxy struct {
	cfg     Config
	lib     *signatures.Library
	cache   map[string]*Result
	cacheMu sync.RWMutex
	npmTarget *url.URL
	hits    int
	blocks  int
	mu      sync.Mutex
}

// New creates a new proxy instance.
func New(cfg Config) (*Proxy, error) {
	npmURL, _ := url.Parse("https://registry.npmjs.org")
	lib, _ := signatures.Load(cfg.SigDir)

	return &Proxy{
		cfg:       cfg,
		lib:       lib,
		cache:     make(map[string]*Result),
		npmTarget: npmURL,
	}, nil
}

// Start starts the proxy server.
func (p *Proxy) Start() error {
	mux := http.NewServeMux()
	mux.HandleFunc("/", p.handleNpm)
	mux.HandleFunc("/_phalanx/status", p.handleStatus)
	mux.HandleFunc("/_phalanx/cache", p.handleCache)

	addr := fmt.Sprintf(":%d", p.cfg.Port)
	srv := &http.Server{
		Addr:         addr,
		Handler:      mux,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 30 * time.Second,
	}

	log.Printf("[phalanx-proxy] listening on http://localhost%s", addr)
	log.Printf("[phalanx-proxy] threshold: %.0f  dry-run: %v  signatures: %d",
		p.cfg.Threshold, p.cfg.DryRun, p.lib.Count())
	log.Printf("[phalanx-proxy] configure npm: npm config set registry http://localhost%s", addr)

	return srv.ListenAndServe()
}

// handleNpm intercepts npm registry requests.
// Package metadata requests are scanned. Tarball downloads are passed through.
func (p *Proxy) handleNpm(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path

	// Tarballs: /<pkg>/-/<pkg>-<version>.tgz — pass through directly
	if strings.Contains(path, "/-/") && strings.HasSuffix(path, ".tgz") {
		p.passThrough(w, r)
		return
	}

	// Metadata request for a specific package: /<pkgname> or /@scope/pkgname
	pkg, version := parseNpmPath(path)
	if pkg == "" {
		p.passThrough(w, r)
		return
	}

	// Check allow list
	if p.isAllowed(pkg) {
		p.passThrough(w, r)
		return
	}

	// Fetch real metadata from npm
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	meta, raw, err := fetchNpmMeta(ctx, pkg)
	if err != nil {
		// On error, pass through — don't block developer work
		p.passThrough(w, r)
		return
	}

	// Determine version to scan
	if version == "" {
		if tag, ok := meta.DistTags["latest"]; ok {
			version = tag
		}
	}

	// Check cache
	cacheKey := pkg + "@" + version
	if cached := p.getCached(cacheKey); cached != nil {
		p.serveMeta(w, r, raw, cached)
		return
	}

	// Build snapshot and analyze
	result := p.scanPackage(meta, pkg, version)

	// Cache it
	p.setCached(cacheKey, result)

	// Stats
	p.mu.Lock()
	p.hits++
	if result.Blocked {
		p.blocks++
	}
	p.mu.Unlock()

	// Log
	p.logResult(result)

	// Block or pass
	p.serveMeta(w, r, raw, result)
}

func (p *Proxy) scanPackage(meta *poller.NpmPackageMeta, pkg, version string) *Result {
	result := &Result{
		Package:   pkg,
		Version:   version,
		ScannedAt: time.Now(),
	}

	detail, ok := meta.Versions[version]
	if !ok {
		return result
	}

	prevVersion, prevDetail := findPrev(meta, version)

	publishedAt := time.Time{}
	if ts, ok := meta.Time[version]; ok {
		publishedAt, _ = time.Parse(time.RFC3339, ts)
	}

	snap := poller.PackageSnapshot{
		Ecosystem:   "npm",
		Name:        pkg,
		Version:     version,
		PrevVersion: prevVersion,
		Detail:      detail,
		PrevDetail:  prevDetail,
		PublishedAt: publishedAt,
		FetchedAt:   time.Now(),
	}

	finding := analyzer.Analyze(snap)
	result.Score = finding.Score

	for _, sig := range finding.Signals {
		result.Signals = append(result.Signals, fmt.Sprintf("%s (+%.0f)", sig.Type, sig.Weight))
	}

	// Check community signatures
	if p.lib != nil {
		matches := p.lib.MatchPackage("npm", pkg, version)
		for _, m := range matches {
			result.Score = min100(result.Score + 30)
			result.Signals = append(result.Signals, "signature:"+m.Signature.ID)
		}
	}

	result.Blocked = result.Score >= p.cfg.Threshold && !p.cfg.DryRun
	return result
}

// serveMeta writes the npm metadata back to the client.
// If blocked, returns a 403 with a phalanx error message.
func (p *Proxy) serveMeta(w http.ResponseWriter, r *http.Request, raw []byte, result *Result) {
	if result.Blocked {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		msg := map[string]any{
			"error":   "phalanx: install blocked",
			"package": result.Package,
			"version": result.Version,
			"score":   result.Score,
			"signals": result.Signals,
			"message": fmt.Sprintf(
				"phalanx scored %s@%s at %.0f/100 — install blocked. Run: phalanx scan %s",
				result.Package, result.Version, result.Score, result.Package,
			),
		}
		json.NewEncoder(w).Encode(msg)
		return
	}

	// Pass the real metadata through
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Phalanx-Score", fmt.Sprintf("%.0f", result.Score))
	w.Header().Set("X-Phalanx-Version", "phalanx-proxy")
	w.WriteHeader(http.StatusOK)
	w.Write(raw)
}

func (p *Proxy) passThrough(w http.ResponseWriter, r *http.Request) {
	proxy := httputil.NewSingleHostReverseProxy(p.npmTarget)
	r.Host = p.npmTarget.Host
	r.URL.Host = p.npmTarget.Host
	r.URL.Scheme = p.npmTarget.Scheme
	proxy.ServeHTTP(w, r)
}

func (p *Proxy) handleStatus(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	hits, blocks := p.hits, p.blocks
	p.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"status":     "running",
		"hits":       hits,
		"blocks":     blocks,
		"threshold":  p.cfg.Threshold,
		"dry_run":    p.cfg.DryRun,
		"signatures": p.lib.Count(),
	})
}

func (p *Proxy) handleCache(w http.ResponseWriter, r *http.Request) {
	p.cacheMu.RLock()
	defer p.cacheMu.RUnlock()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(p.cache)
}

func (p *Proxy) logResult(result *Result) {
	sev := "CLEAN  "
	if result.Score >= 70 {
		sev = "CRITICAL"
	} else if result.Score >= 40 {
		sev = "WARNING"
	}

	blocked := ""
	if result.Blocked {
		blocked = " [BLOCKED]"
	}

	log.Printf("[phalanx-proxy] %s  %s@%s  score=%.0f%s  signals=%d",
		sev, result.Package, result.Version, result.Score, blocked, len(result.Signals))
}

func (p *Proxy) getCached(key string) *Result {
	p.cacheMu.RLock()
	defer p.cacheMu.RUnlock()
	r, ok := p.cache[key]
	if !ok {
		return nil
	}
	// Cache for 5 minutes
	if time.Since(r.ScannedAt) > 5*time.Minute {
		return nil
	}
	return r
}

func (p *Proxy) setCached(key string, r *Result) {
	p.cacheMu.Lock()
	defer p.cacheMu.Unlock()
	p.cache[key] = r
}

func (p *Proxy) isAllowed(pkg string) bool {
	for _, a := range p.cfg.AllowList {
		if a == pkg {
			return true
		}
	}
	return false
}

// fetchNpmMeta fetches raw metadata from npm registry.
func fetchNpmMeta(ctx context.Context, pkg string) (*poller.NpmPackageMeta, []byte, error) {
	url := fmt.Sprintf("https://registry.npmjs.org/%s", pkg)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	req.Header.Set("Accept", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, nil, err
	}

	var meta poller.NpmPackageMeta
	if err := json.Unmarshal(raw, &meta); err != nil {
		return nil, nil, err
	}
	return &meta, raw, nil
}

// parseNpmPath extracts package name and optional version from a registry path.
// /@scope/pkg → scope/pkg, ""
// /pkg/1.2.3  → pkg, 1.2.3
func parseNpmPath(path string) (pkg, version string) {
	path = strings.TrimPrefix(path, "/")
	if path == "" {
		return "", ""
	}

	// Scoped package: @scope/pkg or @scope/pkg/version
	if strings.HasPrefix(path, "@") {
		parts := strings.SplitN(path, "/", 3)
		if len(parts) < 2 {
			return "", ""
		}
		pkg = parts[0] + "/" + parts[1]
		if len(parts) == 3 {
			version = parts[2]
		}
		return pkg, version
	}

	// Unscoped: pkg or pkg/version
	parts := strings.SplitN(path, "/", 2)
	pkg = parts[0]
	if len(parts) == 2 {
		version = parts[1]
	}
	return pkg, version
}

func findPrev(meta *poller.NpmPackageMeta, target string) (string, poller.NpmVersionDetail) {
	targetTime, ok := meta.Time[target]
	if !ok {
		return "", poller.NpmVersionDetail{}
	}
	targetT, _ := time.Parse(time.RFC3339, targetTime)
	var prevVersion string
	var prevT time.Time
	for v, ts := range meta.Time {
		if v == "created" || v == "modified" || v == target {
			continue
		}
		t, err := time.Parse(time.RFC3339, ts)
		if err != nil {
			continue
		}
		if t.Before(targetT) && t.After(prevT) {
			prevT = t
			prevVersion = v
		}
	}
	if prevVersion == "" {
		return "", poller.NpmVersionDetail{}
	}
	return prevVersion, meta.Versions[prevVersion]
}

func min100(v float64) float64 {
	if v > 100 {
		return 100
	}
	return v
}
