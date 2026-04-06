package aiscan

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Finding is one AI-detected issue in a package.
type Finding struct {
	Type        string `json:"type"`
	Severity    string `json:"severity"`
	Description string `json:"description"`
	Evidence    string `json:"evidence"`
	Mitigation  string `json:"mitigation"`
}

// AIResult is the full AI scan result for a package.
type AIResult struct {
	Package   string    `json:"package"`
	Version   string    `json:"version"`
	Score     float64   `json:"score"`
	Verdict   string    `json:"verdict"`
	Summary   string    `json:"summary"`
	Findings  []Finding `json:"findings"`
	ScannedAt time.Time `json:"scanned_at"`
	Error     string    `json:"error,omitempty"`
}

// Scanner performs AI-powered analysis of package source code.
type Scanner struct {
	anthropicKey string
	model        string
}

// New creates a new AI scanner.
func New(anthropicKey string) *Scanner {
	return &Scanner{
		anthropicKey: anthropicKey,
		model:        "claude-sonnet-4-20250514",
	}
}

// ScanNpm downloads and analyzes an npm package using AI.
func (s *Scanner) ScanNpm(ctx context.Context, pkg, version string) (*AIResult, error) {
	result := &AIResult{
		Package:   pkg,
		Version:   version,
		ScannedAt: time.Now(),
	}

	// Get the tarball URL from registry
	tarballURL, resolvedVersion, err := getNpmTarballURL(ctx, pkg, version)
	if err != nil {
		result.Error = fmt.Sprintf("failed to get tarball URL: %v", err)
		return result, nil
	}
	result.Version = resolvedVersion

	// Download and extract key files
	files, err := extractKeyFiles(ctx, tarballURL)
	if err != nil {
		result.Error = fmt.Sprintf("failed to extract package: %v", err)
		return result, nil
	}

	if len(files) == 0 {
		result.Error = "no analyzable files found in package"
		return result, nil
	}

	// Build the prompt
	prompt := buildAnalysisPrompt(pkg, resolvedVersion, files)

	// Call Anthropic API
	aiResponse, err := s.callClaude(ctx, prompt)
	if err != nil {
		result.Error = fmt.Sprintf("AI analysis failed: %v", err)
		return result, nil
	}

	// Parse the structured response
	if err := parseAIResponse(aiResponse, result); err != nil {
		result.Error = fmt.Sprintf("failed to parse AI response: %v", err)
		result.Summary = aiResponse // fallback: show raw response
		return result, nil
	}

	return result, nil
}

// ScanPypi downloads and analyzes a PyPI package using AI.
func (s *Scanner) ScanPypi(ctx context.Context, pkg, version string) (*AIResult, error) {
	result := &AIResult{
		Package:   pkg,
		Version:   version,
		ScannedAt: time.Now(),
	}

	// Get wheel/sdist URL from PyPI
	tarballURL, resolvedVersion, err := getPypiTarballURL(ctx, pkg, version)
	if err != nil {
		result.Error = fmt.Sprintf("failed to get tarball URL: %v", err)
		return result, nil
	}
	result.Version = resolvedVersion

	files, err := extractKeyFiles(ctx, tarballURL)
	if err != nil {
		result.Error = fmt.Sprintf("failed to extract package: %v", err)
		return result, nil
	}

	prompt := buildAnalysisPrompt(pkg, resolvedVersion, files)

	aiResponse, err := s.callClaude(ctx, prompt)
	if err != nil {
		result.Error = fmt.Sprintf("AI analysis failed: %v", err)
		return result, nil
	}

	if err := parseAIResponse(aiResponse, result); err != nil {
		result.Error = fmt.Sprintf("failed to parse AI response: %v", err)
		result.Summary = aiResponse
		return result, nil
	}

	return result, nil
}

// buildAnalysisPrompt creates the security analysis prompt for Claude.
func buildAnalysisPrompt(pkg, version string, files map[string]string) string {
	var sb strings.Builder

	sb.WriteString(fmt.Sprintf(`You are a supply chain security expert analyzing the npm/PyPI package "%s" version "%s" for malicious code.

Analyze the following package files and identify any security threats. Focus specifically on:

1. CREDENTIAL THEFT: Does any code read SSH keys (~/.ssh/), AWS credentials (~/.aws/credentials), environment variables with API keys, .env files, browser cookies, crypto wallet files?

2. DATA EXFILTRATION: Does any code send data to external servers? Look for HTTP requests, WebSocket connections, DNS lookups that could carry stolen data.

3. PERSISTENCE MECHANISMS: Does any code write .pth files (Python), modify shell profiles, add cron jobs, create startup items, or use any other persistence technique that survives package removal?

4. POSTINSTALL EXECUTION: Does any code run during npm install / pip install via postinstall hooks, setup.py install commands, or similar? What does it actually do?

5. OBFUSCATION: Is any code intentionally obfuscated (hex encoding, base64, eval, dynamic requires) to hide its purpose?

6. PROCESS EXECUTION: Does any code spawn child processes, execute system commands, or run shell scripts?

7. SUPPLY CHAIN INDICATORS: Are there suspicious dependencies, version pinning to unusual packages, or injection of unexpected code?

Package files to analyze:
---
`, pkg, version))

	// Add file contents (truncated for large files)
	for filename, content := range files {
		if len(content) > 3000 {
			content = content[:3000] + "\n... [truncated]"
		}
		sb.WriteString(fmt.Sprintf("\n### %s\n```\n%s\n```\n", filename, content))
	}

	sb.WriteString(`
---

Respond ONLY with a JSON object in exactly this format (no markdown, no preamble):
{
  "score": <0-100 risk score>,
  "verdict": "<CLEAN|WARNING|CRITICAL>",
  "summary": "<one sentence summary of what this package does and whether it is safe>",
  "findings": [
    {
      "type": "<credential_theft|data_exfiltration|persistence|obfuscation|process_execution|supply_chain|other>",
      "severity": "<critical|high|medium|low>",
      "description": "<what this code does>",
      "evidence": "<the specific code or pattern that triggered this>",
      "mitigation": "<what the developer should do>"
    }
  ]
}

If the package is clean, return score 0, verdict CLEAN, empty findings array.
Be precise. Only flag real threats, not normal patterns like logging or network requests for legitimate functionality.`)

	return sb.String()
}

// callClaude sends the prompt to the Anthropic API and returns the text response.
func (s *Scanner) callClaude(ctx context.Context, prompt string) (string, error) {
	reqBody := map[string]any{
		"model":      s.model,
		"max_tokens": 2000,
		"messages": []map[string]string{
			{"role": "user", "content": prompt},
		},
	}

	body, _ := json.Marshal(reqBody)

	req, err := http.NewRequestWithContext(ctx, "POST",
		"https://api.anthropic.com/v1/messages", bytes.NewReader(body))
	if err != nil {
		return "", err
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-api-key", s.anthropicKey)
	req.Header.Set("anthropic-version", "2023-06-01")

	client := &http.Client{Timeout: 60 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("API request failed: %w", err)
	}
	defer resp.Body.Close()

	var result struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return "", fmt.Errorf("decoding response: %w", err)
	}

	if result.Error != nil {
		return "", fmt.Errorf("API error: %s", result.Error.Message)
	}

	for _, c := range result.Content {
		if c.Type == "text" {
			return c.Text, nil
		}
	}

	return "", fmt.Errorf("no text content in response")
}

// parseAIResponse parses the JSON response from Claude into an AIResult.
func parseAIResponse(raw string, result *AIResult) error {
	// Strip markdown code fences if present
	raw = strings.TrimSpace(raw)
	raw = strings.TrimPrefix(raw, "```json")
	raw = strings.TrimPrefix(raw, "```")
	raw = strings.TrimSuffix(raw, "```")
	raw = strings.TrimSpace(raw)

	var parsed struct {
		Score    float64   `json:"score"`
		Verdict  string    `json:"verdict"`
		Summary  string    `json:"summary"`
		Findings []Finding `json:"findings"`
	}

	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		return err
	}

	result.Score = parsed.Score
	result.Verdict = parsed.Verdict
	result.Summary = parsed.Summary
	result.Findings = parsed.Findings

	if result.Verdict == "" {
		if result.Score >= 70 {
			result.Verdict = "CRITICAL"
		} else if result.Score >= 40 {
			result.Verdict = "WARNING"
		} else {
			result.Verdict = "CLEAN"
		}
	}

	return nil
}

// extractKeyFiles downloads a tarball and extracts security-relevant files.
// Returns a map of filename → content.
func extractKeyFiles(ctx context.Context, tarballURL string) (map[string]string, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", tarballURL, nil)
	if err != nil {
		return nil, err
	}

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("downloading tarball: %w", err)
	}
	defer resp.Body.Close()

	// Limit download to 10MB
	limited := io.LimitReader(resp.Body, 10*1024*1024)

	gz, err := gzip.NewReader(limited)
	if err != nil {
		return nil, fmt.Errorf("decompressing: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	files := make(map[string]string)

	// Files we care about for security analysis
	interestingFiles := map[string]bool{
		"package.json": true,
		"setup.py":     true,
		"setup.cfg":    true,
		"pyproject.toml": true,
		"MANIFEST.in":  true,
	}
	interestingExts := map[string]bool{
		".js": true, ".ts": true, ".py": true, ".sh": true, ".bash": true,
	}
	interestingPatterns := []string{
		"postinstall", "preinstall", "install", "setup", "init",
		"index", "main", "lib", ".pth",
	}

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			break
		}

		// Skip directories and large files
		if hdr.Typeflag == tar.TypeDir || hdr.Size > 500*1024 {
			continue
		}

		name := hdr.Name
		// Strip leading path component (package/file.js → file.js)
		if idx := strings.Index(name, "/"); idx >= 0 {
			name = name[idx+1:]
		}

		baseName := name
		if idx := strings.LastIndex(name, "/"); idx >= 0 {
			baseName = name[idx+1:]
		}

		ext := ""
		if idx := strings.LastIndex(baseName, "."); idx >= 0 {
			ext = baseName[idx:]
		}

		shouldRead := interestingFiles[baseName] || interestingExts[ext]
		if !shouldRead {
			lowerName := strings.ToLower(baseName)
			for _, pattern := range interestingPatterns {
				if strings.Contains(lowerName, pattern) {
					shouldRead = true
					break
				}
			}
		}

		if !shouldRead {
			continue
		}

		content, err := io.ReadAll(io.LimitReader(tr, 50*1024)) // max 50KB per file
		if err != nil {
			continue
		}

		files[name] = string(content)

		// Stop after 15 files to keep prompt manageable
		if len(files) >= 15 {
			break
		}
	}

	return files, nil
}

// getNpmTarballURL gets the tarball download URL for an npm package.
func getNpmTarballURL(ctx context.Context, pkg, version string) (string, string, error) {
	url := fmt.Sprintf("https://registry.npmjs.org/%s", pkg)
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	req.Header.Set("Accept", "application/json")

	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()

	var meta struct {
		DistTags map[string]string `json:"dist-tags"`
		Versions map[string]struct {
			Dist struct {
				Tarball string `json:"tarball"`
			} `json:"dist"`
		} `json:"versions"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&meta); err != nil {
		return "", "", err
	}

	if version == "" {
		version = meta.DistTags["latest"]
	}

	v, ok := meta.Versions[version]
	if !ok {
		return "", "", fmt.Errorf("version %s not found", version)
	}

	return v.Dist.Tarball, version, nil
}

// getPypiTarballURL gets the source distribution URL for a PyPI package.
func getPypiTarballURL(ctx context.Context, pkg, version string) (string, string, error) {
	url := fmt.Sprintf("https://pypi.org/pypi/%s/json", pkg)
	if version != "" {
		url = fmt.Sprintf("https://pypi.org/pypi/%s/%s/json", pkg, version)
	}

	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()

	var meta struct {
		Info struct {
			Version string `json:"version"`
		} `json:"info"`
		URLs []struct {
			PackageType string `json:"packagetype"`
			URL         string `json:"url"`
			Filename    string `json:"filename"`
		} `json:"urls"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&meta); err != nil {
		return "", "", err
	}

	resolvedVersion := meta.Info.Version

	// Prefer source distribution (.tar.gz)
	for _, u := range meta.URLs {
		if u.PackageType == "sdist" {
			return u.URL, resolvedVersion, nil
		}
	}

	// Fall back to any available
	if len(meta.URLs) > 0 {
		return meta.URLs[0].URL, resolvedVersion, nil
	}

	return "", "", fmt.Errorf("no downloadable files found")
}
