package confusion

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
)

// ConfusionResult is one package that may be vulnerable to dependency confusion.
type ConfusionResult struct {
	Name        string
	Ecosystem   string
	ExistsPublic bool   // does this name exist on the public registry?
	PublicVersion string
	PublicAge   string  // how old is the public package?
	Risk        string  // high / medium / low
	Reason      string
}

// ScanResult is the full confusion scan result.
type ScanResult struct {
	Source   string
	Packages []ConfusionResult
	Score    float64
}

// ScanPackageJSON reads a package.json and checks each dependency
// for dependency confusion risk.
func ScanPackageJSON(path string) (*ScanResult, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}

	var pkg struct {
		Name            string            `json:"name"`
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
		Private         bool              `json:"private"`
	}
	if err := json.Unmarshal(data, &pkg); err != nil {
		return nil, fmt.Errorf("parsing package.json: %w", err)
	}

	// Merge all deps
	allDeps := map[string]string{}
	for k, v := range pkg.Dependencies {
		allDeps[k] = v
	}
	for k, v := range pkg.DevDependencies {
		allDeps[k] = v
	}

	result := &ScanResult{Source: path}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	for depName := range allDeps {
		res := checkNpmConfusion(ctx, depName)
		if res != nil {
			result.Packages = append(result.Packages, *res)
		}
	}

	result.Score = calculateConfusionScore(result.Packages)
	return result, nil
}

// ScanRequirementsTxt reads requirements.txt and checks for confusion.
func ScanRequirementsTxt(path string) (*ScanResult, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}

	result := &ScanResult{Source: path}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Strip version specifier: requests>=2.0 -> requests
		name := strings.FieldsFunc(line, func(r rune) bool {
			return r == '>' || r == '<' || r == '=' || r == '!' || r == '['
		})[0]
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}

		res := checkPypiConfusion(ctx, name)
		if res != nil {
			result.Packages = append(result.Packages, *res)
		}
	}

	result.Score = calculateConfusionScore(result.Packages)
	return result, nil
}

// checkNpmConfusion checks if a package name looks like an internal package
// that could be confused with a public one.
func checkNpmConfusion(ctx context.Context, name string) *ConfusionResult {
	// Heuristics for "looks internal":
	// - Scoped packages: @company/package-name
	// - Names with internal keywords: internal, private, corp, local
	internalKeywords := []string{
		"internal", "private", "corp", "local", "dev-only",
		"test-pkg", "mock-", "-mock", "stub-",
	}

	looksInternal := false
	reason := ""

	if strings.HasPrefix(name, "@") {
		// Scoped package — check if the scope is a known public org
		knownPublicScopes := []string{
			"@types/", "@babel/", "@angular/", "@vue/", "@react/",
			"@nestjs/", "@jest/", "@testing-library/", "@aws-sdk/",
			"@google-cloud/", "@microsoft/", "@azure/",
		}
		isKnownPublic := false
		for _, scope := range knownPublicScopes {
			if strings.HasPrefix(name, scope) {
				isKnownPublic = true
				break
			}
		}
		if !isKnownPublic {
			looksInternal = true
			reason = "scoped package with unknown scope — may be internal"
		}
	}

	for _, kw := range internalKeywords {
		if strings.Contains(strings.ToLower(name), kw) {
			looksInternal = true
			reason = fmt.Sprintf("name contains internal keyword: %s", kw)
			break
		}
	}

	if !looksInternal {
		return nil
	}

	// Check if it exists on public npm
	client := &http.Client{Timeout: 8 * time.Second}
	url := fmt.Sprintf("https://registry.npmjs.org/%s", name)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	resp, err := client.Do(req)

	result := &ConfusionResult{
		Name:      name,
		Ecosystem: "npm",
		Reason:    reason,
	}

	if err != nil || resp.StatusCode == 404 {
		// Not on public registry — this is the confusion risk
		result.ExistsPublic = false
		result.Risk = "high"
		result.Reason = reason + " — NOT found on public npm (attacker could register this name)"
	} else {
		resp.Body.Close()
		result.ExistsPublic = true
		result.Risk = "low"
		result.Reason = reason + " — exists on public npm (lower confusion risk)"
	}

	return result
}

func checkPypiConfusion(ctx context.Context, name string) *ConfusionResult {
	internalKeywords := []string{
		"internal", "private", "corp", "local", "dev-only", "mock-", "stub-",
	}

	looksInternal := false
	reason := ""

	for _, kw := range internalKeywords {
		if strings.Contains(strings.ToLower(name), kw) {
			looksInternal = true
			reason = fmt.Sprintf("name contains internal keyword: %s", kw)
			break
		}
	}

	if !looksInternal {
		return nil
	}

	client := &http.Client{Timeout: 8 * time.Second}
	url := fmt.Sprintf("https://pypi.org/pypi/%s/json", name)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	resp, err := client.Do(req)

	result := &ConfusionResult{
		Name:      name,
		Ecosystem: "pypi",
		Reason:    reason,
	}

	if err != nil || resp.StatusCode == 404 {
		result.ExistsPublic = false
		result.Risk = "high"
		result.Reason = reason + " — NOT found on PyPI (attacker could register this name)"
	} else {
		resp.Body.Close()
		result.ExistsPublic = true
		result.Risk = "low"
		result.Reason = reason + " — exists on PyPI (lower confusion risk)"
	}

	return result
}

func calculateConfusionScore(results []ConfusionResult) float64 {
	if len(results) == 0 {
		return 0
	}
	high := 0
	for _, r := range results {
		if r.Risk == "high" {
			high++
		}
	}
	if high == 0 {
		return 5
	}
	score := float64(high) * 25.0
	if score > 100 {
		return 100
	}
	return score
}
