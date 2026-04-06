package cicd

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Finding represents one suspicious pattern found in a CI/CD file.
type Finding struct {
	File        string
	Line        int
	Type        string
	Description string
	Evidence    string
	Weight      float64
	Mitigation  string
}

// Result is the full scan result for a repository.
type Result struct {
	Path     string
	Files    int
	Findings []Finding
	Score    float64
}

// ScanRepo scans all CI/CD workflow files in a directory.
// Supports: .github/workflows/, .gitlab-ci.yml, Jenkinsfile, .circleci/
func ScanRepo(repoPath string) (*Result, error) {
	result := &Result{Path: repoPath}

	// Collect all CI/CD files
	ciFiles := []string{}

	// GitHub Actions
	ghWorkflows := filepath.Join(repoPath, ".github", "workflows")
	if entries, err := os.ReadDir(ghWorkflows); err == nil {
		for _, e := range entries {
			if !e.IsDir() && (strings.HasSuffix(e.Name(), ".yml") || strings.HasSuffix(e.Name(), ".yaml")) {
				ciFiles = append(ciFiles, filepath.Join(ghWorkflows, e.Name()))
			}
		}
	}

	// GitLab CI
	for _, name := range []string{".gitlab-ci.yml", ".gitlab-ci.yaml"} {
		if _, err := os.Stat(filepath.Join(repoPath, name)); err == nil {
			ciFiles = append(ciFiles, filepath.Join(repoPath, name))
		}
	}

	// CircleCI
	circleCI := filepath.Join(repoPath, ".circleci", "config.yml")
	if _, err := os.Stat(circleCI); err == nil {
		ciFiles = append(ciFiles, circleCI)
	}

	// Jenkinsfile
	if _, err := os.Stat(filepath.Join(repoPath, "Jenkinsfile")); err == nil {
		ciFiles = append(ciFiles, filepath.Join(repoPath, "Jenkinsfile"))
	}

	if len(ciFiles) == 0 {
		return result, fmt.Errorf("no CI/CD files found in %s", repoPath)
	}

	result.Files = len(ciFiles)

	for _, f := range ciFiles {
		findings, err := scanFile(f)
		if err != nil {
			continue
		}
		result.Findings = append(result.Findings, findings...)
	}

	result.Score = scoreFindings(result.Findings)
	return result, nil
}

// ScanFile scans a single CI/CD file.
func ScanFile(path string) (*Result, error) {
	findings, err := scanFile(path)
	if err != nil {
		return nil, err
	}
	result := &Result{
		Path:     path,
		Files:    1,
		Findings: findings,
		Score:    scoreFindings(findings),
	}
	return result, nil
}

func scanFile(path string) ([]Finding, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var findings []Finding
	scanner := bufio.NewScanner(f)
	lineNum := 0
	var lines []string

	for scanner.Scan() {
		lines = append(lines, scanner.Text())
	}

	for i, line := range lines {
		lineNum = i + 1
		lower := strings.ToLower(line)
		trimmed := strings.TrimSpace(line)

		// ── Pattern 1: curl/wget piped directly to shell ─────────────────────
		if (strings.Contains(lower, "curl ") || strings.Contains(lower, "wget ")) &&
			(strings.Contains(lower, "| sh") || strings.Contains(lower, "| bash") ||
				strings.Contains(lower, "| python") || strings.Contains(lower, "| node")) {
			findings = append(findings, Finding{
				File:        path,
				Line:        lineNum,
				Type:        "curl_pipe_shell",
				Description: "Remote script downloaded and executed directly — classic supply chain vector",
				Evidence:    trimmed,
				Weight:      70,
				Mitigation:  "Download the script first, audit it, then run it explicitly. Never pipe curl directly to shell.",
			})
		}

		// ── Pattern 2: Secret/token exfiltration via curl ────────────────────
		if strings.Contains(lower, "curl") &&
			(strings.Contains(lower, "secret") || strings.Contains(lower, "token") ||
				strings.Contains(lower, "aws_") || strings.Contains(lower, "api_key") ||
				strings.Contains(lower, "password")) &&
			(strings.Contains(lower, "http") || strings.Contains(lower, "webhook")) {
			findings = append(findings, Finding{
				File:        path,
				Line:        lineNum,
				Type:        "secret_exfiltration",
				Description: "Potential secret/credential being sent to external URL",
				Evidence:    trimmed,
				Weight:      80,
				Mitigation:  "Review this step carefully. Secrets should never be sent to external endpoints.",
			})
		}

		// ── Pattern 3: Unversioned/unpinned external GitHub Action ───────────
		if strings.Contains(trimmed, "uses:") && strings.Contains(trimmed, "@") {
			action := strings.TrimPrefix(trimmed, "uses:")
			action = strings.TrimSpace(action)
			// Pinned to a branch name (not a SHA or version tag) is risky
			if strings.HasSuffix(action, "@main") || strings.HasSuffix(action, "@master") {
				findings = append(findings, Finding{
					File:        path,
					Line:        lineNum,
					Type:        "unpinned_action",
					Description: "GitHub Action pinned to branch (main/master) not a specific SHA — can be silently updated",
					Evidence:    trimmed,
					Weight:      40,
					Mitigation:  "Pin actions to a full commit SHA: uses: actions/checkout@a81bbbf8298c0fa03ea29cdc473d45769f953675",
				})
			}
		}

		// ── Pattern 4: Writing to GITHUB_ENV with external input ─────────────
		if strings.Contains(lower, "github_env") && strings.Contains(lower, ">>") &&
			(strings.Contains(lower, "input") || strings.Contains(lower, "event") ||
				strings.Contains(lower, "github.event")) {
			findings = append(findings, Finding{
				File:        path,
				Line:        lineNum,
				Type:        "env_injection",
				Description: "External input written to GITHUB_ENV — potential environment variable injection",
				Evidence:    trimmed,
				Weight:      65,
				Mitigation:  "Never write untrusted input directly to GITHUB_ENV. Sanitize inputs first.",
			})
		}

		// ── Pattern 5: eval or exec of dynamic content ───────────────────────
		if strings.Contains(lower, "eval ") || strings.Contains(lower, "eval(") {
			if !strings.HasPrefix(trimmed, "#") {
				findings = append(findings, Finding{
					File:        path,
					Line:        lineNum,
					Type:        "eval_usage",
					Description: "eval() used in CI step — can execute arbitrary code if input is attacker-controlled",
					Evidence:    trimmed,
					Weight:      55,
					Mitigation:  "Avoid eval. Use explicit commands with validated inputs instead.",
				})
			}
		}

		// ── Pattern 6: Suspicious outbound network calls ──────────────────────
		suspiciousDomains := []string{
			"ngrok.io", "webhook.site", "requestbin", "pipedream.net",
			"burpcollaborator", "interact.sh", "oastify.com",
		}
		for _, domain := range suspiciousDomains {
			if strings.Contains(lower, domain) {
				findings = append(findings, Finding{
					File:        path,
					Line:        lineNum,
					Type:        "suspicious_destination",
					Description: fmt.Sprintf("Known data-exfiltration/testing domain detected: %s", domain),
					Evidence:    trimmed,
					Weight:      75,
					Mitigation:  "This domain is commonly used in data exfiltration. Investigate immediately.",
				})
			}
		}

		// ── Pattern 7: npm install with --ignore-scripts disabled explicitly ──
		if strings.Contains(lower, "npm install") && strings.Contains(lower, "--ignore-scripts=false") {
			findings = append(findings, Finding{
				File:        path,
				Line:        lineNum,
				Type:        "scripts_enabled_explicitly",
				Description: "npm install explicitly enables postinstall scripts — risky in CI",
				Evidence:    trimmed,
				Weight:      35,
				Mitigation:  "Remove --ignore-scripts=false. Let npm use its default or explicitly set --ignore-scripts.",
			})
		}

		// ── Pattern 8: Typosquat of known GitHub Actions ─────────────────────
		knownActions := map[string]string{
			"@acitons/": "@actions/",
			"@actons/":  "@actions/",
			"@actins/":  "@actions/",
			"@action/":  "@actions/",
		}
		for typo, real := range knownActions {
			if strings.Contains(lower, typo) {
				findings = append(findings, Finding{
					File:        path,
					Line:        lineNum,
					Type:        "action_typosquat",
					Description: fmt.Sprintf("Possible typosquat of %s detected: %s", real, typo),
					Evidence:    trimmed,
					Weight:      90,
					Mitigation:  fmt.Sprintf("Change to the correct action: %s", real),
				})
			}
		}
	}

	return findings, nil
}

func scoreFindings(findings []Finding) float64 {
	if len(findings) == 0 {
		return 0
	}
	combined := 1.0
	for _, f := range findings {
		combined *= (1.0 - f.Weight/100.0)
	}
	score := (1.0 - combined) * 100.0
	if score > 100 {
		return 100
	}
	return score
}
