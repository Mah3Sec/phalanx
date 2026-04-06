package reposcan

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// RepoFinding is one suspicious signal found in a repository.
type RepoFinding struct {
	Type        string
	Description string
	Evidence    string
	Weight      float64
	Mitigation  string
	URL         string
}

// RepoResult is the full scan result for a repository.
type RepoResult struct {
	Repo     string
	Findings []RepoFinding
	Score    float64
}

type ghCommit struct {
	SHA    string `json:"sha"`
	Commit struct {
		Message string `json:"message"`
		Author  struct {
			Name  string `json:"name"`
			Email string `json:"email"`
			Date  string `json:"date"`
		} `json:"author"`
	} `json:"commit"`
	Author *struct {
		Login string `json:"login"`
	} `json:"author"`
	HTMLURL string `json:"html_url"`
}

type ghContributor struct {
	Login         string `json:"login"`
	Contributions int    `json:"contributions"`
	HTMLURL       string `json:"html_url"`
}

// ScanRepo scans a GitHub repository for supply chain attack signals.
// owner/repo format e.g. "axios/axios"
// token is optional but recommended to avoid rate limiting.
func ScanRepo(ctx context.Context, ownerRepo string, token string) (*RepoResult, error) {
	parts := strings.Split(strings.TrimPrefix(ownerRepo, "github.com/"), "/")
	if len(parts) < 2 {
		return nil, fmt.Errorf("invalid repo format — use owner/repo or github.com/owner/repo")
	}
	owner, repo := parts[0], parts[1]

	result := &RepoResult{Repo: ownerRepo}
	client := &http.Client{Timeout: 15 * time.Second}

	// ── Check 1: Recent commits ───────────────────────────────────────────────
	commits, err := fetchCommits(ctx, client, owner, repo, token, 20)
	if err == nil {
		findings := analyzeCommits(commits, owner, repo)
		result.Findings = append(result.Findings, findings...)
	}

	// ── Check 2: Contributors ─────────────────────────────────────────────────
	contributors, err := fetchContributors(ctx, client, owner, repo, token)
	if err == nil {
		findings := analyzeContributors(contributors)
		result.Findings = append(result.Findings, findings...)
	}

	// ── Check 3: Recent package.json changes ─────────────────────────────────
	pkgFindings := checkPackageJSONChanges(ctx, client, owner, repo, token, commits)
	result.Findings = append(result.Findings, pkgFindings...)

	result.Score = scoreRepoFindings(result.Findings)
	return result, nil
}

func fetchCommits(ctx context.Context, client *http.Client, owner, repo, token string, count int) ([]ghCommit, error) {
	url := fmt.Sprintf("https://api.github.com/repos/%s/%s/commits?per_page=%d", owner, repo, count)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	req.Header.Set("Accept", "application/vnd.github.v3+json")
	if token != "" {
		req.Header.Set("Authorization", "token "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("GitHub API returned %d", resp.StatusCode)
	}
	var commits []ghCommit
	json.NewDecoder(resp.Body).Decode(&commits)
	return commits, nil
}

func fetchContributors(ctx context.Context, client *http.Client, owner, repo, token string) ([]ghContributor, error) {
	url := fmt.Sprintf("https://api.github.com/repos/%s/%s/contributors?per_page=30", owner, repo)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	req.Header.Set("Accept", "application/vnd.github.v3+json")
	if token != "" {
		req.Header.Set("Authorization", "token "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("GitHub API returned %d", resp.StatusCode)
	}
	var contributors []ghContributor
	json.NewDecoder(resp.Body).Decode(&contributors)
	return contributors, nil
}

func analyzeCommits(commits []ghCommit, owner, repo string) []RepoFinding {
	var findings []RepoFinding

	for _, c := range commits {
		msg := strings.ToLower(c.Commit.Message)

		// Suspicious commit messages
		suspiciousTerms := []string{
			"backdoor", "malware", "trojan", "payload", "exfil",
			"steal", "keylog", "reverse shell", "c2", "command and control",
		}
		for _, term := range suspiciousTerms {
			if strings.Contains(msg, term) {
				findings = append(findings, RepoFinding{
					Type:        "suspicious_commit_message",
					Description: "Commit message contains suspicious security term",
					Evidence:    fmt.Sprintf("commit %s: %s", c.SHA[:8], c.Commit.Message),
					Weight:      60,
					Mitigation:  "Review this commit immediately: " + c.HTMLURL,
					URL:         c.HTMLURL,
				})
			}
		}

		// Commit from unknown/no author
		if c.Author == nil && c.Commit.Author.Email != "" {
			// No linked GitHub account — direct git push
			if strings.Contains(c.Commit.Author.Email, "noreply") ||
				strings.Contains(c.Commit.Author.Email, "proton") ||
				strings.Contains(c.Commit.Author.Email, "tutanota") {
				findings = append(findings, RepoFinding{
					Type:        "anonymous_commit_author",
					Description: "Commit from anonymous/privacy email — no linked GitHub account",
					Evidence:    fmt.Sprintf("commit %s by %s <%s>", c.SHA[:8], c.Commit.Author.Name, c.Commit.Author.Email),
					Weight:      35,
					Mitigation:  "Verify this commit is from a trusted contributor: " + c.HTMLURL,
					URL:         c.HTMLURL,
				})
			}
		}
	}

	return findings
}

func analyzeContributors(contributors []ghContributor) []RepoFinding {
	var findings []RepoFinding

	// Known typosquat patterns for contributor names
	// Attackers sometimes use usernames similar to maintainers
	for _, c := range contributors {
		login := strings.ToLower(c.Login)

		// Very few contributions from a contributor who just joined
		if c.Contributions == 1 {
			// Single-contribution accounts that have suspicious names
			suspiciousPatterns := []string{"security", "patch", "fix", "update", "maintainer"}
			for _, p := range suspiciousPatterns {
				if strings.Contains(login, p) {
					findings = append(findings, RepoFinding{
						Type:        "suspicious_contributor",
						Description: "Single-contribution account with security-related username",
						Evidence:    fmt.Sprintf("@%s — 1 contribution", c.Login),
						Weight:      25,
						Mitigation:  "Review what this account contributed: " + c.HTMLURL,
						URL:         c.HTMLURL,
					})
					break
				}
			}
		}
	}

	return findings
}

func checkPackageJSONChanges(ctx context.Context, client *http.Client, owner, repo, token string, commits []ghCommit) []RepoFinding {
	var findings []RepoFinding

	// Check if any recent commit modified package.json
	for _, c := range commits {
		// Fetch files changed in this commit
		url := fmt.Sprintf("https://api.github.com/repos/%s/%s/commits/%s", owner, repo, c.SHA)
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		req.Header.Set("Accept", "application/vnd.github.v3+json")
		if token != "" {
			req.Header.Set("Authorization", "token "+token)
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}

		var detail struct {
			Files []struct {
				Filename string `json:"filename"`
				Status   string `json:"status"`
				Patch    string `json:"patch"`
			} `json:"files"`
		}
		json.NewDecoder(resp.Body).Decode(&detail)
		resp.Body.Close()

		for _, f := range detail.Files {
			if f.Filename == "package.json" || f.Filename == "package-lock.json" {
				// Check if the patch adds a new dependency
				if strings.Contains(f.Patch, `"dependencies"`) ||
					strings.Contains(f.Patch, `"devDependencies"`) {
					// Count added lines with + prefix
					addedLines := 0
					for _, line := range strings.Split(f.Patch, "\n") {
						if strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++") {
							addedLines++
						}
					}
					if addedLines > 0 {
						findings = append(findings, RepoFinding{
							Type:        "package_json_dependency_change",
							Description: "package.json dependencies modified in recent commit",
							Evidence:    fmt.Sprintf("commit %s modified %s (+%d lines)", c.SHA[:8], f.Filename, addedLines),
							Weight:      30,
							Mitigation:  "Review dependency changes: " + c.HTMLURL,
							URL:         c.HTMLURL,
						})
					}
				}
			}
		}
	}

	return findings
}

func scoreRepoFindings(findings []RepoFinding) float64 {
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
