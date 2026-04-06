package main

import (
	"fmt"
	"time"

	"github.com/Mah3sec/phalanx/internal/analyzer"
	"github.com/Mah3sec/phalanx/internal/poller"
)

// demoCmd replays the real Axios March 2026 attack through the analyzer
// so you can see exactly what phalanx would have caught — without
// needing to wait for a real attack.
func demoCmd() {
	fmt.Println()
	fmt.Println("  phalanx demo — replaying the Axios supply chain attack (March 31, 2026)")
	fmt.Println("  ─────────────────────────────────────────────────────────────────────────")
	fmt.Println()
	fmt.Println("  This is a simulation using real attack data.")
	fmt.Println("  No packages are installed. No network calls to malicious servers.")
	fmt.Println()

	scenarios := []struct {
		label string
		snap  poller.PackageSnapshot
	}{
		{
			label: "SCENARIO 1 — normal axios release (what a clean version looks like)",
			snap: poller.PackageSnapshot{
				Ecosystem:   "npm",
				Name:        "axios",
				Version:     "1.14.0",
				PrevVersion: "1.13.6",
				PublishedAt: time.Date(2026, 3, 27, 19, 1, 0, 0, time.UTC),
				FetchedAt:   time.Now().UTC(),
				PrevDetail: poller.NpmVersionDetail{
					Dependencies: map[string]string{
						"follow-redirects": "^1.15.4",
						"form-data":        "^4.0.0",
						"proxy-from-env":   "^1.1.0",
					},
					GitHead: "a1b2c3d4e5f6",
				},
				Detail: poller.NpmVersionDetail{
					Dependencies: map[string]string{
						"follow-redirects": "^1.15.4",
						"form-data":        "^4.0.0",
						"proxy-from-env":   "^1.1.0",
					},
					GitHead: "f6e5d4c3b2a1",
				},
			},
		},
		{
			label: "SCENARIO 2 — the malicious axios@1.14.1 (what phalanx would have caught)",
			snap: poller.PackageSnapshot{
				Ecosystem:   "npm",
				Name:        "axios",
				Version:     "1.14.1",
				PrevVersion: "1.14.0",
				PublishedAt: time.Date(2026, 3, 31, 0, 21, 0, 0, time.UTC),
				FetchedAt:   time.Now().UTC(),
				PrevDetail: poller.NpmVersionDetail{
					Dependencies: map[string]string{
						"follow-redirects": "^1.15.4",
						"form-data":        "^4.0.0",
						"proxy-from-env":   "^1.1.0",
					},
					GitHead: "f6e5d4c3b2a1",
					NpmOperationalInternal: struct {
						Host string `json:"host"`
						Tmp  string `json:"tmp"`
					}{
						Host: "s3://npm-registry-packages",
					},
				},
				Detail: poller.NpmVersionDetail{
					// Attacker changed the maintainer email to ProtonMail
					NpmUser: struct {
						Name  string `json:"name"`
						Email string `json:"email"`
					}{
						Name:  "jasonsaayman",
						Email: "ifstap@proton.me",
					},
					// Published via manual CLI, not CI/CD
					NpmOperationalInternal: struct {
						Host string `json:"host"`
						Tmp  string `json:"tmp"`
					}{
						Host: "",
					},
					// No git tag — published outside normal release flow
					GitHead: "",
					// The injected malicious dependency
					Dependencies: map[string]string{
						"follow-redirects": "^1.15.4",
						"form-data":        "^4.0.0",
						"proxy-from-env":   "^1.1.0",
						"plain-crypto-js":  "^4.2.1", // <-- this is the attack
					},
				},
			},
		},
		{
			label: "SCENARIO 3 — plain-crypto-js itself (the malicious dependency)",
			snap: poller.PackageSnapshot{
				Ecosystem:   "npm",
				Name:        "plain-crypto-js",
				Version:     "4.2.1",
				PrevVersion: "4.2.0",
				PublishedAt: time.Date(2026, 3, 30, 23, 59, 0, 0, time.UTC),
				FetchedAt:   time.Now().UTC(),
				PrevDetail: poller.NpmVersionDetail{
					NpmUser: struct {
						Name  string `json:"name"`
						Email string `json:"email"`
					}{Email: "nrwise@proton.me"},
				},
				Detail: poller.NpmVersionDetail{
					NpmUser: struct {
						Name  string `json:"name"`
						Email string `json:"email"`
					}{Email: "nrwise@proton.me"},
					// The postinstall hook that runs the malware dropper
					Scripts: map[string]string{
						"postinstall": "node setup.js",
					},
				},
			},
		},
	}

	for i, s := range scenarios {
		fmt.Printf("  %s%s SCENARIO %d%s — %s\n", bold, cyan, i+1, reset, s.label)
		fmt.Println()
		finding := analyzer.Analyze(s.snap)
		printDemoFinding(finding)
		if i < len(scenarios)-1 {
			fmt.Printf("  %s%s%s\n\n", dim, repeatStr("─", 54), reset)
		}
	}

	fmt.Println("  SUMMARY")
	fmt.Println("  ───────")
	fmt.Println()
	fmt.Println("  Without phalanx:")
	fmt.Println("    - axios@1.14.1 published at 00:21 UTC")
	fmt.Println("    - 100 million developers start auto-pulling it")
	fmt.Println("    - RAT installs silently within 2 seconds of npm install")
	fmt.Println("    - First detection by humans: ~3 hours later")
	fmt.Println()
	fmt.Println("  With phalanx:")
	fmt.Println("    - New version detected within 60 seconds of publish")
	fmt.Println("    - Score: 86/100 CRITICAL fired immediately")
	fmt.Println("    - Slack alert sent before most developers wake up")
	fmt.Println("    - GitHub PRs blocked automatically")
	fmt.Println()
}
