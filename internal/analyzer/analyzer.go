package analyzer

import (
	"strings"

	"github.com/Mah3sec/phalanx/internal/poller"
)

// Signal is one suspicious finding produced by the analyzer.
type Signal struct {
	Type        string  // e.g. "publisher_email_changed"
	Description string  // human-readable explanation
	Weight      float64 // how much this contributes to the risk score (0-100)
	Evidence    string  // raw data that triggered this signal
}

// Finding is the full analysis result for one package snapshot.
type Finding struct {
	Snapshot poller.PackageSnapshot
	Signals  []Signal
	Score    float64 // 0-100 composite risk score
}

// Analyze runs all detection checks against a snapshot and returns a Finding.
func Analyze(snap poller.PackageSnapshot) Finding {
	var signals []Signal

	signals = append(signals, checkPublisherEmail(snap)...)
	signals = append(signals, checkPublishMethod(snap)...)
	signals = append(signals, checkNewDependencies(snap)...)
	signals = append(signals, checkPostinstallHook(snap)...)
	signals = append(signals, checkMissingGitHead(snap)...)
	signals = append(signals, checkSuspiciousScriptContent(snap)...)

	return Finding{
		Snapshot: snap,
		Signals:  signals,
		Score:    score(signals),
	}
}

// ── Individual checks ────────────────────────────────────────────────────────

// checkPublisherEmail detects when the publisher email domain changes between
// versions — one of the clearest signs of account takeover (as in Axios).
func checkPublisherEmail(snap poller.PackageSnapshot) []Signal {
	if snap.PrevVersion == "" {
		return nil // first ever version, no baseline
	}
	prev := snap.PrevDetail.NpmUser.Email
	curr := snap.Detail.NpmUser.Email
	if prev == "" || curr == "" || prev == curr {
		return nil
	}

	prevDomain := emailDomain(prev)
	currDomain := emailDomain(curr)

	if prevDomain == currDomain {
		return nil
	}

	weight := 35.0
	// Extra weight for known privacy/attacker-preferred domains
	suspiciousDomains := []string{"proton.me", "protonmail.com", "tutanota.com", "guerrillamail.com"}
	for _, d := range suspiciousDomains {
		if currDomain == d {
			weight = 50.0
			break
		}
	}

	return []Signal{{
		Type:        "publisher_email_changed",
		Description: "Publisher email domain changed between versions",
		Weight:      weight,
		Evidence:    prev + " → " + curr,
	}}
}

// checkPublishMethod detects when a package shifts from automated CI publishing
// to a manual CLI publish — a sign the attacker used stolen credentials directly.
// npm encodes this in _npmOperationalInternal.host ("s3" = CI, missing = manual).
func checkPublishMethod(snap poller.PackageSnapshot) []Signal {
	prevHost := snap.PrevDetail.NpmOperationalInternal.Host
	currHost := snap.Detail.NpmOperationalInternal.Host

	if snap.PrevVersion == "" || prevHost == currHost {
		return nil
	}

	// Previous version was published via S3/CI, this one is not
	if strings.Contains(prevHost, "s3") && currHost == "" {
		return []Signal{{
			Type:        "publish_method_changed",
			Description: "Package shifted from CI/CD publish to manual CLI publish",
			Weight:      40.0,
			Evidence:    "prev host: " + prevHost + " → curr host: (manual)",
		}}
	}
	return nil
}

// checkNewDependencies detects when a new version adds dependencies that were
// not present in any previous version — the Axios attack added plain-crypto-js.
func checkNewDependencies(snap poller.PackageSnapshot) []Signal {
	if snap.PrevVersion == "" {
		return nil
	}

	var signals []Signal
	prevDeps := snap.PrevDetail.Dependencies
	currDeps := snap.Detail.Dependencies

	for dep := range currDeps {
		if _, existed := prevDeps[dep]; !existed {
			weight := 25.0

			// Amplify if the new dep itself looks suspicious
			if looksLikeTyposquat(dep, knownLegitPackages) {
				weight = 45.0
			}

			signals = append(signals, Signal{
				Type:        "new_dependency_added",
				Description: "New dependency appeared that was not in previous version",
				Weight:      weight,
				Evidence:    dep + "@" + currDeps[dep],
			})
		}
	}
	return signals
}

// checkPostinstallHook detects a postinstall script in any direct or transitive
// new dependency — postinstall is the execution vector in most supply chain attacks.
func checkPostinstallHook(snap poller.PackageSnapshot) []Signal {
	scripts := snap.Detail.Scripts
	if scripts == nil {
		return nil
	}

	var signals []Signal
	hookKeys := []string{"postinstall", "install", "preinstall"}
	for _, key := range hookKeys {
		if val, ok := scripts[key]; ok {
			weight := 30.0
			signals = append(signals, Signal{
				Type:        "postinstall_hook_present",
				Description: "Package declares an install-time script hook",
				Weight:      weight,
				Evidence:    key + ": " + val,
			})
		}
	}
	return signals
}

// checkMissingGitHead detects when a published version has no gitHead field
// while previous versions did — indicates the package was published outside
// the normal git-tagged release process.
func checkMissingGitHead(snap poller.PackageSnapshot) []Signal {
	if snap.PrevVersion == "" {
		return nil
	}
	prevGit := snap.PrevDetail.GitHead
	currGit := snap.Detail.GitHead

	if prevGit != "" && currGit == "" {
		return []Signal{{
			Type:        "missing_git_head",
			Description: "Version published without a git commit reference",
			Weight:      20.0,
			Evidence:    "previous version had gitHead: " + prevGit,
		}}
	}
	return nil
}

// checkSuspiciousScriptContent scans postinstall script values for patterns
// commonly used in malware droppers: base64, eval, obfuscation markers.
func checkSuspiciousScriptContent(snap poller.PackageSnapshot) []Signal {
	scripts := snap.Detail.Scripts
	if scripts == nil {
		return nil
	}

	suspiciousPatterns := []struct {
		pattern string
		label   string
		weight  float64
	}{
		{"eval(", "eval() call in script", 40.0},
		{"base64", "base64 encoding in script", 25.0},
		{"atob(", "atob() decode in script", 25.0},
		{"fromCharCode", "char code obfuscation", 30.0},
		{"require('child_process')", "child_process usage", 45.0},
		{"require(\"child_process\")", "child_process usage", 45.0},
		{"exec(", "exec() call in script", 35.0},
		{"curl ", "curl network call", 40.0},
		{"wget ", "wget network call", 40.0},
	}

	var signals []Signal
	for _, script := range scripts {
		for _, p := range suspiciousPatterns {
			if strings.Contains(script, p.pattern) {
				signals = append(signals, Signal{
					Type:        "suspicious_script_content",
					Description: p.label,
					Weight:      p.weight,
					Evidence:    "pattern '" + p.pattern + "' found in: " + truncate(script, 120),
				})
			}
		}
	}
	return signals
}

// ── Scoring ──────────────────────────────────────────────────────────────────

// score converts a slice of signals into a 0-100 composite risk score.
// Uses a diminishing-returns formula so multiple weak signals don't
// automatically max out the score, but a single strong one can.
func score(signals []Signal) float64 {
	if len(signals) == 0 {
		return 0
	}
	// Combine using: score = 100 * (1 - product of (1 - w/100) for each signal)
	// This means: two 50-point signals → 75, not 100
	combined := 1.0
	for _, s := range signals {
		combined *= (1.0 - s.Weight/100.0)
	}
	result := (1.0 - combined) * 100.0
	if result > 100 {
		result = 100
	}
	return result
}

// ── Helpers ──────────────────────────────────────────────────────────────────

func emailDomain(email string) string {
	parts := strings.Split(email, "@")
	if len(parts) != 2 {
		return ""
	}
	return strings.ToLower(parts[1])
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

// knownLegitPackages is a small seed list of popular packages whose names
// could be typosquatted. In production this would load from signatures/.
var knownLegitPackages = []string{
	"crypto-js", "axios", "lodash", "express", "react", "vue",
	"webpack", "babel", "typescript", "eslint", "prettier",
	"requests", "numpy", "pandas", "flask", "django",
}

// looksLikeTyposquat checks if a package name is suspiciously similar to
// a known legitimate package — e.g. "plain-crypto-js" vs "crypto-js".
func looksLikeTyposquat(name string, known []string) bool {
	nameLower := strings.ToLower(name)
	for _, k := range known {
		if name == k {
			return false // it IS the legit package
		}
		// Check if the legit name appears as a substring
		if strings.Contains(nameLower, strings.ToLower(k)) {
			return true
		}
	}
	return false
}
