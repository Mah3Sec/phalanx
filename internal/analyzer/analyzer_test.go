package analyzer

import (
	"testing"

	"github.com/Mah3sec/phalanx/internal/poller"
)

// makeSnap is a helper that builds a minimal PackageSnapshot for tests.
func makeSnap(name, version, prevVersion string) poller.PackageSnapshot {
	return poller.PackageSnapshot{
		Ecosystem:   "npm",
		Name:        name,
		Version:     version,
		PrevVersion: prevVersion,
	}
}

// TestAxiosAttackPattern verifies that a snapshot mimicking the real Axios
// attack scores as critical (>= 70).
func TestAxiosAttackPattern(t *testing.T) {
	snap := makeSnap("axios", "1.14.1", "1.14.0")

	// Previous version: published via CI with gmail account
	snap.PrevDetail.NpmUser.Email = "jasonsaayman@gmail.com"
	snap.PrevDetail.NpmOperationalInternal.Host = "s3://npm-registry-packages"
	snap.PrevDetail.GitHead = "abc123def456"
	snap.PrevDetail.Dependencies = map[string]string{
		"follow-redirects": "^1.15.4",
		"form-data":        "^4.0.0",
		"proxy-from-env":   "^1.1.0",
	}

	// New (malicious) version: changed email, manual publish, no git tag, new dep
	snap.Detail.NpmUser.Email = "ifstap@proton.me"
	snap.Detail.NpmOperationalInternal.Host = "" // manual CLI publish
	snap.Detail.GitHead = ""                     // no git tag
	snap.Detail.Dependencies = map[string]string{
		"follow-redirects": "^1.15.4",
		"form-data":        "^4.0.0",
		"proxy-from-env":   "^1.1.0",
		"plain-crypto-js":  "^4.2.1", // injected malicious dep
	}

	finding := Analyze(snap)

	if finding.Score < 70 {
		t.Errorf("expected critical score (>=70) for Axios attack pattern, got %.1f", finding.Score)
		for _, s := range finding.Signals {
			t.Logf("  signal: [%s] %.0f pts — %s", s.Type, s.Weight, s.Evidence)
		}
	}

	// Should have detected at least 3 signals
	if len(finding.Signals) < 3 {
		t.Errorf("expected >= 3 signals, got %d", len(finding.Signals))
	}

	t.Logf("Axios attack score: %.1f with %d signals", finding.Score, len(finding.Signals))
}

// TestCleanRelease verifies that a normal version bump scores low.
func TestCleanRelease(t *testing.T) {
	snap := makeSnap("axios", "1.14.0", "1.13.0")

	snap.PrevDetail.NpmUser.Email = "jasonsaayman@gmail.com"
	snap.PrevDetail.NpmOperationalInternal.Host = "s3://npm-registry-packages"
	snap.PrevDetail.GitHead = "abc123"
	snap.PrevDetail.Dependencies = map[string]string{
		"follow-redirects": "^1.15.3",
		"form-data":        "^4.0.0",
		"proxy-from-env":   "^1.1.0",
	}

	// Same maintainer, same publish method, git tag present, no new deps
	snap.Detail.NpmUser.Email = "jasonsaayman@gmail.com"
	snap.Detail.NpmOperationalInternal.Host = "s3://npm-registry-packages"
	snap.Detail.GitHead = "def456"
	snap.Detail.Dependencies = map[string]string{
		"follow-redirects": "^1.15.4", // just a semver bump
		"form-data":        "^4.0.0",
		"proxy-from-env":   "^1.1.0",
	}

	finding := Analyze(snap)

	if finding.Score >= 40 {
		t.Errorf("expected low score (<40) for clean release, got %.1f", finding.Score)
		for _, s := range finding.Signals {
			t.Logf("  signal: [%s] %.0f pts — %s", s.Type, s.Weight, s.Evidence)
		}
	}

	t.Logf("Clean release score: %.1f with %d signals", finding.Score, len(finding.Signals))
}

// TestFirstEverVersion verifies no false positives for brand-new packages.
func TestFirstEverVersion(t *testing.T) {
	snap := makeSnap("my-new-lib", "0.1.0", "") // no prevVersion
	snap.Detail.NpmUser.Email = "dev@example.com"
	snap.Detail.Dependencies = map[string]string{"lodash": "^4.17.21"}

	finding := Analyze(snap)

	if finding.Score >= 40 {
		t.Errorf("expected low score for first-ever version, got %.1f", finding.Score)
	}
	t.Logf("First version score: %.1f", finding.Score)
}

// TestPostinstallHook verifies postinstall detection fires.
func TestPostinstallHook(t *testing.T) {
	snap := makeSnap("plain-crypto-js", "4.2.1", "4.2.0")
	snap.PrevDetail.NpmUser.Email = "nrwise@proton.me"
	snap.Detail.NpmUser.Email = "nrwise@proton.me"
	snap.Detail.Scripts = map[string]string{
		"postinstall": "node setup.js",
	}

	finding := Analyze(snap)

	hasPostinstall := false
	for _, s := range finding.Signals {
		if s.Type == "postinstall_hook_present" {
			hasPostinstall = true
		}
	}
	if !hasPostinstall {
		t.Error("expected postinstall_hook_present signal but did not find it")
	}
	t.Logf("Postinstall score: %.1f", finding.Score)
}

// TestTyposquatDependency verifies typosquat detection in new deps.
func TestTyposquatDependency(t *testing.T) {
	snap := makeSnap("some-package", "2.0.0", "1.9.0")
	snap.PrevDetail.NpmUser.Email = "dev@company.com"
	snap.PrevDetail.Dependencies = map[string]string{}
	snap.Detail.NpmUser.Email = "dev@company.com"
	snap.Detail.Dependencies = map[string]string{
		"plain-crypto-js": "^1.0.0", // contains "crypto-js" — a known legit package
	}

	finding := Analyze(snap)

	// Should have at least one new_dependency_added signal
	hasDepSignal := false
	for _, s := range finding.Signals {
		if s.Type == "new_dependency_added" {
			hasDepSignal = true
			// Typosquat should have higher weight (>=40)
			if s.Weight < 40 {
				t.Errorf("expected typosquat weight >=40, got %.0f", s.Weight)
			}
		}
	}
	if !hasDepSignal {
		t.Error("expected new_dependency_added signal")
	}
	t.Logf("Typosquat dep score: %.1f", finding.Score)
}

// TestScoringFormula verifies the diminishing-returns scoring math.
func TestScoringFormula(t *testing.T) {
	// Two 50-point signals should give ~75, not 100
	signals := []Signal{
		{Weight: 50},
		{Weight: 50},
	}
	s := score(signals)
	if s < 70 || s > 80 {
		t.Errorf("two 50pt signals: expected ~75, got %.1f", s)
	}

	// A single 100-point signal should give 100
	signals = []Signal{{Weight: 100}}
	s = score(signals)
	if s != 100 {
		t.Errorf("single 100pt signal: expected 100, got %.1f", s)
	}

	// No signals → 0
	s = score(nil)
	if s != 0 {
		t.Errorf("no signals: expected 0, got %.1f", s)
	}
}
