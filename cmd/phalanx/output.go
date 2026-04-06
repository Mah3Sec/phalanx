package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Mah3sec/phalanx/internal/analyzer"
)

// ── ANSI ──────────────────────────────────────────────────────────────────────
const (
	reset   = "\033[0m"
	bold    = "\033[1m"
	dim     = "\033[2m"
	red     = "\033[31m"
	green   = "\033[32m"
	yellow  = "\033[33m"
	cyan    = "\033[36m"
	white   = "\033[97m"
	bgRed   = "\033[41m"
	bgYellow = "\033[43m"
	bgGreen = "\033[42m"
)

func sevColor(score float64) string {
	if score >= 70 { return red }
	if score >= 40 { return yellow }
	return green
}
func sevLabel(score float64) string {
	if score >= 70 { return "CRITICAL" }
	if score >= 40 { return "WARNING" }
	return "CLEAN"
}
func sevBG(score float64) string {
	if score >= 70 { return bgRed + bold + white }
	if score >= 40 { return bgYellow + bold + white }
	return bgGreen + bold + white
}
func scoreBar(score float64) string {
	filled := int(score / 5)
	if filled > 20 { filled = 20 }
	col := sevColor(score)
	return dim + "[" + reset + col + bold +
		strings.Repeat("█", filled) + reset +
		dim + strings.Repeat("·", 20-filled) + "]" + reset
}
func humanSignal(t string) string {
	words := strings.Split(t, "_")
	for i, w := range words {
		if len(w) > 0 { words[i] = strings.ToUpper(w[:1]) + w[1:] }
	}
	return strings.Join(words, " ")
}
func formatAge(d time.Duration) string {
	if d < time.Hour       { return fmt.Sprintf("%dm", int(d.Minutes())) }
	if d < 24*time.Hour    { return fmt.Sprintf("%dh", int(d.Hours())) }
	return fmt.Sprintf("%dd", int(d.Hours()/24))
}
func line(char string, n int) string { return strings.Repeat(char, n) }

// ── Trace path per signal type ────────────────────────────────────────────────
// Shows HOW phalanx found the issue — the data trail from registry to alert

type signalMeta struct {
	icon       string
	source     string   // where the data came from
	trace      []string // step-by-step how it was found
	mitigation []string // what to do about it
}

func signalDetails(sigType string, evidence string) signalMeta {
	switch sigType {
	case "publisher_email_changed":
		return signalMeta{
			icon:   "✖",
			source: "npm registry → _npmUser.email field",
			trace: []string{
				"fetched registry metadata for current and previous versions",
				"compared _npmUser.email field between versions",
				"detected domain change: " + evidence,
			},
			mitigation: []string{
				"do not install this version",
				"check the package GitHub repo for an official release announcement",
				"if machines already ran npm install → rotate all credentials immediately",
				"pin to the last known-safe version in your package.json",
			},
		}
	case "publish_method_changed":
		return signalMeta{
			icon:   "✖",
			source: "npm registry → _npmOperationalInternal.host field",
			trace: []string{
				"fetched registry metadata for current and previous versions",
				"compared _npmOperationalInternal.host between versions",
				"previous version published via CI/CD (S3/OIDC), this one was manual CLI",
				"manual CLI publish with changed email = strong account takeover indicator",
			},
			mitigation: []string{
				"treat this as a potential account compromise",
				"check the maintainer's GitHub for any security announcements",
				"verify with npm's official security advisories at npmjs.com/advisories",
				"do not install until confirmed clean by maintainer",
			},
		}
	case "new_dependency_added":
		return signalMeta{
			icon:   "✖",
			source: "npm registry → package.json dependencies field",
			trace: []string{
				"fetched dependencies map from current and previous version",
				"diffed dependency list between versions",
				"found new dependency not present in any previous release: " + evidence,
				"checked if new dep name resembles a known legitimate package (typosquat check)",
			},
			mitigation: []string{
				"search npm for the new dependency: npm show " + extractDepName(evidence),
				"check when the new dependency was first published (brand new = high risk)",
				"review the new dependency's source code on GitHub or npmjs.com",
				"if no legitimate reason exists for this dep → do not install",
			},
		}
	case "postinstall_hook_present":
		return signalMeta{
			icon:   "⚠",
			source: "npm registry → package.json scripts field",
			trace: []string{
				"fetched scripts section from package.json",
				"detected lifecycle hook that runs automatically on npm install",
				"hook found: " + evidence,
				"note: some packages legitimately use postinstall (e.g. puppeteer downloads Chrome)",
			},
			mitigation: []string{
				"read the postinstall script before installing: npm show " + "scripts",
				"check if this hook existed in previous versions (new hook = higher risk)",
				"run: npm install --ignore-scripts to skip all hooks if unsure",
				"review what the script actually does on the package's GitHub page",
			},
		}
	case "missing_git_head":
		return signalMeta{
			icon:   "⚠",
			source: "npm registry → gitHead field",
			trace: []string{
				"fetched gitHead commit hash from package metadata",
				"previous versions all had gitHead set (published via git tag)",
				"this version has no gitHead — published directly to npm without a git commit",
				"all legitimate releases should have a matching git tag",
			},
			mitigation: []string{
				"check the package GitHub repo for a release tag matching this version",
				"if no matching tag exists on GitHub → strong sign of unauthorized publish",
				"compare the npm published files against the GitHub source code",
			},
		}
	case "suspicious_script_content":
		return signalMeta{
			icon:   "✖",
			source: "npm registry → package.json scripts → static content analysis",
			trace: []string{
				"downloaded and analyzed script content from package metadata",
				"ran static pattern matching for known malware indicators",
				"matched pattern in: " + evidence,
				"obfuscation + network calls in install scripts = malware dropper pattern",
			},
			mitigation: []string{
				"do not install this package",
				"if already installed: check for unexpected processes or network connections",
				"rotate API keys, SSH keys, and cloud credentials immediately",
				"scan the machine with your endpoint security tool",
			},
		}
	default:
		return signalMeta{
			icon:   "⚠",
			source: "npm/pypi registry metadata",
			trace: []string{"detected anomaly: " + evidence},
			mitigation: []string{
				"review this signal manually before installing",
				"check the package's GitHub for recent security announcements",
			},
		}
	}
}

func extractDepName(evidence string) string {
	parts := strings.Split(evidence, "@")
	if len(parts) > 0 { return parts[0] }
	return evidence
}

// ── Main output ───────────────────────────────────────────────────────────────

func printFinding(f analyzer.Finding) {
	col  := sevColor(f.Score)
	bg   := sevBG(f.Score)
	sev  := sevLabel(f.Score)

	// ── Header ────────────────────────────────────────────────────────────────
	fmt.Println()
	fmt.Printf("  %s  %s  %s\n", bg, sev, reset)
	fmt.Println()

	// ── Package summary ───────────────────────────────────────────────────────
	eco := strings.ToUpper(f.Snapshot.Ecosystem)
	fmt.Printf("  %s  %s%s%s  %s(%s)%s\n",
		dim+eco+reset, bold, f.Snapshot.Name, reset, dim, f.Snapshot.Ecosystem, reset)
	fmt.Println()

	if f.Snapshot.PrevVersion != "" {
		fmt.Printf("  %sversion   %s  %s  →  %s%s%s\n",
			dim, reset, dim+f.Snapshot.PrevVersion+reset,
			bold, f.Snapshot.Version, reset)
	} else {
		fmt.Printf("  %sversion   %s  %s%s%s\n",
			dim, reset, bold, f.Snapshot.Version, reset)
	}

	if !f.Snapshot.PublishedAt.IsZero() {
		age := time.Since(f.Snapshot.PublishedAt)
		fmt.Printf("  %spublished %s  %s  %s(%s ago)%s\n",
			dim, reset,
			f.Snapshot.PublishedAt.Format("2006-01-02  15:04 UTC"),
			dim, formatAge(age), reset)
	}

	fmt.Printf("  %sscore     %s  %s%s%.0f / 100%s  %s\n",
		dim, reset, col+bold, "", f.Score, reset, scoreBar(f.Score))

	fmt.Println()
	fmt.Printf("  %s%s%s\n", dim, line("─", 60), reset)
	fmt.Println()

	// ── No signals ────────────────────────────────────────────────────────────
	if len(f.Signals) == 0 {
		fmt.Printf("  %s✔  No suspicious signals detected%s\n", green+bold, reset)
		fmt.Println()
		fmt.Printf("  %sMitigation%s  None required — package appears safe\n", dim, reset)
		fmt.Println()
		return
	}

	// ── Signals with trace path ───────────────────────────────────────────────
	fmt.Printf("  %s%d signal(s) detected%s\n\n", bold, len(f.Signals), reset)

	for i, sig := range f.Signals {
		meta   := signalDetails(sig.Type, sig.Evidence)
		sigCol := yellow
		if sig.Weight >= 40 { sigCol = red }

		// Signal header
		fmt.Printf("  %s[%d]%s %s%s %s%s\n",
			dim, i+1, reset,
			sigCol+bold, meta.icon, humanSignal(sig.Type), reset)
		fmt.Printf("       %s+%.0f risk points%s   %s%s%s\n",
			sigCol, sig.Weight, reset, dim, sig.Description, reset)
		fmt.Println()

		// Where it came from
		fmt.Printf("       %s📍 Source%s\n", cyan+bold, reset)
		fmt.Printf("          %s%s%s\n\n", dim, meta.source, reset)

		// Trace path — HOW it was found
		fmt.Printf("       %s🔍 How it was found%s\n", cyan+bold, reset)
		for j, step := range meta.trace {
			connector := "├─"
			if j == len(meta.trace)-1 { connector = "└─" }
			fmt.Printf("          %s%s%s %s\n", dim, connector, reset, step)
		}
		fmt.Println()

		// Raw evidence
		if sig.Evidence != "" {
			fmt.Printf("       %s🧾 Evidence%s\n", cyan+bold, reset)
			fmt.Printf("          %s%s%s\n\n", bold+sigCol, sig.Evidence, reset)
		}

		// Mitigation steps
		fmt.Printf("       %s🛡  Mitigation%s\n", cyan+bold, reset)
		for j, step := range meta.mitigation {
			num := fmt.Sprintf("%d.", j+1)
			fmt.Printf("          %s%-3s%s %s\n", dim, num, reset, step)
		}

		if i < len(f.Signals)-1 {
			fmt.Println()
			fmt.Printf("  %s%s%s\n", dim, line("·", 60), reset)
		}
		fmt.Println()
	}

	// ── Action summary ────────────────────────────────────────────────────────
	fmt.Printf("  %s%s%s\n", dim, line("─", 60), reset)
	fmt.Println()

	switch {
	case f.Score >= 70:
		fmt.Printf("  %s  CRITICAL — DO NOT INSTALL  %s\n\n", bgRed+bold+white, reset)
		fmt.Printf("  %s1.%s Immediately pin to safe version in package.json\n", bold, reset)
		fmt.Printf("  %s2.%s Rotate ALL credentials if this was already installed\n", bold, reset)
		fmt.Printf("  %s3.%s Check for outbound connections to unknown domains\n", bold, reset)
		fmt.Printf("  %s4.%s Report to npm security: npm.community/security\n", bold, reset)
	case f.Score >= 40:
		fmt.Printf("  %s  WARNING — REVIEW BEFORE INSTALLING  %s\n\n", bgYellow+bold+white, reset)
		fmt.Printf("  %s1.%s Check if there is a matching GitHub release tag\n", bold, reset)
		fmt.Printf("  %s2.%s Pin to the previous version until investigated\n", bold, reset)
		fmt.Printf("  %s3.%s Monitor the package's GitHub issues for reports\n", bold, reset)
	default:
		fmt.Printf("  %s✔  Package looks clean — no action required%s\n", green+bold, reset)
	}
	fmt.Println()
}

// ── Watch line ────────────────────────────────────────────────────────────────

func printWatchLine(f analyzer.Finding, threshold float64) {
	ts  := time.Now().Format("15:04:05")
	col := sevColor(f.Score)
	sev := fmt.Sprintf("%-8s", sevLabel(f.Score))

	fmt.Printf("  %s%s%s  %s%s%s  %s%s/%s@%s%s  %sscore=%.0f%s  %s\n",
		dim, ts, reset,
		col+bold, sev, reset,
		dim, f.Snapshot.Ecosystem, reset,
		bold, f.Snapshot.Name+"@"+f.Snapshot.Version, reset,
		col, f.Score, reset,
		scoreBar(f.Score))

	if f.Score >= threshold && len(f.Signals) > 0 {
		for _, sig := range f.Signals {
			sigCol := yellow
			if sig.Weight >= 40 { sigCol = red }
			fmt.Printf("             %s⚑  %s%s  %s+%.0f pts%s\n",
				sigCol+bold, humanSignal(sig.Type), reset,
				dim, sig.Weight, reset)
			if sig.Evidence != "" {
				fmt.Printf("                %s↳ %s%s\n", dim, sig.Evidence, reset)
			}
		}
		fmt.Println()
	}
}

// ── Demo finding ──────────────────────────────────────────────────────────────

func printDemoFinding(f analyzer.Finding) {
	col := sevColor(f.Score)
	bg  := sevBG(f.Score)
	sev := sevLabel(f.Score)

	fmt.Printf("     %s  %s  %s\n\n", bg, sev, reset)
	fmt.Printf("     %spackage%s   %s  %s%s\n",
		dim, reset, f.Snapshot.Ecosystem, bold+f.Snapshot.Name+"@"+f.Snapshot.Version, reset)
	fmt.Printf("     %sscore%s     %s%.0f / 100%s  %s\n\n",
		dim, reset, col+bold, f.Score, reset, scoreBar(f.Score))

	if len(f.Signals) == 0 {
		fmt.Printf("     %s✔ No signals — package looks clean%s\n\n", green, reset)
		return
	}
	for _, sig := range f.Signals {
		sigCol := yellow
		if sig.Weight >= 40 { sigCol = red }
		meta := signalDetails(sig.Type, sig.Evidence)
		fmt.Printf("     %s%s  %s%s  %s+%.0f pts%s\n",
			sigCol+bold, meta.icon, humanSignal(sig.Type), reset,
			dim, sig.Weight, reset)
		if sig.Evidence != "" {
			fmt.Printf("        %s↳ %s%s\n", cyan, sig.Evidence, reset)
		}
	}
	fmt.Println()
}

// ── Save output ───────────────────────────────────────────────────────────────

// SaveReport writes a plain-text (no ANSI colors) report to a file
func SaveReport(f analyzer.Finding, path string) error {
	file, err := os.Create(path)
	if err != nil {
		return err
	}
	defer file.Close()

	w := func(format string, args ...any) {
		fmt.Fprintf(file, format, args...)
	}

	sev := sevLabel(f.Score)
	w("phalanx scan report\n")
	w("generated: %s\n", time.Now().UTC().Format("2006-01-02 15:04:05 UTC"))
	w("%s\n\n", line("═", 60))

	w("VERDICT:    %s\n", sev)
	w("PACKAGE:    %s/%s\n", f.Snapshot.Ecosystem, f.Snapshot.Name)
	w("VERSION:    %s  (previous: %s)\n", f.Snapshot.Version, f.Snapshot.PrevVersion)
	if !f.Snapshot.PublishedAt.IsZero() {
		w("PUBLISHED:  %s\n", f.Snapshot.PublishedAt.Format("2006-01-02 15:04 UTC"))
	}
	w("SCORE:      %.0f / 100\n", f.Score)
	w("%s\n\n", line("─", 60))

	if len(f.Signals) == 0 {
		w("No suspicious signals detected.\n\n")
		w("Mitigation: None required.\n")
	} else {
		w("%d SIGNAL(S) DETECTED\n\n", len(f.Signals))
		for i, sig := range f.Signals {
			meta := signalDetails(sig.Type, sig.Evidence)
			w("[%d] %s  (+%.0f pts)\n", i+1, humanSignal(sig.Type), sig.Weight)
			w("    Description: %s\n", sig.Description)
			w("    Source:       %s\n", meta.source)
			w("\n    How it was found:\n")
			for _, step := range meta.trace {
				w("      - %s\n", step)
			}
			if sig.Evidence != "" {
				w("\n    Evidence:\n")
				w("      %s\n", sig.Evidence)
			}
			w("\n    Mitigation steps:\n")
			for j, step := range meta.mitigation {
				w("      %d. %s\n", j+1, step)
			}
			w("\n%s\n\n", line("─", 60))
		}

		w("SUMMARY ACTION\n\n")
		switch {
		case f.Score >= 70:
			w("CRITICAL — DO NOT INSTALL\n\n")
			w("  1. Immediately pin to safe version in package.json\n")
			w("  2. Rotate ALL credentials if this was already installed\n")
			w("  3. Check for outbound connections to unknown domains\n")
			w("  4. Report to npm security: npm.community/security\n")
		case f.Score >= 40:
			w("WARNING — REVIEW BEFORE INSTALLING\n\n")
			w("  1. Check if there is a matching GitHub release tag\n")
			w("  2. Pin to the previous version until investigated\n")
			w("  3. Monitor the package's GitHub issues for reports\n")
		}
	}

	w("\n%s\n", line("═", 60))
	w("phalanx — github.com/Mah3sec/phalanx\n")
	return nil
}

// SaveJSON writes the finding as JSON to a file
func SaveJSON(f analyzer.Finding, path string) error {
	file, err := os.Create(path)
	if err != nil {
		return err
	}
	defer file.Close()

	type signalOut struct {
		Type        string   `json:"type"`
		Description string   `json:"description"`
		Weight      float64  `json:"weight"`
		Evidence    string   `json:"evidence"`
		Source      string   `json:"source"`
		Trace       []string `json:"trace"`
		Mitigation  []string `json:"mitigation"`
	}

	var signals []signalOut
	for _, sig := range f.Signals {
		meta := signalDetails(sig.Type, sig.Evidence)
		signals = append(signals, signalOut{
			Type:        sig.Type,
			Description: sig.Description,
			Weight:      sig.Weight,
			Evidence:    sig.Evidence,
			Source:      meta.source,
			Trace:       meta.trace,
			Mitigation:  meta.mitigation,
		})
	}

	out := map[string]any{
		"generated_at": time.Now().UTC(),
		"ecosystem":    f.Snapshot.Ecosystem,
		"package":      f.Snapshot.Name,
		"version":      f.Snapshot.Version,
		"prev_version": f.Snapshot.PrevVersion,
		"published_at": f.Snapshot.PublishedAt,
		"score":        f.Score,
		"severity":     strings.ToLower(sevLabel(f.Score)),
		"signals":      signals,
	}

	enc := json.NewEncoder(file)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

func printFindingJSON(f analyzer.Finding) {
	type signalOut struct {
		Type        string   `json:"type"`
		Description string   `json:"description"`
		Weight      float64  `json:"weight"`
		Evidence    string   `json:"evidence"`
		Source      string   `json:"source"`
		Trace       []string `json:"trace"`
		Mitigation  []string `json:"mitigation"`
	}
	var signals []signalOut
	for _, sig := range f.Signals {
		meta := signalDetails(sig.Type, sig.Evidence)
		signals = append(signals, signalOut{
			Type: sig.Type, Description: sig.Description,
			Weight: sig.Weight, Evidence: sig.Evidence,
			Source: meta.source, Trace: meta.trace, Mitigation: meta.mitigation,
		})
	}
	out := map[string]any{
		"generated_at": time.Now().UTC(),
		"ecosystem": f.Snapshot.Ecosystem, "package": f.Snapshot.Name,
		"version": f.Snapshot.Version, "prev_version": f.Snapshot.PrevVersion,
		"score": f.Score, "severity": strings.ToLower(sevLabel(f.Score)),
		"signals": signals,
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.Encode(out)
}
