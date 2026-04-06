package main

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Mah3sec/phalanx/internal/agentapi"
	"github.com/Mah3sec/phalanx/internal/aiscan"
	"github.com/Mah3sec/phalanx/internal/proxy"
)

// ── phalanx proxy ─────────────────────────────────────────────────────────────

func proxyCmd(args []string) {
	cfg := proxy.Config{
		Port:      9874,
		Threshold: 70,
		SigDir:    signaturesDir(),
		DryRun:    false,
	}

	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--port":
			if i+1 < len(args) {
				i++
				p, err := strconv.Atoi(args[i])
				if err == nil {
					cfg.Port = p
				}
			}
		case "--threshold":
			if i+1 < len(args) {
				i++
				t, err := strconv.ParseFloat(args[i], 64)
				if err == nil {
					cfg.Threshold = t
				}
			}
		case "--dry-run":
			cfg.DryRun = true
		case "--allow":
			if i+1 < len(args) {
				i++
				cfg.AllowList = strings.Split(args[i], ",")
			}
		}
	}

	fmt.Println()
	fmt.Printf("  %s%s phalanx proxy%s\n\n", bold, cyan, reset)
	fmt.Printf("  %sintercepting npm installs before they download%s\n\n", dim, reset)

	fmt.Printf("  %sport%s       %d\n", dim, reset, cfg.Port)
	fmt.Printf("  %sthreshold%s  %.0f/100 (score >= this = blocked)\n", dim, reset, cfg.Threshold)
	fmt.Printf("  %sdry-run%s    %v (warn only, never block)\n\n", dim, reset, cfg.DryRun)

	fmt.Printf("  %s%s configure npm to use phalanx proxy:%s\n", bold, cyan, reset)
	fmt.Printf("  %snpm config set registry http://localhost:%d%s\n\n", dim, cfg.Port, reset)
	fmt.Printf("  %sto revert:%s\n", dim, reset)
	fmt.Printf("  %snpm config set registry https://registry.npmjs.org%s\n\n", dim, reset)
	fmt.Printf("  %s%s%s\n\n", dim, repeatStr("─", 56), reset)

	p, err := proxy.New(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "  error: %v\n", err)
		os.Exit(1)
	}

	if err := p.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "  proxy error: %v\n", err)
		os.Exit(1)
	}
}

// ── phalanx ai-scan ───────────────────────────────────────────────────────────

func aiScanCmd(args []string) {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: phalanx ai-scan <pkg[@version]> [--eco npm|pypi]")
		fmt.Fprintln(os.Stderr, "       phalanx ai-scan axios")
		fmt.Fprintln(os.Stderr, "       phalanx ai-scan axios@1.14.1")
		fmt.Fprintln(os.Stderr, "       phalanx ai-scan pypi:litellm")
		fmt.Fprintln(os.Stderr, "\nrequires: ANTHROPIC_API_KEY environment variable")
		os.Exit(1)
	}

	apiKey := os.Getenv("ANTHROPIC_API_KEY")
	if apiKey == "" {
		fmt.Fprintf(os.Stderr, "\n  %serror: ANTHROPIC_API_KEY not set%s\n", red, reset)
		fmt.Fprintf(os.Stderr, "  %sexport ANTHROPIC_API_KEY=sk-ant-...%s\n\n", dim, reset)
		os.Exit(1)
	}

	target := args[0]
	eco := "npm"

	if strings.HasPrefix(target, "pypi:") {
		eco = "pypi"
		target = strings.TrimPrefix(target, "pypi:")
	}

	pkg := target
	version := ""
	if idx := strings.LastIndex(target, "@"); idx > 0 {
		pkg = target[:idx]
		version = target[idx+1:]
	}

	fmt.Println()
	fmt.Printf("  %s%s phalanx ai-scan%s\n\n", bold, cyan, reset)
	fmt.Printf("  %sdownloading and analyzing %s/%s%s%s with AI...\n\n",
		dim, eco, bold, pkg, reset)
	fmt.Printf("  %sthis reads the actual package source code — not just metadata%s\n", dim, reset)
	fmt.Printf("  %scatches zero-day attacks that signatures don't know about yet%s\n\n", dim, reset)

	scanner := aiscan.New(apiKey)

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	var result *aiscan.AIResult
	var err error

	if eco == "pypi" {
		result, err = scanner.ScanPypi(ctx, pkg, version)
	} else {
		result, err = scanner.ScanNpm(ctx, pkg, version)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "  %serror: %v%s\n\n", red, err, reset)
		os.Exit(1)
	}

	printAIResult(result)

	if result.Score >= 70 {
		os.Exit(2)
	} else if result.Score >= 40 {
		os.Exit(1)
	}
}

func printAIResult(result *aiscan.AIResult) {
	col := sevColor(result.Score)
	bg := sevBG(result.Score)
	sev := result.Verdict
	if sev == "" {
		sev = sevLabel(result.Score)
	}

	if result.Error != "" {
		fmt.Printf("  %s⚠ AI scan error%s  %s%s%s\n\n", yellow+bold, reset, dim, result.Error, reset)
		return
	}

	// Badge
	fmt.Printf("  %s  %s  %s\n\n", bg, sev, reset)

	// Package info
	fmt.Printf("  %s%-10s%s %s%s/%s@%s%s\n",
		dim, "package", reset, bold, "npm", result.Package, result.Version, reset)
	fmt.Printf("  %s%-10s%s %s%s%.0f / 100%s  %s\n\n",
		dim, "ai score", reset, col+bold, "", result.Score, reset, scoreBar(result.Score))

	fmt.Printf("  %s%s%s\n\n", dim, repeatStr("─", 60), reset)

	// Summary
	fmt.Printf("  %s🤖 AI summary%s\n", cyan+bold, reset)
	fmt.Printf("     %s%s%s\n\n", dim, result.Summary, reset)

	if len(result.Findings) == 0 {
		fmt.Printf("  %s✔  No malicious patterns detected by AI analysis%s\n\n", green+bold, reset)
		return
	}

	fmt.Printf("  %s%d finding(s) from AI code analysis%s\n\n", bold, len(result.Findings), reset)

	for i, f := range result.Findings {
		sevCol := yellow
		icon := "⚠"
		if f.Severity == "critical" || f.Severity == "high" {
			sevCol = red
			icon = "✖"
		}

		fmt.Printf("  %s[%d]%s %s%s %s%s\n",
			dim, i+1, reset, sevCol+bold, icon, f.Type, reset)
		fmt.Printf("       %s%s%s\n\n", dim, f.Description, reset)

		if f.Evidence != "" {
			fmt.Printf("       %s🧾 evidence%s\n", cyan+bold, reset)
			// Truncate long evidence
			ev := f.Evidence
			if len(ev) > 200 {
				ev = ev[:200] + "..."
			}
			fmt.Printf("          %s%s%s\n\n", dim, ev, reset)
		}

		fmt.Printf("       %s🛡 mitigation%s  %s\n\n", cyan+bold, reset, f.Mitigation)
	}

	fmt.Printf("  %s%s%s\n\n", dim, repeatStr("─", 60), reset)

	if result.Score >= 70 {
		fmt.Printf("  %s  CRITICAL — DO NOT INSTALL  %s\n\n", bgRed+bold+white, reset)
		fmt.Printf("  %s→%s This package contains malicious code detected by AI analysis\n", red+bold, reset)
		fmt.Printf("  %s→%s Report this to the registry and the security community\n\n", red+bold, reset)
	} else if result.Score >= 40 {
		fmt.Printf("  %s  WARNING — REVIEW BEFORE INSTALLING  %s\n\n", bgYellow+bold+white, reset)
	}
}

// ── phalanx serve (agent API) ─────────────────────────────────────────────────

func serveCmd(args []string) {
	port := 9875
	threshold := 70.0
	anthropicKey := os.Getenv("ANTHROPIC_API_KEY")

	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--port":
			if i+1 < len(args) {
				i++
				p, err := strconv.Atoi(args[i])
				if err == nil {
					port = p
				}
			}
		case "--threshold":
			if i+1 < len(args) {
				i++
				t, err := strconv.ParseFloat(args[i], 64)
				if err == nil {
					threshold = t
				}
			}
		case "--key":
			if i+1 < len(args) {
				i++
				anthropicKey = args[i]
			}
		}
	}

	fmt.Println()
	fmt.Printf("  %s%s phalanx agent API%s\n\n", bold, cyan, reset)
	fmt.Printf("  %sREST API for AI agents to query before every package install%s\n\n", dim, reset)

	srv := agentapi.New(port, threshold, signaturesDir(), anthropicKey)
	if err := srv.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "  server error: %v\n", err)
		os.Exit(1)
	}
}
