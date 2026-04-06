package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Mah3sec/phalanx/internal/cicd"
	"github.com/Mah3sec/phalanx/internal/confusion"
	"github.com/Mah3sec/phalanx/internal/reposcan"
)

// ── Layer 2: CI/CD scanner ────────────────────────────────────────────────────

func scanCICmd(args []string) {
	path := "."
	if len(args) > 0 {
		path = args[0]
	}

	fmt.Printf("\n  %sphalanx%s scanning CI/CD workflows in %s%s%s\n\n",
		dim, reset, bold, path, reset)

	result, err := cicd.ScanRepo(path)
	if err != nil {
		// Try scanning as a single file
		result, err = cicd.ScanFile(path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "\n  %serror: %v%s\n\n", red, err, reset)
			os.Exit(1)
		}
	}

	printCICDResult(result)

	if result.Score >= 70 {
		os.Exit(2)
	} else if result.Score >= 40 {
		os.Exit(1)
	}
}

func printCICDResult(result *cicd.Result) {
	col := sevColor(result.Score)
	bg := sevBG(result.Score)
	sev := sevLabel(result.Score)

	fmt.Printf("  %s  %s  %s\n\n", bg, sev, reset)
	fmt.Printf("  %sfiles scanned%s  %d CI/CD workflow file(s)\n", dim, reset, result.Files)
	fmt.Printf("  %sscore        %s  %s%.0f / 100%s  %s\n\n",
		dim, reset, col+bold, result.Score, reset, scoreBar(result.Score))

	fmt.Printf("  %s%s%s\n\n", dim, repeatStr("─", 60), reset)

	if len(result.Findings) == 0 {
		fmt.Printf("  %s✔  No suspicious patterns detected in CI/CD workflows%s\n\n", green+bold, reset)
		return
	}

	fmt.Printf("  %s%d finding(s) detected%s\n\n", bold, len(result.Findings), reset)

	for i, f := range result.Findings {
		sigCol := yellow
		if f.Weight >= 60 {
			sigCol = red
		}
		icon := "⚠"
		if f.Weight >= 60 {
			icon = "✖"
		}

		fmt.Printf("  %s[%d]%s %s%s %s%s\n",
			dim, i+1, reset, sigCol+bold, icon, f.Type, reset)
		fmt.Printf("       %s+%.0f pts%s  %s%s%s\n",
			sigCol, f.Weight, reset, dim, f.Description, reset)
		if f.File != "" {
			fmt.Printf("       %s📍 file%s  %s  line %d\n", cyan+bold, reset, f.File, f.Line)
		}
		fmt.Printf("       %s🧾 evidence%s  %s%s%s\n", cyan+bold, reset, dim, f.Evidence, reset)
		fmt.Printf("       %s🛡 mitigation%s  %s\n\n", cyan+bold, reset, f.Mitigation)
	}

	fmt.Printf("  %s%s%s\n\n", dim, repeatStr("─", 60), reset)

	if result.Score >= 70 {
		fmt.Printf("  %s  CRITICAL — review CI/CD workflows immediately  %s\n\n", bgRed+bold+white, reset)
	} else if result.Score >= 40 {
		fmt.Printf("  %s  WARNING — suspicious patterns found  %s\n\n", bgYellow+bold+white, reset)
	}
}

// ── Layer 4: Dependency confusion ────────────────────────────────────────────

func confuseCheckCmd(args []string) {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: phalanx confuse-check <package.json|requirements.txt>")
		os.Exit(1)
	}

	path := args[0]
	fmt.Printf("\n  %sphalanx%s checking for dependency confusion in %s%s%s\n\n",
		dim, reset, bold, path, reset)

	var result *confusion.ScanResult
	var err error

	if strings.HasSuffix(path, "requirements.txt") || strings.Contains(path, "requirements") {
		result, err = confusion.ScanRequirementsTxt(path)
	} else {
		result, err = confusion.ScanPackageJSON(path)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "\n  %serror: %v%s\n\n", red, err, reset)
		os.Exit(1)
	}

	printConfusionResult(result)
}

func printConfusionResult(result *confusion.ScanResult) {
	if len(result.Packages) == 0 {
		fmt.Printf("  %s✔  No dependency confusion risks detected%s\n", green+bold, reset)
		fmt.Printf("  %sNo internal-looking packages found in manifest%s\n\n", dim, reset)
		return
	}

	highRisk := 0
	for _, p := range result.Packages {
		if p.Risk == "high" {
			highRisk++
		}
	}

	if highRisk > 0 {
		fmt.Printf("  %s  %d HIGH RISK package(s) found  %s\n\n", bgRed+bold+white, highRisk, reset)
	} else {
		fmt.Printf("  %s  packages reviewed — low risk  %s\n\n", bgGreen+bold+white, reset)
	}

	fmt.Printf("  %s%s%s\n\n", dim, repeatStr("─", 60), reset)

	for _, p := range result.Packages {
		riskCol := green
		icon := "✔"
		if p.Risk == "high" {
			riskCol = red
			icon = "✖"
		} else if p.Risk == "medium" {
			riskCol = yellow
			icon = "⚠"
		}

		fmt.Printf("  %s%s%s  %s%s%s  %s(%s)%s\n",
			riskCol+bold, icon, reset,
			bold, p.Name, reset,
			dim, p.Ecosystem, reset)
		fmt.Printf("     %s%s%s\n", dim, p.Reason, reset)

		if p.Risk == "high" {
			fmt.Printf("     %s→ Register this name on public %s to prevent confusion attacks%s\n",
				red, p.Ecosystem, reset)
		}
		fmt.Println()
	}

	if highRisk > 0 {
		fmt.Printf("  %s%s%s\n\n", dim, repeatStr("─", 60), reset)
		fmt.Printf("  %sWhat is dependency confusion?%s\n", bold, reset)
		fmt.Printf("  %sAn attacker registers your internal package name on the public registry.\n", dim)
		fmt.Printf("  Your CI/CD pulls the attacker version instead of your internal one.\n")
		fmt.Printf("  Fix: register placeholder packages on npm/PyPI for all internal names.%s\n\n", reset)
	}
}

// ── Layer 1: GitHub repo scanner ─────────────────────────────────────────────

func scanRepoCmd(args []string) {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: phalanx scan-repo <owner/repo> [--token <github-token>]")
		fmt.Fprintln(os.Stderr, "       phalanx scan-repo axios/axios")
		fmt.Fprintln(os.Stderr, "       phalanx scan-repo axios/axios --token ghp_xxx")
		os.Exit(1)
	}

	repo := args[0]
	token := os.Getenv("GITHUB_TOKEN")

	for i, arg := range args {
		if arg == "--token" && i+1 < len(args) {
			token = args[i+1]
		}
	}

	if token == "" {
		fmt.Printf("\n  %stip: set GITHUB_TOKEN env var to avoid GitHub rate limits%s\n", dim, reset)
		fmt.Printf("  %sexport GITHUB_TOKEN=ghp_your_token%s\n\n", dim, reset)
	}

	fmt.Printf("\n  %sphalanx%s scanning GitHub repo %s%s%s\n\n",
		dim, reset, bold, repo, reset)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	result, err := reposcan.ScanRepo(ctx, repo, token)
	if err != nil {
		fmt.Fprintf(os.Stderr, "\n  %serror: %v%s\n\n", red, err, reset)
		os.Exit(1)
	}

	printRepoResult(result)

	if result.Score >= 70 {
		os.Exit(2)
	} else if result.Score >= 40 {
		os.Exit(1)
	}
}

func printRepoResult(result *reposcan.RepoResult) {
	col := sevColor(result.Score)
	bg := sevBG(result.Score)
	sev := sevLabel(result.Score)

	fmt.Printf("  %s  %s  %s\n\n", bg, sev, reset)
	fmt.Printf("  %srepo   %s  %s%s%s\n", dim, reset, bold, result.Repo, reset)
	fmt.Printf("  %sscore  %s  %s%.0f / 100%s  %s\n\n",
		dim, reset, col+bold, result.Score, reset, scoreBar(result.Score))

	fmt.Printf("  %s%s%s\n\n", dim, repeatStr("─", 60), reset)

	if len(result.Findings) == 0 {
		fmt.Printf("  %s✔  No suspicious signals detected in repository%s\n\n", green+bold, reset)
		return
	}

	fmt.Printf("  %s%d finding(s)%s\n\n", bold, len(result.Findings), reset)

	for i, f := range result.Findings {
		sigCol := yellow
		if f.Weight >= 50 {
			sigCol = red
		}
		icon := "⚠"
		if f.Weight >= 50 {
			icon = "✖"
		}

		fmt.Printf("  %s[%d]%s %s%s %s%s\n",
			dim, i+1, reset, sigCol+bold, icon, f.Type, reset)
		fmt.Printf("       %s+%.0f pts%s  %s%s%s\n",
			sigCol, f.Weight, reset, dim, f.Description, reset)
		fmt.Printf("       %s🧾 %s%s\n", cyan, f.Evidence, reset)
		if f.URL != "" {
			fmt.Printf("       %s🔗 %s%s\n", dim, f.URL, reset)
		}
		fmt.Printf("       %s🛡 %s%s\n\n", cyan+bold, f.Mitigation, reset)
	}

	fmt.Printf("  %s%s%s\n\n", dim, repeatStr("─", 60), reset)
}
