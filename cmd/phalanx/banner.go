package main

import (
	"fmt"
	"github.com/Mah3sec/phalanx/internal/signatures"
)

func printBannerUsage() {
	// ── Logo ──────────────────────────────────────────────────────────────────
	fmt.Println()
	fmt.Printf("%s%s", cyan+bold, `
  ██████╗ ██╗  ██╗ █████╗ ██╗      █████╗ ███╗   ██╗██╗  ██╗
  ██╔══██╗██║  ██║██╔══██╗██║     ██╔══██╗████╗  ██║╚██╗██╔╝
  ██████╔╝███████║███████║██║     ███████║██╔██╗ ██║ ╚███╔╝ 
  ██╔═══╝ ██╔══██║██╔══██║██║     ██╔══██║██║╚██╗██║ ██╔██╗ 
  ██║     ██║  ██║██║  ██║███████╗██║  ██║██║ ╚████║██╔╝ ██╗
  ╚═╝     ╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═╝`)
	fmt.Printf("%s\n", reset)

	// ── Tagline ───────────────────────────────────────────────────────────────
	fmt.Printf("  %sCommunity-powered supply chain attack detection for npm and PyPI%s\n", dim, reset)
	fmt.Printf("  %s%s%s\n\n", dim, "github.com/Mah3sec/phalanx", reset)

	// ── Version + stats ───────────────────────────────────────────────────────
	fmt.Printf("  %s version%s   %s%s%s\n", dim, reset, cyan+bold, Version, reset)

	// Load signature count
	lib, _ := signatures.Load(signaturesDir())
	sigCount := 0
	if lib != nil {
		sigCount = lib.Count()
	}
	fmt.Printf("  %ssignatures%s %s%d loaded%s\n\n", dim, reset, green+bold, sigCount, reset)

	// ── Divider ───────────────────────────────────────────────────────────────
	fmt.Printf("  %s%s%s\n\n", dim, repeatStr("─", 58), reset)

	// ── Commands ──────────────────────────────────────────────────────────────
	fmt.Printf("  %sCommands%s\n\n", bold, reset)

	fmt.Printf("  %s[layer 3] registry%s\n", dim, reset)
	regCmds := []struct{ cmd, args, desc string }{
		{"scan", "<pkg[@ver]>", "scan one npm/PyPI package"},
		{"watch", "<pkg1> ...", "watch continuously, alert on new attacks"},
	}
	for _, c := range regCmds {
		fmt.Printf("  %s  phalanx %-16s%s %s%-22s%s %s%s\n",
			cyan+bold, c.cmd, reset, dim, c.args, reset, "", c.desc)
	}
	fmt.Println()

	fmt.Printf("  %s[layer 1+2] source + ci/cd%s\n", dim, reset)
	ciCmds := []struct{ cmd, args, desc string }{
		{"scan-repo", "<owner/repo>", "scan GitHub repo for anomalies"},
		{"scan-ci", "<path>", "scan CI/CD workflow files"},
	}
	for _, c := range ciCmds {
		fmt.Printf("  %s  phalanx %-16s%s %s%-22s%s %s%s\n",
			cyan+bold, c.cmd, reset, dim, c.args, reset, "", c.desc)
	}
	fmt.Println()

	fmt.Printf("  %s[layer 4] dependency confusion%s\n", dim, reset)
	fmt.Printf("  %s  phalanx %-16s%s %s%-22s%s %s%s\n",
		cyan+bold, "confuse-check", reset, dim, "<manifest>", reset, "", "check for dependency confusion risk")
	fmt.Println()

	fmt.Printf("  %s[pre-install interception]%s\n", dim, reset)
	preCmds := []struct{ cmd, args, desc string }{
		{"proxy", "[--port 9874]", "intercept npm install before download"},
		{"ai-scan", "<pkg[@ver]>", "AI reads actual package source code"},
		{"serve", "[--port 9875]", "REST API for AI agents (Claude Code, Cursor)"},
	}
	for _, c := range preCmds {
		fmt.Printf("  %s  phalanx %-16s%s %s%-22s%s %s%s\n",
			cyan+bold, c.cmd, reset, dim, c.args, reset, "", c.desc)
	}
	fmt.Println()

	fmt.Printf("  %s[other]%s\n", dim, reset)
	otherCmds := []struct{ cmd, args, desc string }{
		{"test", "", "run tests against real attack patterns"},
		{"demo", "", "replay Axios 2026 attack offline"},
		{"signatures", "[--update]", "list/update community signatures"},
	}
	for _, c := range otherCmds {
		fmt.Printf("  %s  phalanx %-16s%s %s%-22s%s %s%s\n",
			cyan+bold, c.cmd, reset, dim, c.args, reset, "", c.desc)
	}

	fmt.Println()

	// ── Scan flags ────────────────────────────────────────────────────────────
	fmt.Printf("  %sScan flags%s\n\n", bold, reset)
	flags := []struct{ flag, desc string }{
		{"--json", "output as JSON"},
		{"--save <file>", "save plain-text report"},
		{"--save-json <file>", "save JSON report with full trace + mitigation"},
	}
	for _, f := range flags {
		fmt.Printf("  %s  %-22s%s %s\n", dim, f.flag, reset, f.desc)
	}

	fmt.Println()

	// ── Examples ──────────────────────────────────────────────────────────────
	fmt.Printf("  %sExamples%s\n\n", bold, reset)

	examples := []string{
		"phalanx scan axios",
		"phalanx scan axios@1.14.1",
		"phalanx scan pypi:requests",
		"phalanx watch axios lodash express",
		"phalanx scan axios --save report.txt",
		"phalanx demo",
		"phalanx test",
	}
	for _, e := range examples {
		fmt.Printf("  %s$ %s%s\n", dim, reset+e, "")
	}

	fmt.Println()

	// ── Exit codes ────────────────────────────────────────────────────────────
	fmt.Printf("  %s%s%s\n\n", dim, repeatStr("─", 58), reset)
	fmt.Printf("  %sexit codes%s  %s0%s=clean  %s1%s=warning  %s2%s=critical\n\n",
		dim, reset,
		green+bold, reset,
		yellow+bold, reset,
		red+bold, reset)
}


