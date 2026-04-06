package main

import (
	"fmt"
	"strings"

	"github.com/Mah3sec/phalanx/internal/signatures"
)

func signaturesCmd(args []string) {
	update := false
	for _, a := range args {
		if a == "--update" || a == "-u" {
			update = true
		}
	}

	fmt.Println()
	fmt.Printf("  %s%s phalanx signatures%s\n\n", bold, cyan, reset)

	lib, err := signatures.Load(signaturesDir())
	if err != nil {
		fmt.Printf("  %serror loading signatures: %v%s\n", red, err, reset)
		return
	}

	if update {
		fmt.Printf("  %sSignature auto-update coming in v0.3.%s\n", dim, reset)
		fmt.Printf("  %sCurrently showing locally installed signatures.%s\n\n", dim, reset)
	}

	if lib.Count() == 0 {
		fmt.Printf("  %sno signatures found in %s%s\n", yellow, signaturesDir(), reset)
		fmt.Printf("  %stip: make sure the signatures/ folder is next to the binary%s\n\n", dim, reset)
		return
	}

	sevColor := map[string]string{
		"critical": red + bold,
		"high":     yellow + bold,
		"medium":   yellow,
		"low":      green,
	}

	for _, sig := range lib.List() {
		col := sevColor[strings.ToLower(sig.Severity)]
		if col == "" {
			col = dim
		}

		fmt.Printf("  %s%-10s%s  %s%s%s\n",
			col, sig.Severity, reset,
			bold, sig.ID, reset)

		if sig.Name != "" {
			fmt.Printf("             %s%s%s\n", dim, sig.Name, reset)
		}

		pkg := sig.Package
		if len(sig.Packages) > 0 {
			pkg = strings.Join(sig.Packages[:min(3, len(sig.Packages))], ", ")
			if len(sig.Packages) > 3 {
				pkg += fmt.Sprintf(" +%d more", len(sig.Packages)-3)
			}
		}
		if pkg != "" {
			fmt.Printf("             %spackage: %s%s\n", dim, pkg, reset)
		}
		if sig.Published != "" {
			fmt.Printf("             %spublished: %s%s\n", dim, sig.Published, reset)
		}
		fmt.Println()
	}

	fmt.Printf("  %stotal: %d signatures%s\n\n", dim, lib.Count(), reset)

	fmt.Printf("  %s%show to contribute a new signature:%s\n", bold, cyan, reset)
	fmt.Printf("  %s1. copy signatures/axios-2026-03-31.yaml as a template%s\n", dim, reset)
	fmt.Printf("  %s2. fill in: id, name, severity, package, indicators, iocs, references%s\n", dim, reset)
	fmt.Printf("  %s3. open a PR at github.com/Mah3sec/phalanx%s\n", dim, reset)
	fmt.Printf("  %s4. approved PRs are merged within 24 hours of a new attack%s\n\n", dim, reset)
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
