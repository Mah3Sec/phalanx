package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Mah3sec/phalanx/internal/analyzer"
	"github.com/Mah3sec/phalanx/internal/poller"
)

// watchCmd polls a list of packages and prints alerts to stdout.
// No database required — useful for quick local monitoring.
//
// Usage: phalanx watch axios lodash express
//        phalanx watch axios pypi:requests --interval 30s
func watchCmd(args []string) {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: phalanx watch <pkg1> [pkg2 ...] [--interval 60s] [--threshold 40]")
		os.Exit(1)
	}

	interval := 60 * time.Second
	threshold := 40.0
	var npmPkgs, pypiPkgs []string

	for _, arg := range args {
		if strings.HasPrefix(arg, "--interval=") {
			d, err := time.ParseDuration(strings.TrimPrefix(arg, "--interval="))
			if err == nil {
				interval = d
			}
			continue
		}
		if strings.HasPrefix(arg, "--threshold=") {
			fmt.Sscanf(strings.TrimPrefix(arg, "--threshold="), "%f", &threshold)
			continue
		}
		if strings.HasPrefix(arg, "pypi:") {
			pypiPkgs = append(pypiPkgs, strings.TrimPrefix(arg, "pypi:"))
		} else {
			npmPkgs = append(npmPkgs, arg)
		}
	}

	snapshots := make(chan poller.PackageSnapshot, 50)
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	fmt.Printf("\nphalanx watching %d npm + %d pypi packages (interval: %s, alert threshold: %.0f)\n",
		len(npmPkgs), len(pypiPkgs), interval, threshold)
	fmt.Println("Press Ctrl+C to stop.")

	if len(npmPkgs) > 0 {
		go poller.NewNpmPoller(npmPkgs, interval, snapshots).Run(ctx)
	}
	if len(pypiPkgs) > 0 {
		go poller.NewPypiPoller(pypiPkgs, interval, snapshots).Run(ctx)
	}

	for {
		select {
		case <-ctx.Done():
			fmt.Println("\nphalanx stopped.")
			return
		case snap := <-snapshots:
			finding := analyzer.Analyze(snap)
			printWatchLine(finding, threshold)
		}
	}
}

func printWatchEvent(f analyzer.Finding, threshold float64) {
	ts := time.Now().Format("15:04:05")
	sev := severity(f.Score)

	prefix := map[string]string{
		"critical": "[CRITICAL]",
		"medium":   "[WARNING] ",
		"low":      "[  OK   ] ",
	}[sev]

	fmt.Printf("%s %s %s/%s@%s  score=%.0f  signals=%d\n",
		ts, prefix,
		f.Snapshot.Ecosystem, f.Snapshot.Name, f.Snapshot.Version,
		f.Score, len(f.Signals))

	if f.Score >= threshold && len(f.Signals) > 0 {
		for _, sig := range f.Signals {
			fmt.Printf("          └─ %-35s %.0f pts\n", sig.Type, sig.Weight)
			fmt.Printf("             %s\n", sig.Evidence)
		}
		fmt.Println()
	}
}
