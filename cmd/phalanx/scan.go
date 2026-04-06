package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/Mah3sec/phalanx/internal/analyzer"
	"github.com/Mah3sec/phalanx/internal/poller"
	"github.com/Mah3sec/phalanx/internal/signatures"
)

func scanCmd(args []string) {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: phalanx scan <package[@version]> [--json] [--save report.txt] [--save-json report.json]")
		os.Exit(1)
	}

	// Parse flags
	jsonOutput := false
	savePath   := ""
	saveJSON   := ""
	target     := ""

	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--json":
			jsonOutput = true
		case "--save":
			if i+1 < len(args) { i++; savePath = args[i] }
		case "--save-json":
			if i+1 < len(args) { i++; saveJSON = args[i] }
		default:
			if !strings.HasPrefix(args[i], "--") { target = args[i] }
		}
	}

	if target == "" {
		fmt.Fprintln(os.Stderr, "error: no package specified")
		os.Exit(1)
	}

	// Parse ecosystem prefix and optional version
	ecosystem := "npm"
	if strings.HasPrefix(target, "pypi:") {
		ecosystem = "pypi"
		target = strings.TrimPrefix(target, "pypi:")
	}
	pkgName, pinnedVersion := target, ""
	if idx := strings.LastIndex(target, "@"); idx > 0 {
		pkgName, pinnedVersion = target[:idx], target[idx+1:]
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if !jsonOutput {
		fmt.Printf("\n  %s%s scanning %s/%s%s%s\n",
			dim, "phalanx", ecosystem, pkgName,
			func() string {
				if pinnedVersion != "" { return "@"+pinnedVersion }
				return ""
			}(), reset)
	}

	var snap poller.PackageSnapshot
	var err error
	if ecosystem == "npm" {
		snap, err = fetchNpmSnapshot(ctx, pkgName, pinnedVersion)
	} else {
		snap, err = fetchPypiSnapshot(ctx, pkgName, pinnedVersion)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "\n  error: %v\n\n", err)
		os.Exit(1)
	}

	finding := analyzer.Analyze(snap)

	// Signature library match
	lib, _ := signatures.Load(signaturesDir())
	if lib != nil {
		matches := lib.MatchPackage(snap.Ecosystem, snap.Name, snap.Version)
		if len(matches) > 0 && !jsonOutput {
			fmt.Println()
			for _, m := range matches {
				fmt.Printf("  %s⚑  SIGNATURE MATCH%s  %s%s%s\n",
					red+bold, reset, dim, m.Signature.ID, reset)
				fmt.Printf("     %s%s%s\n", dim, m.Reason, reset)
			}
		}
	}

	// Output
	if jsonOutput {
		printFindingJSON(finding)
	} else {
		printFinding(finding)
	}

	// Save report if requested
	if savePath != "" {
		if err := SaveReport(finding, savePath); err != nil {
			fmt.Fprintf(os.Stderr, "  error saving report: %v\n", err)
		} else {
			fmt.Printf("  %s💾 report saved → %s%s\n\n", dim, savePath, reset)
		}
	}
	if saveJSON != "" {
		if err := SaveJSON(finding, saveJSON); err != nil {
			fmt.Fprintf(os.Stderr, "  error saving JSON: %v\n", err)
		} else {
			fmt.Printf("  %s💾 JSON saved → %s%s\n\n", dim, saveJSON, reset)
		}
	}

	// Exit code
	if finding.Score >= 70 { os.Exit(2) }
	if finding.Score >= 40 { os.Exit(1) }
}

func fetchNpmSnapshot(ctx context.Context, pkg, version string) (poller.PackageSnapshot, error) {
	client := &http.Client{Timeout: 15 * time.Second}
	url := fmt.Sprintf("https://registry.npmjs.org/%s", pkg)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil { return poller.PackageSnapshot{}, fmt.Errorf("fetching npm metadata: %w", err) }
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return poller.PackageSnapshot{}, fmt.Errorf("npm registry returned %d", resp.StatusCode)
	}
	var meta poller.NpmPackageMeta
	if err := json.NewDecoder(resp.Body).Decode(&meta); err != nil {
		return poller.PackageSnapshot{}, fmt.Errorf("decoding metadata: %w", err)
	}
	target := version
	if target == "" { target = meta.DistTags["latest"] }
	detail, ok := meta.Versions[target]
	if !ok { return poller.PackageSnapshot{}, fmt.Errorf("version %s not found", target) }
	prevVersion, prevDetail := findPrevVersion(meta, target)
	publishedAt := time.Time{}
	if ts, ok := meta.Time[target]; ok { publishedAt, _ = time.Parse(time.RFC3339, ts) }
	return poller.PackageSnapshot{
		Ecosystem: "npm", Name: pkg, Version: target,
		PrevVersion: prevVersion, Detail: detail, PrevDetail: prevDetail,
		PublishedAt: publishedAt, FetchedAt: time.Now().UTC(),
	}, nil
}

func findPrevVersion(meta poller.NpmPackageMeta, target string) (string, poller.NpmVersionDetail) {
	targetTime, ok := meta.Time[target]
	if !ok { return "", poller.NpmVersionDetail{} }
	targetT, _ := time.Parse(time.RFC3339, targetTime)
	var prevVersion string
	var prevT time.Time
	for v, ts := range meta.Time {
		if v == "created" || v == "modified" || v == target { continue }
		t, err := time.Parse(time.RFC3339, ts)
		if err != nil { continue }
		if t.Before(targetT) && t.After(prevT) { prevT = t; prevVersion = v }
	}
	if prevVersion == "" { return "", poller.NpmVersionDetail{} }
	return prevVersion, meta.Versions[prevVersion]
}

func fetchPypiSnapshot(ctx context.Context, pkg, version string) (poller.PackageSnapshot, error) {
	client := &http.Client{Timeout: 15 * time.Second}
	url := fmt.Sprintf("https://pypi.org/pypi/%s/json", pkg)
	if version != "" { url = fmt.Sprintf("https://pypi.org/pypi/%s/%s/json", pkg, version) }
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	resp, err := client.Do(req)
	if err != nil { return poller.PackageSnapshot{}, fmt.Errorf("fetching pypi metadata: %w", err) }
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return poller.PackageSnapshot{}, fmt.Errorf("pypi returned %d", resp.StatusCode)
	}
	var meta poller.PypiPackageMeta
	if err := json.NewDecoder(resp.Body).Decode(&meta); err != nil {
		return poller.PackageSnapshot{}, fmt.Errorf("decoding metadata: %w", err)
	}
	snap := poller.PackageSnapshot{Ecosystem: "pypi", Name: pkg, Version: meta.Info.Version, FetchedAt: time.Now().UTC()}
	snap.Detail.NpmUser.Name = meta.Info.Author
	snap.Detail.NpmUser.Email = meta.Info.AuthorEmail
	return snap, nil
}
