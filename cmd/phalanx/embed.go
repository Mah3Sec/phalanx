package main

import (
	"embed"
	"io/fs"
	"os"
	"path/filepath"
)

// embeddedSignatures holds all YAML signature files compiled directly into
// the binary. This means signatures work with go install — no external
// folder or extra setup needed after installation.
//
//go:embed signatures/*.yaml
var embeddedSignatures embed.FS

// signaturesDir returns a path containing signature YAML files.
// Priority order:
//  1. ./signatures/ next to the binary — allows updates without reinstall
//  2. signatures/ in current working directory — useful for development
//  3. Embedded signatures compiled into the binary — always works
func signaturesDir() string {
	// 1. Check next to binary
	if exe, err := os.Executable(); err == nil {
		external := filepath.Join(filepath.Dir(exe), "signatures")
		if info, err := os.Stat(external); err == nil && info.IsDir() {
			return external
		}
	}

	// 2. Check current directory
	if info, err := os.Stat("signatures"); err == nil && info.IsDir() {
		return "signatures"
	}

	// 3. Extract embedded signatures to temp dir
	return extractEmbedded()
}

// extractEmbedded writes embedded signatures to a temp directory.
func extractEmbedded() string {
	tmpDir, err := os.MkdirTemp("", "phalanx-signatures-*")
	if err != nil {
		return "signatures"
	}

	entries, err := fs.ReadDir(embeddedSignatures, "signatures")
	if err != nil {
		return tmpDir
	}

	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		data, err := embeddedSignatures.ReadFile("signatures/" + e.Name())
		if err != nil {
			continue
		}
		os.WriteFile(filepath.Join(tmpDir, e.Name()), data, 0644)
	}

	return tmpDir
}
