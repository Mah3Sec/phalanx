package signatures

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Signature represents one community-contributed attack pattern file.
type Signature struct {
	ID          string
	Name        string
	Severity    string
	Ecosystem   string
	Description string
	Package     string
	Packages    []string // for multi-package sigs
	Versions    []string // known malicious versions
	IOCs        map[string]string
	References  []string
	Published   string
	Author      string
	// Raw indicator patterns to check
	PostinstallPatterns []string
	GrepPatterns        []string
}

// Match is a signature hit against a package.
type Match struct {
	Signature *Signature
	Package   string
	Version   string
	Reason    string
	Severity  string
}

// Library holds all loaded signatures.
type Library struct {
	Signatures []*Signature
}

// Load reads all *.yaml files from dir and parses them.
func Load(dir string) (*Library, error) {
	lib := &Library{}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return lib, nil // no signatures dir is fine
	}

	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".yaml") {
			continue
		}
		path := filepath.Join(dir, e.Name())
		sig, err := parseSignature(path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[signatures] warning: %s: %v\n", e.Name(), err)
			continue
		}
		lib.Signatures = append(lib.Signatures, sig)
	}
	return lib, nil
}

// Count returns the number of loaded signatures.
func (lib *Library) Count() int { return len(lib.Signatures) }

// List returns all signatures.
func (lib *Library) List() []*Signature { return lib.Signatures }

// MatchPackage checks a package name + version against all signatures.
func (lib *Library) MatchPackage(ecosystem, pkg, version string) []Match {
	var matches []Match
	pkgLower := strings.ToLower(pkg)

	for _, sig := range lib.Signatures {
		// Skip if wrong ecosystem
		if sig.Ecosystem != "" && !strings.EqualFold(sig.Ecosystem, ecosystem) {
			continue
		}

		// Check direct package name match
		matched := false
		if strings.EqualFold(sig.Package, pkg) {
			matched = true
		}
		for _, p := range sig.Packages {
			if strings.EqualFold(p, pkg) {
				matched = true
			}
		}

		if !matched {
			continue
		}

		// Check if this specific version is listed as malicious
		if len(sig.Versions) > 0 {
			for _, v := range sig.Versions {
				if v == version {
					matches = append(matches, Match{
						Signature: sig,
						Package:   pkg,
						Version:   version,
						Reason:    fmt.Sprintf("version %s is a known malicious release (%s)", version, sig.ID),
						Severity:  sig.Severity,
					})
					break
				}
			}
		} else {
			// Behavioral signature — matches any version of this package
			matches = append(matches, Match{
				Signature: sig,
				Package:   pkg,
				Version:   version,
				Reason:    fmt.Sprintf("package matches known attack signature: %s", sig.ID),
				Severity:  sig.Severity,
			})
		}
		_ = pkgLower
	}
	return matches
}

// parseSignature does minimal line-by-line YAML key extraction.
// Handles the fields we actually use without a full YAML library.
func parseSignature(path string) (*Signature, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	sig := &Signature{IOCs: map[string]string{}}
	scanner := bufio.NewScanner(f)
	inAffected := false
	inIOCs := false
	currentPkg := ""

	for scanner.Scan() {
		line := scanner.Text()
		stripped := strings.TrimSpace(line)

		// Skip comments and empty lines
		if stripped == "" || strings.HasPrefix(stripped, "#") {
			continue
		}

		// Detect section changes
		if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") {
			inAffected = strings.HasPrefix(stripped, "affected_packages:")
			inIOCs = strings.HasPrefix(stripped, "iocs:")
		}

		// Top-level simple key: value
		if kv := splitKV(stripped); kv != nil {
			k, v := kv[0], kv[1]
			switch k {
			case "id":
				sig.ID = v
			case "name":
				sig.Name = v
			case "severity":
				sig.Severity = v
			case "ecosystem":
				sig.Ecosystem = v
			case "package":
				if !inAffected {
					sig.Package = v
				} else {
					currentPkg = v
					sig.Packages = append(sig.Packages, v)
				}
			case "published":
				sig.Published = v
			case "author":
				sig.Author = v
			}

			if inIOCs && k != "iocs" {
				sig.IOCs[k] = v
			}

			// Parse malicious_versions list items
			if strings.HasPrefix(stripped, "- ") && inAffected && currentPkg != "" {
				ver := strings.TrimPrefix(stripped, "- ")
				ver = strings.Trim(ver, `"`)
				if ver != "" && !strings.HasPrefix(ver, "name:") {
					sig.Versions = append(sig.Versions, ver)
				}
			}
		}

		// Multiline description — grab first non-empty line after "description: >"
		if strings.HasPrefix(stripped, "description:") && strings.Contains(stripped, ">") {
			// Next non-empty line
			for scanner.Scan() {
				next := strings.TrimSpace(scanner.Text())
				if next != "" && !strings.HasPrefix(next, "#") {
					sig.Description = next
					break
				}
			}
		}
	}

	if sig.ID == "" {
		return nil, fmt.Errorf("missing id field")
	}
	return sig, scanner.Err()
}

func splitKV(line string) []string {
	idx := strings.Index(line, ":")
	if idx < 0 {
		return nil
	}
	k := strings.TrimSpace(line[:idx])
	v := strings.TrimSpace(line[idx+1:])
	// Remove inline YAML quotes
	v = strings.Trim(v, `"'`)
	return []string{k, v}
}
