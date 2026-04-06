# Contributing to phalanx

Thanks for helping make the open source ecosystem safer.

The most valuable contribution you can make is a **detection signature** for
a real supply chain attack. Every new signature protects every phalanx user
from that attack pattern forever.

---

## Contributing a signature (most important)

### When to write one

A new attack happened. You read about it on Hacker News, a security blog,
or you discovered it yourself. The package is on npm or PyPI. Write a signature.

You don't need to be a Go developer. You just need a text editor.

### Step by step

**1. Fork and clone the repo**
```bash
git clone https://github.com/Mah3sec/phalanx
cd phalanx
```

**2. Copy the template**
```bash
cp signatures/axios-2026-03-31.yaml signatures/PACKAGE-YYYY-MM-DD.yaml
```

Name format: `packagename-YYYY-MM-DD.yaml` where the date is when the attack happened.

**3. Fill in the fields**

Minimum (7 fields — takes 2 minutes):
```yaml
id: package-name-2026-04-10
name: Short description of what happened
severity: critical
ecosystem: npm
package: package-name
published: 2026-04-10
author: your-github-username
```

Add what you know:
```yaml
description: >
  What happened, how it was carried out, who was affected.

malicious_versions: ["1.2.3", "1.2.4"]
safe_version: "1.2.2"

iocs:
  c2_domain: attacker-server.com
  malicious_dep: fake-package@1.0.0
  grep_pattern: some-string-in-malware

references:
  - https://link-to-writeup.com
  - https://npm-advisory-url.com
```

**4. Test it loads**
```bash
go build -o phalanx ./cmd/phalanx
./phalanx signatures
# your new signature should appear in the list
```

**5. Open a pull request**

Title format: `sig: package-name YYYY-MM-DD — brief description`

We review and merge signature PRs within **24 hours** of a new attack.

---

## Severity guide

| severity | use when |
|---|---|
| `critical` | RAT/malware installed, credentials stolen, account takeover with clear evidence |
| `high` | Confirmed malicious behavior, limited blast radius OR unconfirmed critical |
| `medium` | Suspicious but not confirmed malicious, typosquat with no payload yet |
| `low` | Informational, low confidence, or very old attack |

When in doubt, use `high`. It's easy to downgrade, harder to upgrade after the fact.

---

## Contributing detection rules (Go code)

Detection rules live in `internal/analyzer/analyzer.go`. Each rule is a function
that takes a `PackageSnapshot` and returns `[]Signal`.

```go
// Example: detect when a package adds a preinstall hook it never had before
func checkNewPreinstallHook(snap poller.PackageSnapshot) []Signal {
    if snap.PrevVersion == "" {
        return nil
    }
    _, hadBefore := snap.PrevDetail.Scripts["preinstall"]
    _, hasNow    := snap.Detail.Scripts["preinstall"]
    if !hadBefore && hasNow {
        return []Signal{{
            Type:        "new_preinstall_hook",
            Description: "Preinstall hook added that was not in previous version",
            Weight:      45.0,
            Evidence:    snap.Detail.Scripts["preinstall"],
        }}
    }
    return nil
}
```

Then add it to `Analyze()`:
```go
signals = append(signals, checkNewPreinstallHook(snap)...)
```

Add a test in `internal/analyzer/analyzer_test.go` that proves it catches
a real attack and doesn't false-positive on a clean package.

---

## PR checklist

For signatures:
- [ ] File named `packagename-YYYY-MM-DD.yaml`
- [ ] All 7 required fields filled in
- [ ] At least one reference link
- [ ] Runs `./phalanx signatures` without error

For code:
- [ ] New detection function added to `analyzer.go`
- [ ] Called inside `Analyze()`
- [ ] Test added in `analyzer_test.go`
- [ ] `go test ./internal/analyzer/... -v` passes
- [ ] No false positives on clean packages

---

## Questions

Open a GitHub issue or email contribute@phalanx.io
