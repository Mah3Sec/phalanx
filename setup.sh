#!/bin/bash
# phalanx — quick start for Mac
# Run this once. It installs Go (if needed), builds phalanx, and runs tests.
# Usage: bash setup.sh

set -e

GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
BOLD='\033[1m'
NC='\033[0m'

ok()   { echo -e "${GREEN}  ok${NC}  $*"; }
info() { echo -e "${YELLOW}  ..${NC}  $*"; }
fail() { echo -e "${RED}FAIL${NC}  $*"; exit 1; }
step() { echo -e "\n${BOLD}$*${NC}"; }

echo ""
echo "  ██████╗██╗  ██╗ █████╗ ██╗███╗   ██╗██╗    ██╗ █████╗ ████████╗ ██████╗██╗  ██╗"
echo "  ██╔════╝██║  ██║██╔══██╗██║████╗  ██║██║    ██║██╔══██╗╚══██╔══╝██╔════╝██║  ██║"
echo "  ██║     ███████║███████║██║██╔██╗ ██║██║ █╗ ██║███████║   ██║   ██║     ███████║"
echo "  ██║     ██╔══██║██╔══██║██║██║╚██╗██║██║███╗██║██╔══██║   ██║   ██║     ██╔══██║"
echo "  ╚██████╗██║  ██║██║  ██║██║██║ ╚████║╚███╔███╔╝██║  ██║   ██║   ╚██████╗██║  ██║"
echo "   ╚═════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝╚═╝  ╚═══╝ ╚══╝╚══╝ ╚═╝  ╚═╝   ╚═╝    ╚═════╝╚═╝  ╚═╝"
echo ""
echo "  Supply chain attack detection for npm and PyPI"
echo "  ─────────────────────────────────────────────"
echo ""

# ── Step 1: Check for Go ──────────────────────────────────────────────────────
step "Step 1/4 — checking Go installation"

if command -v go &>/dev/null; then
  GO_VER=$(go version | awk '{print $3}')
  ok "Go found: $GO_VER"
else
  info "Go not found — installing via Homebrew..."

  if ! command -v brew &>/dev/null; then
    info "Homebrew not found — installing Homebrew first..."
    /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
    # Add brew to PATH for Apple Silicon Macs
    if [[ -f /opt/homebrew/bin/brew ]]; then
      eval "$(/opt/homebrew/bin/brew shellenv)"
    fi
  fi

  brew install go
  ok "Go installed"
fi

# Verify Go version >= 1.21
GO_MAJOR=$(go version | grep -oE 'go[0-9]+\.[0-9]+' | head -1 | tr -d 'go' | cut -d. -f1)
GO_MINOR=$(go version | grep -oE 'go[0-9]+\.[0-9]+' | head -1 | tr -d 'go' | cut -d. -f2)
if [[ $GO_MAJOR -lt 1 ]] || [[ $GO_MAJOR -eq 1 && $GO_MINOR -lt 21 ]]; then
  fail "Go 1.21+ required. Run: brew upgrade go"
fi

# ── Step 2: Build ─────────────────────────────────────────────────────────────
step "Step 2/4 — building phalanx binary"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

info "running go build..."
go build -o phalanx ./cmd/phalanx
ok "binary built: $SCRIPT_DIR/phalanx"

# ── Step 3: Run tests ─────────────────────────────────────────────────────────
step "Step 3/4 — running detection tests"

info "testing analyzer..."
TEST_OUTPUT=$(go test ./internal/analyzer/... -v 2>&1)
echo "$TEST_OUTPUT" | while IFS= read -r line; do
  if echo "$line" | grep -q "PASS"; then
    echo -e "  ${GREEN}$line${NC}"
  elif echo "$line" | grep -q "FAIL"; then
    echo -e "  ${RED}$line${NC}"
  else
    echo "  $line"
  fi
done

if echo "$TEST_OUTPUT" | grep -q "^FAIL"; then
  fail "tests failed — check output above"
fi
ok "all tests passed"

# ── Step 4: Live scan test ────────────────────────────────────────────────────
step "Step 4/4 — running live scans against real registries"

echo ""
info "scanning axios (npm)..."
./phalanx scan axios
echo ""

info "scanning requests (pypi)..."
./phalanx scan pypi:requests
echo ""

info "scanning puppeteer (has postinstall hook — expect medium signal)..."
./phalanx scan puppeteer
echo ""

# ── Done ──────────────────────────────────────────────────────────────────────
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""
echo -e "  ${GREEN}${BOLD}phalanx is ready.${NC}"
echo ""
echo "  try these commands:"
echo ""
echo -e "  ${BOLD}scan a specific package:${NC}"
echo "    ./phalanx scan axios"
echo "    ./phalanx scan pypi:django"
echo "    ./phalanx scan axios --json"
echo ""
echo -e "  ${BOLD}watch packages continuously (Ctrl+C to stop):${NC}"
echo "    ./phalanx watch axios lodash express"
echo "    ./phalanx watch axios pypi:requests pypi:boto3"
echo ""
echo -e "  ${BOLD}simulate the axios attack (see what would have been caught):${NC}"
echo "    ./phalanx demo"
echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""
