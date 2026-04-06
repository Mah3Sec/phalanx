#!/bin/bash
# chainwatch install script for Linux (Ubuntu/Debian/RHEL)
# Run as root: curl -sSfL https://raw.githubusercontent.com/chainwatch/chainwatch/main/deploy/systemd/install.sh | bash

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

info()    { echo -e "${GREEN}[chainwatch]${NC} $*"; }
warn()    { echo -e "${YELLOW}[chainwatch]${NC} $*"; }
error()   { echo -e "${RED}[chainwatch]${NC} $*"; exit 1; }

[[ $EUID -ne 0 ]] && error "please run as root (sudo bash install.sh)"

ARCH=$(uname -m)
OS=$(uname -s | tr '[:upper:]' '[:lower:]')
VERSION=${CHAINWATCH_VERSION:-latest}

case "$ARCH" in
  x86_64)  ARCH="amd64" ;;
  aarch64) ARCH="arm64" ;;
  *)       error "unsupported architecture: $ARCH" ;;
esac

BINARY_URL="https://github.com/chainwatch/chainwatch/releases/${VERSION}/download/chainwatch-${OS}-${ARCH}"

info "installing chainwatch ${VERSION} for ${OS}/${ARCH}"

# ── 1. Download binary ─────────────────────────────────────────────────────
info "downloading binary..."
curl -sSfL "$BINARY_URL" -o /usr/local/bin/chainwatch
chmod 755 /usr/local/bin/chainwatch
info "binary installed at /usr/local/bin/chainwatch"

# ── 2. Create system user ──────────────────────────────────────────────────
if ! id chainwatch &>/dev/null; then
  useradd --system --no-create-home --shell /usr/sbin/nologin chainwatch
  info "created system user: chainwatch"
fi

# ── 3. Create directories ──────────────────────────────────────────────────
mkdir -p /opt/chainwatch /var/lib/chainwatch /var/log/chainwatch /etc/chainwatch
chown chainwatch:chainwatch /opt/chainwatch /var/lib/chainwatch /var/log/chainwatch

# Copy signatures
if [[ -d ./signatures ]]; then
  cp -r ./signatures /opt/chainwatch/
  chown -R chainwatch:chainwatch /opt/chainwatch/signatures
  info "signatures installed"
fi

# ── 4. Create env file ─────────────────────────────────────────────────────
if [[ ! -f /etc/chainwatch/chainwatch.env ]]; then
  cat > /etc/chainwatch/chainwatch.env << 'EOF'
# chainwatch configuration
# Edit this file then: systemctl restart chainwatch

DATABASE_URL=postgres://chainwatch:CHANGE_ME@localhost:5432/chainwatch?sslmode=disable
LISTEN_ADDR=:8080
POLL_INTERVAL=60s
ALERT_THRESHOLD=40

# packages to watch (comma-separated)
NPM_PACKAGES=axios,lodash,express,react,webpack,typescript
PYPI_PACKAGES=requests,boto3,django,flask,numpy

# Slack webhook for alerts (optional)
SLACK_WEBHOOK=

# Generic webhook (optional)
WEBHOOK_URL=
EOF
  chmod 600 /etc/chainwatch/chainwatch.env
  chown root:root /etc/chainwatch/chainwatch.env
  warn "created /etc/chainwatch/chainwatch.env — edit before starting"
else
  info "keeping existing /etc/chainwatch/chainwatch.env"
fi

# ── 5. Install systemd service ─────────────────────────────────────────────
curl -sSfL "https://raw.githubusercontent.com/chainwatch/chainwatch/main/deploy/systemd/chainwatch.service" \
  -o /etc/systemd/system/chainwatch.service

systemctl daemon-reload
info "systemd service installed"

# ── 6. Setup PostgreSQL (if not already running) ───────────────────────────
if command -v psql &>/dev/null; then
  info "PostgreSQL found — skipping install"
else
  warn "PostgreSQL not found — installing..."
  if command -v apt-get &>/dev/null; then
    apt-get install -y postgresql postgresql-client
  elif command -v yum &>/dev/null; then
    yum install -y postgresql-server postgresql
    postgresql-setup initdb
  fi
fi

# Create DB user and database if they don't exist
if sudo -u postgres psql -tAc "SELECT 1 FROM pg_roles WHERE rolname='chainwatch'" | grep -q 1; then
  info "postgres user 'chainwatch' already exists"
else
  DB_PASS=$(openssl rand -base64 24)
  sudo -u postgres psql -c "CREATE USER chainwatch WITH PASSWORD '${DB_PASS}';"
  sudo -u postgres psql -c "CREATE DATABASE chainwatch OWNER chainwatch;"
  # Update the env file with generated password
  sed -i "s|CHANGE_ME|${DB_PASS}|" /etc/chainwatch/chainwatch.env
  info "created postgres user and database (password saved to env file)"
fi

# ── Done ───────────────────────────────────────────────────────────────────
echo ""
echo "============================================="
info "installation complete!"
echo ""
echo "  next steps:"
echo "  1. edit /etc/chainwatch/chainwatch.env"
echo "     add SLACK_WEBHOOK= for alerts"
echo "     update NPM_PACKAGES= and PYPI_PACKAGES="
echo ""
echo "  2. start chainwatch:"
echo "     systemctl enable chainwatch"
echo "     systemctl start chainwatch"
echo ""
echo "  3. check it's running:"
echo "     systemctl status chainwatch"
echo "     journalctl -u chainwatch -f"
echo ""
echo "  4. test the API:"
echo "     curl http://localhost:8080/health"
echo "     curl http://localhost:8080/api/v1/alerts"
echo "============================================="
