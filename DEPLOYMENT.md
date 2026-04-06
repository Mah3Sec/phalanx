# phalanx deployment guide

This guide covers every way to run phalanx in your environment for
continuous supply chain monitoring.

---

## which setup is right for you?

| environment | best for | time to deploy |
|---|---|---|
| [CLI watch mode](#1-cli-watch-mode) | single developer, quick start | 2 minutes |
| [Docker compose](#2-docker-compose-always-on) | small team, self-hosted | 10 minutes |
| [GitHub Action](#3-github-action-ci-gate) | blocking bad PRs automatically | 5 minutes |
| [Systemd service](#4-systemd-bare-metal--vps) | company server, production | 15 minutes |
| [Kubernetes](#5-kubernetes) | enterprise, existing k8s cluster | 30 minutes |

---

## 1. CLI watch mode

The fastest way to start monitoring. No database, no server, just a terminal.

```bash
# install (macOS/Linux)
curl -sSfL https://github.com/Mah3sec/phalanx/releases/latest/download/phalanx-$(uname -s | tr '[:upper:]' '[:lower:]')-$(uname -m) \
  -o /usr/local/bin/phalanx && chmod +x /usr/local/bin/phalanx

# or with Go
go install github.com/Mah3sec/phalanx/cmd/phalanx@latest

# start watching your packages
phalanx watch axios lodash express pypi:requests pypi:boto3

# output when something bad happens:
# 14:03:01 [CRITICAL]  npm/axios@1.14.1  score=87  signals=4
#           +-- publisher_email_changed    50 pts
#              jasonsaayman@gmail.com → ifstap@proton.me
#           +-- new_dependency_added       45 pts
#              plain-crypto-js@^4.2.1
```

**run it persistently on your laptop (macOS):**
```bash
# create a launchd plist to keep it running in the background
cat > ~/Library/LaunchAgents/com.phalanx.plist << EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.phalanx</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/phalanx</string>
    <string>watch</string>
    <string>axios</string><string>lodash</string><string>express</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>/tmp/phalanx.log</string>
  <key>StandardErrorPath</key><string>/tmp/phalanx.log</string>
</dict>
</plist>
EOF

launchctl load ~/Library/LaunchAgents/com.phalanx.plist
tail -f /tmp/phalanx.log
```

---

## 2. Docker compose (always-on)

Runs phalanx + PostgreSQL together. Alerts stored in DB, API available
for a dashboard.

```bash
# 1. clone the repo
git clone https://github.com/Mah3sec/phalanx
cd phalanx/deploy/docker

# 2. set up your config
cp .env.example .env
nano .env   # set POSTGRES_PASSWORD and SLACK_WEBHOOK

# 3. start everything
docker compose -f docker-compose.prod.yml up -d

# 4. verify it's running
docker compose -f docker-compose.prod.yml logs -f phalanx

# 5. test the API
curl http://localhost:8080/health
curl http://localhost:8080/api/v1/stats
curl http://localhost:8080/api/v1/alerts

# view recent alerts
curl http://localhost:8080/api/v1/alerts | python3 -m json.tool
```

**what you see in the logs:**
```
[npm poller] starting — watching 9 packages every 60s
[pypi poller] starting — watching 7 packages every 60s
[npm poller] seeded axios@1.14.0
[npm poller] seeded lodash@4.17.21
[phalanx] API listening on :8080
```

**when an attack is detected:**
```
[npm poller] new version detected: axios@1.14.1 (was 1.14.0)
[ALERT] npm/axios@1.14.1 score=87 alert_id=1
  +-- [publisher_email_changed] 50 pts -- jasonsaayman@gmail.com → ifstap@proton.me
  +-- [publish_method_changed]  40 pts -- s3://npm-registry → (manual)
  +-- [new_dependency_added]    45 pts -- plain-crypto-js@^4.2.1
  +-- [missing_git_head]        20 pts -- previous version had gitHead: abc123
```

And simultaneously a Slack message fires with the full breakdown.

---

## 3. GitHub Action (CI gate)

Blocks PRs automatically when a dependency looks malicious.
Zero infrastructure needed — runs inside GitHub's CI.

**step 1:** copy `.github/workflows/phalanx.yml` into your repo.

**step 2:** that's it. Every PR that touches `package.json` or
`requirements.txt` now gets scanned automatically.

**what your team sees on a PR:**

```
phalanx supply chain scan — FAILED

1 critical package detected

npm findings:
  🔴 axios — score 87/100  CRITICAL
     publisher_email_changed: gmail.com → proton.me
     new_dependency_added: plain-crypto-js@^4.2.1

Action: do not merge this PR until the dependency is investigated.
```

**integrate with Slack (optional):**
```bash
# add your Slack webhook as a GitHub Actions secret
# Settings → Secrets → Actions → New secret
# Name: SLACK_WEBHOOK
# Value: https://hooks.slack.com/services/YOUR/WEBHOOK
```

Then add to the workflow yaml:
```yaml
- name: notify slack on critical
  if: failure()
  run: |
    curl -X POST ${{ secrets.SLACK_WEBHOOK }} \
      -H 'Content-type: application/json' \
      --data '{"text":"phalanx blocked a PR — supply chain risk detected in ${{ github.repository }}"}'
```

---

## 4. Systemd (bare metal / VPS)

For companies running a Linux server. Phalanx runs as a hardened system
service that restarts automatically and logs to journald.

```bash
# on your server (Ubuntu/Debian), run as root:
curl -sSfL https://raw.githubusercontent.com/phalanx/phalanx/main/deploy/systemd/install.sh | bash

# the installer:
# - downloads the phalanx binary
# - creates a 'phalanx' system user
# - creates /etc/phalanx/phalanx.env
# - sets up PostgreSQL
# - installs the systemd service

# after install, edit your config
nano /etc/phalanx/phalanx.env
# set: SLACK_WEBHOOK, NPM_PACKAGES, PYPI_PACKAGES

# enable and start
systemctl enable phalanx
systemctl start phalanx

# check status
systemctl status phalanx

# watch live logs
journalctl -u phalanx -f

# restart after config change
systemctl restart phalanx
```

**useful commands:**
```bash
# check API is responding
curl http://localhost:8080/health

# see recent alerts
curl http://localhost:8080/api/v1/alerts | python3 -m json.tool

# see 24hr stats
curl http://localhost:8080/api/v1/stats

# run a manual one-off scan
phalanx scan axios
```

**monitoring phalanx itself (optional):**

Add this to your existing monitoring (Prometheus, Datadog, etc.):
```bash
# phalanx exposes /health — set up an uptime check
# alert if /health stops returning 200
```

---

## 5. Kubernetes

For teams already running k8s. Phalanx runs as a single-replica deployment
in a `security` namespace.

```bash
# 1. create the namespace and secrets
kubectl create namespace security

kubectl create secret generic phalanx-secrets \
  --from-literal=database-url='postgres://phalanx:password@postgres.security:5432/phalanx' \
  --from-literal=slack-webhook='https://hooks.slack.com/services/YOUR/WEBHOOK' \
  --namespace=security

# 2. deploy
kubectl apply -f deploy/kubernetes/phalanx.yaml

# 3. verify
kubectl get pods -n security
kubectl logs -n security -l app=phalanx -f

# 4. access the API (from inside cluster)
kubectl port-forward -n security svc/phalanx 8080:8080
curl http://localhost:8080/api/v1/alerts

# expose via ingress (add to phalanx.yaml):
# apiVersion: networking.k8s.io/v1
# kind: Ingress
# metadata:
#   name: phalanx
#   namespace: security
# spec:
#   rules:
#     - host: phalanx.internal.yourcompany.com
#       http:
#         paths:
#           - path: /
#             pathType: Prefix
#             backend:
#               service:
#                 name: phalanx
#                 port:
#                   name: http
```

---

## package list recommendations

**for a typical Node.js company:**
```
NPM_PACKAGES=axios,lodash,express,react,react-dom,next,webpack,
  typescript,@babel/core,eslint,prettier,jest,dotenv,cors,
  helmet,jsonwebtoken,bcrypt,mongoose,pg,redis,socket.io
```

**for a Python shop:**
```
PYPI_PACKAGES=requests,boto3,django,flask,fastapi,sqlalchemy,
  celery,gunicorn,pytest,cryptography,pydantic,httpx,
  pandas,numpy,scipy,scikit-learn,tensorflow,torch
```

**for a security team watching everything:**
```
# watch the tools your developers use to build CI pipelines
NPM_PACKAGES=webpack,vite,rollup,esbuild,turbo,nx,lerna
PYPI_PACKAGES=ansible,terraform-compliance,checkov,bandit,semgrep
```

---

## alert tuning

```bash
# too many medium alerts? raise the threshold
ALERT_THRESHOLD=60    # only critical matters

# watching a high-risk package? lower the threshold
ALERT_THRESHOLD=25    # catch anything slightly suspicious

# faster detection for high-profile packages?
POLL_INTERVAL=30s     # poll every 30 seconds instead of 60
```

---

## verifying it works

Run this after setup to confirm everything is working end-to-end:

```bash
# 1. scan a known-good package (should return 0)
phalanx scan lodash
echo "exit code: $?"   # should be 0

# 2. scan puppeteer (has postinstall hook, should score ~30)
phalanx scan puppeteer
echo "exit code: $?"   # should be 0 (30 < 40 threshold)

# 3. run unit tests to verify detection engine
go test ./internal/analyzer/... -v
# TestAxiosAttackPattern should show: score 86.8 — PASS

# 4. check the API (if running serve mode)
curl http://localhost:8080/health
curl http://localhost:8080/api/v1/stats
```

---

## what to do when an alert fires

1. **don't panic** — check the score and signals first
2. **score 40-69 (medium):** review the signals, check the package's GitHub
   for a corresponding release tag. If no tag exists, pin to previous version.
3. **score 70+ (critical):** treat as active incident:
   - immediately pin to the last known-good version in your lockfile
   - audit any CI runners that installed the flagged version
   - rotate API keys, cloud credentials, and SSH keys from affected machines
   - check for outbound connections to unknown domains in your network logs
   - file an incident report

---

## getting help

- GitHub issues: https://github.com/Mah3sec/phalanx/issues
- Discord: https://discord.gg/phalanx
- Email: security@phalanx.io
