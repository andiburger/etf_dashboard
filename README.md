# Parqet Portfolio Dashboard

[![CI & Security Audit](https://github.com/andiburger/etf_dashboard/actions/workflows/ci.yml/badge.svg)](https://github.com/andiburger/etf_dashboard/actions/workflows/ci.yml)
[![Build Docker Image & Publish Release](https://github.com/andiburger/etf_dashboard/actions/workflows/docker-publish.yml/badge.svg)](https://github.com/andiburger/etf_dashboard/actions/workflows/docker-publish.yml)
[![Latest Release](https://img.shields.io/github/v/release/andiburger/etf_dashboard?display_name=tag)](https://github.com/andiburger/etf_dashboard/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-teal.svg)](./LICENSE)

A sleek, self-hosted, security-hardened dashboard for visualizing and analyzing Parqet portfolios. The application uses the official Parqet Connect API via the OAuth 2.0 PKCE flow (`portfolio:read` read-only scope) for a secure and private connection.

![Dashboard Screenshot](./screenshot.png)

## ✨ Features

- **Secure Authentication & Session Isolation:** Official Parqet OAuth 2.0 PKCE flow (RFC 7636) with browser-bound CSRF state verification and `HttpOnly` session cookies (only SHA-256 session hashes are stored on disk).
- **Persistent Sessions:** OAuth tokens are stored in an isolated `0700` Docker volume (`0600` file permissions) so container or Raspberry Pi restarts keep your authorized browser signed in.
- **Automatic LAN / Raspberry Pi Redirect Detection:** Automatically derives and validates the OAuth callback URL (`http://<your-host>:4444/callback`) from the incoming request when `REDIRECT_URI` is not explicitly set.
- **Multi-Architecture Docker Images & Automated Releases:** Pure-Python ASGI stack built automatically for `linux/amd64`, `linux/arm64` (Raspberry Pi 4/5 64-bit, Apple Silicon), and `linux/arm/v7` (32-bit Raspberry Pi OS) with SBOM & SLSA build provenance attestations.
- **Hardened Security & >99% Test Coverage:** Per-request CSP nonces (no `'unsafe-inline'` scripts), read-only container root filesystem, dropped Linux capabilities (`cap_drop: ALL`), Bandit SAST, `pip-audit`, automated Dependabot PRs, and >99% PyUnit code coverage enforced in CI.
- **Portfolio Overview & Detail Analytics:**
  - **KPI Cards:** Total value (with securities vs. cash split), unrealized gains, YTD dividends, and YTD return (XIRR, TTWROR, realized/unrealized gains, dividends, interest, fees, taxes).
  - **Interactive Performance History:** Historical portfolio chart across `Today`, `7D`, `1M`, `1Y`, `YTD`, and `Max`.
  - **Asset Allocation & Deep Dive:** Click any sector in the doughnut chart (e.g., `ETF`) to inspect individual positions within that asset class.
  - **Top Holdings & Activity History:** Bar chart and holdings table with a modal showing full transaction history (buys, sells, dividends, interest) per position.

## 🛠️ Tech Stack

- **Backend:** Python 3.12 with **Starlette** (pure-Python ASGI) & **Uvicorn**
- **HTTP Client:** Async **`httpx`** with connection pooling and timeouts
- **Frontend:** Vanilla JavaScript, HTML5, **Tailwind CSS**, **Chart.js 4**
- **Configuration:** `python-dotenv`

## 🚀 Setup & Installation

### 1. Prerequisites

- A **Parqet Account**
- **Docker** and **Docker Compose** (recommended), or **Python 3.10+** for manual execution

### 2. Set up a Parqet Connect Integration

1. Log in to the [Parqet Developer Console](https://developer.parqet.com/).
2. Create a new integration and copy the **Client ID**.
3. Under **Redirect URIs**, register the URL(s) you will use to access the dashboard:
   - Local machine: `http://localhost:4444/callback`
   - Raspberry Pi / LAN server (example IP `192.168.178.50`): `http://192.168.178.50:4444/callback`

### 3. Running with Docker (Recommended)

1. **Clone the repository:**
   ```bash
   git clone https://github.com/andiburger/etf_dashboard.git
   cd etf_dashboard
   ```

2. **Configure environment variables:**
   ```bash
   cp .env.example .env
   ```
   Edit `.env` and set your `PARQET_CLIENT_ID`:
   ```dotenv
   PARQET_CLIENT_ID="your-client-id-from-parqet"

   # Optional: force a fixed callback URL instead of auto-detecting from Host
   # REDIRECT_URI="http://192.168.178.50:4444/callback"

   # Optional: enable ONLY if running behind a trusted reverse proxy (Nginx/Traefik/Caddy)
   # TRUST_PROXY_HEADERS="false"
   ```

3. **Start the container:**
   ```bash
   docker compose pull
   docker compose up -d
   ```
   *(To build locally instead of pulling from GHCR, run `docker compose up -d --build`.)*

### 4. Automatic Docker Image Updates (Raspberry Pi / Home Server)

When both the GitHub repository and the GHCR package (`ghcr.io/andiburger/etf_dashboard`) are set to **Public**, your Raspberry Pi can pull new releases automatically without `docker login`:

> **Important one-time GHCR visibility step:** Making a GitHub repository public does not automatically change an existing GHCR package's visibility. On GitHub, open **Packages → `etf_dashboard` → Package settings → Danger Zone → Change visibility → Public**.

- **Option A — Simple Cron Job with Docker Compose (recommended, zero extra containers):**
  ```bash
  # Example: check for updated images daily at 04:00 and recreate only if changed
  0 4 * * * cd /path/to/etf_dashboard && docker compose pull -q && docker compose up -d --remove-orphans
  ```
- **Option B — Watchtower (targeted exclusively to this container via label):**
  Add label `com.centurylinklabs.watchtower.enable=true` to the `app` service and run Watchtower with `--label-enable --cleanup`.

### 5. Manual Installation & Running Tests (Development)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install coverage

# Run PyUnit test suite with >99% coverage verification
coverage run -m unittest discover -s tests -v
coverage report --fail-under=99 --show-missing --include="app.py"

# Start development server
uvicorn app:app --host 0.0.0.0 --port 4444 --reload
```

## 🏷️ Releases, Versioning & CI/CD

This project follows [Semantic Versioning](https://semver.org/) tracked in [`VERSION`](./VERSION) and [`CHANGELOG.md`](./CHANGELOG.md), and exposes the running release version at `GET /health` (`{"status": "ok", "version": "1.0.0"}`).

### Published Docker Image Tags
| Tag | Description |
| --- | --- |
| `ghcr.io/andiburger/etf_dashboard:latest` | Latest stable build from `main` or latest `v*.*.*` release |
| `ghcr.io/andiburger/etf_dashboard:1.0.0` / `:v1.0.0` | Immutable semantic version release |
| `ghcr.io/andiburger/etf_dashboard:1.0` | Rolling patch track for minor release `1.0.x` |
| `ghcr.io/andiburger/etf_dashboard:sha-<commit>` | Exact commit-pinned image |

### Creating a New Release
You can publish a new versioned Docker image + GitHub Release in two ways:
1. **Via GitHub UI (1-Click):** Go to **Actions → Build Docker Image & Publish Release → Run workflow**, select `patch`, `minor`, or `major`, and click **Run workflow**. The workflow automatically runs the >99% coverage test suite, updates `VERSION`, creates & pushes the `vX.Y.Z` tag, publishes multi-arch GHCR images with SBOM & SLSA attestations, and publishes the **GitHub Release**.
2. **Via Git CLI:**
   ```bash
   echo "1.0.1" > VERSION
   git add VERSION CHANGELOG.md
   git commit -m "chore(release): v1.0.1"
   git tag -a v1.0.1 -m "Release v1.0.1"
   git push origin main --tags
   ```

## 🔒 Security & Dependabot

- **CI & Security Audit (`.github/workflows/ci.yml`):** Enforces >99% PyUnit code coverage, `bandit` static security analysis, `pip-audit` CVE checks, and a hardened read-only Docker container smoke test on every push and pull request.
- **Dependabot (`.github/dependabot.yml`):** Automatically opens weekly update PRs for Python packages (`pip`), Docker base images (`docker`), and workflow actions (`github-actions`).
- See [`SECURITY.md`](./SECURITY.md) for architecture details and private vulnerability reporting.

---

*Disclaimer: This is a community project and is not officially affiliated with Parqet. Use at your own risk.*
