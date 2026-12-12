# Parqet Portfolio Dashboard

A sleek, self-hosted, security-hardened dashboard for visualizing and analyzing Parqet portfolios. The application uses the official Parqet Connect API via the OAuth 2.0 PKCE flow (`portfolio:read` scope) for a secure and private connection.

![Dashboard Screenshot](./screenshot.png)

## ✨ Features

- **Secure Authentication & Session Isolation:** Official Parqet OAuth 2.0 PKCE flow (RFC 7636) with browser-bound CSRF state verification and `HttpOnly` session cookies (only SHA-256 session hashes are stored on disk).
- **Persistent Sessions:** OAuth tokens are stored in an isolated `0700` Docker volume (`0600` file permissions) so container or Raspberry Pi restarts keep your authorized browser signed in.
- **Automatic LAN / Raspberry Pi Redirect Detection:** Automatically derives and validates the OAuth callback URL (`http://<your-host>:4444/callback`) from the incoming request when `REDIRECT_URI` is not explicitly set.
- **Multi-Architecture Docker Images & Automated Releases:** Pure-Python ASGI stack built automatically for `linux/amd64`, `linux/arm64` (Raspberry Pi 4/5 64-bit, Apple Silicon), and `linux/arm/v7` (32-bit Raspberry Pi OS) with SBOM & SLSA provenance attestations.
- **Hardened Security Posture:** Per-request CSP nonces (no `'unsafe-inline'` scripts), read-only container root filesystem, dropped Linux capabilities (`cap_drop: ALL`), Bandit SAST, `pip-audit`, and automated Dependabot updates.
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
   - Pull the pre-built multi-arch image from GHCR:
     ```bash
     docker compose pull
     docker compose up -d
     ```
   - Or build locally right away (e.g., directly on your Raspberry Pi):
     ```bash
     docker compose up -d --build
     ```

### 4. Manual Installation & Running Tests (Development)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Run automated unit & security tests
python -m unittest discover -s tests -v

# Start development server
uvicorn app:app --host 0.0.0.0 --port 4444 --reload
```

## 📦 CI/CD, Releases & Security

- **CI & Security Audit (`.github/workflows/ci.yml`):** Runs unit/security tests, `bandit` static analysis, `pip-audit` vulnerability checks, and a hardened read-only Docker container smoke test on every push and pull request.
- **Automated Docker Builds & GitHub Releases (`.github/workflows/docker-publish.yml`):**
  - Every push to `main` publishes `ghcr.io/<owner>/etf_dashboard:latest` and `:main`.
  - Pushing a semantic version tag (e.g., `git tag v1.0.0 && git push origin v1.0.0`) — or running the **Build Docker Image & Publish Release** workflow manually via GitHub Actions with `patch` / `minor` / `major` — automatically publishes versioned multi-arch images (`:v1.0.0`, `:1.0.0`, `:1.0`, `:latest`) with SLSA provenance & SBOM attestations and creates a **GitHub Release** with auto-generated release notes.
- **Dependabot (`.github/dependabot.yml`):** Automatically opens weekly update PRs for Python packages (`pip`), Docker base images (`docker`), and workflow actions (`github-actions`).
- See [SECURITY.md](./SECURITY.md) for full security details and vulnerability reporting.

---

*Disclaimer: This is a community project and is not officially affiliated with Parqet. Use at your own risk.*
