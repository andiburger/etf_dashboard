# Parqet Portfolio Dashboard

[![CI & Security Audit](https://github.com/andiburger/etf_dashboard/actions/workflows/ci.yml/badge.svg)](https://github.com/andiburger/etf_dashboard/actions/workflows/ci.yml)
[![Build Docker Image & Publish Release](https://github.com/andiburger/etf_dashboard/actions/workflows/docker-publish.yml/badge.svg)](https://github.com/andiburger/etf_dashboard/actions/workflows/docker-publish.yml)
[![Latest Release](https://img.shields.io/github/v/release/andiburger/etf_dashboard?display_name=tag)](https://github.com/andiburger/etf_dashboard/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-teal.svg)](./LICENSE)

A sleek, self-hosted, multi-user dashboard for visualizing and analyzing Parqet portfolios — featuring **Passkey / Touch ID** sign-in, optional **OpenID Connect (OIDC) SSO**, encrypted per-user Parqet API credentials, and official Parqet OAuth 2.0 PKCE integration.

![Dashboard Screenshot](./screenshot.png)

## ✨ Features

- **Multi-Language UI (`DE`, `EN`, `FR`, `ES`, `IT`):**
  - Switch live between **Deutsch**, **English**, **Français**, **Español**, and **Italiano** on both `/login` and the dashboard without reloading — including automatic browser language detection, per-user profile persistence, and locale-aware currency, percentage, number, and date formatting.
- **Multi-Portfolio Analytics, Dividend Calendar & CSV Exports:**
  - Combine all depots into a unified **Alle Portfolios** net-worth view, switch between **`€ Wert` + Investiertes Kapital** and **`% Rendite`**, explore the monthly **Dividenden- & Zins-Kalender**, filter/export holdings & transactions as **CSV**, and toggle **🙈 Privacy Mode** anytime.
- **Multi-User Accounts & Initial Admin Setup:**
  - The first user created automatically becomes **Administrator** and disables open self-registration.
  - Administrators can create/remove users or re-enable open registration anytime under **⚙️ Einstellungen → Administration**.
- **Passkeys, Touch ID & Face ID (WebAuthn):**
  - Register platform authenticators (Apple Touch ID / Face ID, Windows Hello, Android Passkeys) or hardware security keys (YubiKey) and sign in passwordlessly with one tap.
- **Optional OIDC Single Sign-On (SSO):**
  - Connect any OpenID Connect provider (Authentik, Keycloak, Authelia, Pocket ID, Google, Auth0) in **Administration**, and let each user opt into OIDC login in their **User Settings**.
- **Per-User Encrypted Parqet API Credentials:**
  - Enter your **Parqet Client ID** (and optional custom Redirect URI) directly in **⚙️ Einstellungen → Parqet API** — encrypted at rest in SQLite alongside your Parqet OAuth tokens (`.env` `PARQET_CLIENT_ID` remains supported as an optional fallback).
- **Multi-Architecture Docker Images & Automated Releases:**
  - 100% pure-Python stack built for `linux/amd64`, `linux/arm64` (Raspberry Pi 4/5 64-bit, Apple Silicon), and `linux/arm/v7` (32-bit Raspberry Pi OS) with SBOM & SLSA provenance attestations.
- **Hardened Security & >99% PyUnit Coverage:**
  - Nonce-based CSP, `PBKDF2-HMAC-SHA256` (600k iterations), Encrypt-then-MAC secret storage, `read_only: true` root filesystem, `cap_drop: ALL`, Bandit SAST, `pip-audit`, and >99% code coverage enforced in CI.

## 🛠️ Tech Stack

- **Backend:** Python 3.13, **Starlette** (ASGI), **Uvicorn**, built-in **SQLite** (`WAL` mode)
- **Authentication & Crypto:** Pure-Python stdlib WebAuthn (`ES256`/`RS256`), OIDC (`PKCE` + `JWKS`), `PBKDF2-HMAC-SHA256`, Encrypt-then-MAC AEAD
- **HTTP Client:** Async **`httpx`**
- **Frontend:** Vanilla JavaScript, HTML5, Self-Hosted Modern CSS, **Chart.js 4**

## 🚀 Quick Start (Docker Compose)

1. **Clone the repository:**
   ```bash
   git clone https://github.com/andiburger/etf_dashboard.git
   cd etf_dashboard
   cp .env.example .env
   ```
   *(You don't even need to edit `.env` to start — Parqet API credentials and OIDC settings can be entered directly in the web UI!)*

2. **Start the container:**
   ```bash
   docker compose pull
   docker compose up -d
   ```

3. **Initial Admin Setup & Parqet Connection:**
   - Open **`http://localhost:4444`** (or **`https://<your-domain>`** / **`http://<raspberry-pi-ip>:4444`**).
   - Create your initial **Admin** account on the setup screen.
   - Click **⚙️ Einstellungen → Parqet API**, paste your **Client ID** from the [Parqet Developer Console](https://developer.parqet.com/) (make sure the displayed Callback URL `<origin>/callback` is registered in Parqet), save, and click **Mit Parqet verbinden**.
   - *(Optional)* Under **⚙️ Einstellungen → Passkeys & Touch ID**, register Touch ID / Face ID for instant sign-in. *(Note: browsers require `https://` or `http://localhost` for WebAuthn Passkeys — use a reverse proxy such as Caddy, Traefik, or Nginx with `TRUST_PROXY_HEADERS="true"` when accessing over a LAN/domain.)*
   - *(Optional)* Under **⚙️ Einstellungen → Administration**, configure an OIDC Identity Provider (`<origin>/auth/oidc/callback`) and enable **OIDC Single Sign-On** in your user profile.

### Automatic Docker Image Updates (Raspberry Pi / Home Server)

```bash
# Daily check at 04:00 — pulls new releases and restarts only when updated
0 4 * * * cd /path/to/etf_dashboard && docker compose pull -q && docker compose up -d --remove-orphans
```

## 📋 Logging & Security Audit Trail

Every request receives a correlation `X-Request-ID` header and sanitized, query-string-free access + security audit logging (covering sign-ups, password/Passkey/OIDC logins, rate-limit lockouts, CSRF blocks, admin actions, and Parqet token lifecycle without ever logging secrets or OAuth codes). Configure via `.env`:

| Variable | Default | Description |
| :--- | :--- | :--- |
| `LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL` (`/health` probes log at `DEBUG`) |
| `LOG_FORMAT` | `text` | `text` (human-readable) or `json` (UTC JSON Lines for Loki / Promtail / Docker collectors) |
| `LOG_FILE` | *(empty)* | Optional rotating file path (e.g. `/app/data/dashboard.log`, `0600`, 5 MiB × 3 backups) |

## 🧪 Development & Testing (>99% Coverage)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install coverage

coverage run -m unittest discover -s tests -v
coverage report --fail-under=99 --show-missing --include="app.py,auth_crypto.py,db.py"

uvicorn app:app --host 0.0.0.0 --port 4444 --reload
```

## 🏷️ Releases & Versioning

Tracked in [`VERSION`](./VERSION) and [`CHANGELOG.md`](./CHANGELOG.md), and exposed via `GET /health` (`{"status": "ok", "version": "1.3.0"}`).
Trigger a new release either via **GitHub Actions → Build Docker Image & Publish Release → Run workflow** (`patch` / `minor` / `major`) or by pushing a `v*.*.*` git tag.

## 🔒 Security

See [`SECURITY.md`](./SECURITY.md) for full architecture details and private vulnerability reporting.

---

*Disclaimer: This is a community project and is not officially affiliated with Parqet. Use at your own risk.*
