# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-12

### Added
- **Multi-Architecture Pure-Python ASGI Stack:** Migrated backend to `Starlette`, `Uvicorn`, and async `httpx`, supporting `linux/amd64`, `linux/arm64` (Raspberry Pi 4/5 64-bit, Apple Silicon), and `linux/arm/v7` (32-bit Raspberry Pi OS) with zero native C/Rust binary dependencies.
- **Automatic LAN / Raspberry Pi Redirect URI Detection:** Automatically derives and validates the OAuth callback URL (`http://<host>:4444/callback`) from the incoming browser request when `REDIRECT_URI` is not explicitly configured.
- **Persistent OAuth Sessions:** Atomic `0600` token persistence in `/app/data/tokens.json` backed by a named Docker volume (`etf_dashboard_data`) and async lock-protected automatic token refresh.
- **Automated CI/CD & Releases:**
  - `.github/workflows/ci.yml`: Runs PyUnit test suite with a **>99% code coverage gate**, Bandit SAST, `pip-audit` CVE scanning, and a hardened read-only Docker container smoke test.
  - `.github/workflows/docker-publish.yml`: Publishes multi-arch GHCR images with SBOM & SLSA build provenance attestations and automatically creates GitHub Releases on `v*.*.*` tags or via `workflow_dispatch` (`patch` / `minor` / `major`).
  - `.github/dependabot.yml`: Weekly automated update PRs for `pip`, `docker`, and `github-actions`.
- **Release & Health Metadata:** Added `VERSION` tracking exposed via `GET /health` (`{"status": "ok", "version": "1.0.0"}`) and `SECURITY.md`.
- **Comprehensive PyUnit Test Suite (>99% Coverage):** Full unit, ASGI route, OAuth PKCE, CSRF, token rotation, proxy header, and strict CSP HTML template tests under `tests/`.

### Security
- **Session Isolation (`HttpOnly` Cookie):** Bound authenticated browser sessions to a 256-bit `parqet_session` `HttpOnly`, `SameSite=Lax` cookie (storing only its SHA-256 hash on disk) so other LAN clients cannot read `/api/*` endpoints.
- **OAuth Login & Logout CSRF Protection:** Browser-bound `parqet_oauth_state` `HttpOnly` cookie on `/login` → `/callback`, bounded pending OAuth state cache (`MAX_PENDING_STATES = 64`), and same-origin `POST /logout`.
- **Nonce-Based Content-Security-Policy:** Per-request cryptographic CSP nonces (`script-src 'self' 'nonce-...'`), eliminating `'unsafe-inline'` scripts and inline HTML event attributes, plus `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `Cache-Control: no-store`, and `HSTS` over HTTPS.
- **Hardened Container Runtime:** Runs as non-login UID `10001` with root-owned immutable source files, `read_only: true` root filesystem, `cap_drop: [ALL]`, `no-new-privileges:true`, and a `noexec,nosuid,nodev` `/tmp` tmpfs.

### Fixed
- Resolved `TypeError: cannot create 'pydantic_core._pydantic_core.SchemaSerializer' instances` startup crash in Raspberry Pi / multi-arch Docker containers.
- Fixed Safari infinite chart stretching on Chart.js canvases (`maintainAspectRatio: false`) with explicit CSS height wrappers and `min-w-0` / `overflow-hidden` grid constraints.
- Fixed portfolio total valuation & cash/securities percentage calculation when Parqet returns numeric valuation alongside `Verrechnungskonto` cash holdings.
