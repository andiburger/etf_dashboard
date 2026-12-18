# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.3.0] - 2026-12-18

### Added
- **Multi-Language Support (`DE`, `EN`, `FR`, `ES`, `IT`):**
  - Added full localization across `/login` and `/` (**Deutsch**, **English**, **Français**, **Español**, and **Italiano**, 305 keys per language) via `/static/i18n.js` with automatic browser language detection (`navigator.languages`), `localStorage` caching, and per-user SQLite persistence (`users.language` via `POST /api/auth/register`, `GET /api/user/me`, and `PUT /api/user/settings`).
  - Added live header & login language switchers that re-render all views, KPI cards, Chart.js datasets/tooltips, holdings & activity tables, dividend calendar, modals, and settings tabs instantly without a page reload, using locale-aware `Intl` currency, percentage, number, and date formatting.

### Fixed
- **Value Development (`% Rendite`) Flat `0%` Line Graph Bug:**
  - Fixed a bug where Parqet `/performance` chart points containing `returnGross: null` / `ttwror: null` (with Euro valuations in `values.history`) evaluated `null !== undefined` as `true` and rendered a flat `0%` line across every timeframe.
  - Implemented `extractPointEuroValue()` and `computeReturnPctSeries()` to accept upstream return series only when finite and non-zero, and otherwise compute a cashflow-adjusted chain-linked Time-Weighted Return (`%`) curve that strips external ETF buys/sells and Cash account (`Verrechnungskonto`) deposits/withdrawals without distorting internal cash-funded purchases.

## [1.2.0] - 2026-12-17

### Added
- **Multi-Portfolio Aggregation (`Alle Portfolios`):** Combined net worth, cash, holdings, historical performance, dividends, and activities across all user portfolios (`GET /api/portfolio/all`) with a quick header portfolio switcher and URL hash/browser history routing.
- **Dividend & Cashflow Calendar (`💰 Dividenden & Cashflow`):** Monthly stacked dividend & interest Chart.js calendar with year filters, trailing-12-month (TTM) passive income & average monthly cashflow KPIs, yearly summaries, and Top Dividend Payers leaderboard.
- **Portfolio-Wide Activity Explorer & CSV Export (`📜 Aktivitäten & Export`):** Searchable, filterable transaction feed (*Käufe, Verkäufe, Dividenden, Zinsen*) plus one-click CSV exports for both holdings and activities.
- **Enriched Interactive Holdings Table & Upgraded Charts:**
  - Sortable, searchable, type-filterable holdings table with ISIN/Ticker sub-labels, buy-in / purchase value, unrealized gain (`€` & `%`), and visual portfolio weight bars.
  - Performance chart toggle between **`€ Wert`** (with dashed **Investiertes Kapital** baseline) and **`% Rendite`**, interval delta badges, cash-inclusive allocation doughnut chart, and horizontal Top-10 holdings bar chart.
- **Privacy / Discreet Mode (`🙈 Privat`):** One-click header toggle (persisted in `localStorage`) that blurs sensitive monetary & share figures across cards, tables, and charts.
- **Structured Logging, Active Session Manager & Admin Audit Log Viewer:**
  - Configurable `LOG_LEVEL`, `LOG_FORMAT` (`text` or UTC `json`), optional `LOG_FILE` (`RotatingFileHandler`, `0600`), `X-Request-ID` request correlation, CRLF log-injection sanitization, and query-free HTTP access & security audit logging.
  - Per-user active session inspection & revocation (**Settings → Sicherheit & Sitzungen**) and live Admin audit log viewer (**Settings → Administration & Logs**, `GET /api/admin/logs`).
- **60-Second Per-User Upstream Response Cache:** Fast cached navigation (`X-Cache-Hit`, `X-Fetched-At`, live `Stand: HH:MM:SS` header indicator) with instant `?refresh=1` bypass on **🔄 Aktualisieren**.

### Changed & Fixed
- **Stable Zero-Jump Settings Modal & Self-Hosted CSS:** Anchored the Settings modal height (`42rem` clamped to `calc(100dvh - 2rem)` with `scrollbar-gutter: stable`) so switching tabs never shifts the modal vertically or horizontally; added destructive-action confirmation dialogs, one-click callback URL copy buttons, password `👁` toggles, and replaced runtime `cdn.tailwindcss.com` JIT with self-hosted CSS and a tighter CSP.

## [1.1.0] - 2026-12-13

### Added
- **Multi-User Account System (`SQLite`):**
  - First registered user automatically becomes **Administrator** and turns off open self-registration; Administrators can re-enable open registration or create/delete user accounts in **Settings → Administration**.
  - `PBKDF2-HMAC-SHA256` (600,000 iterations) password hashing with login brute-force rate limiting and multi-session management.
- **Per-User Parqet API Credentials in User Settings:**
  - Each user can enter and save their own **Parqet Client ID** and optional **Redirect URI** directly in **Settings → Parqet API** (encrypted at rest using Encrypt-then-MAC AEAD, with `.env` `PARQET_CLIENT_ID` kept as an optional fallback).
- **WebAuthn Passkeys / Touch ID / Face ID Authentication:**
  - Full W3C WebAuthn Relying Party support (`ES256` P-256 ECDSA & `RS256`) implemented in 100% pure Python stdlib (zero C/Rust PyPI extensions).
  - Register multiple Passkeys / Touch ID authenticators in **Settings → Passkeys & Touch ID**, toggle Passkey sign-in per user, and sign in with 1-tap discoverable Passkeys or username-assisted Touch ID.
- **Optional OIDC Single Sign-On (SSO):**
  - Administrators can configure any OpenID Connect provider (Authentik, Keycloak, Authelia, Pocket ID, Google, Auth0) in **Settings → Administration** with automatic `/.well-known/openid-configuration` discovery, PKCE (`S256`), `nonce` validation, and `RS256`/`ES256` JWKS ID-token verification.
  - Individual users can opt in or out of OIDC SSO login in **Settings → SSO (OIDC) & Passwort**.

## [1.0.0] - 2026-12-12

### Added
- **Multi-Architecture Pure-Python ASGI Stack:** Migrated backend to `Starlette`, `Uvicorn`, and async `httpx`, supporting `linux/amd64`, `linux/arm64`, and `linux/arm/v7`.
- **Automatic LAN / Raspberry Pi Redirect URI Detection:** Derives and validates the OAuth callback URL (`http://<host>:4444/callback`) from the incoming browser request.
- **Automated CI/CD, Dependabot & Releases:** GitHub Actions workflows enforcing >99% PyUnit coverage, Bandit SAST, `pip-audit`, multi-arch GHCR builds with SBOM & SLSA attestations, and automated GitHub Releases.

### Security
- Nonce-based Content-Security-Policy (no `'unsafe-inline'` scripts), `HttpOnly` session cookies, browser-bound OAuth CSRF state cookies, and hardened read-only root filesystem container (`USER 10001:10001`, `cap_drop: ALL`, `no-new-privileges`).

### Fixed
- Resolved `pydantic_core.SchemaSerializer` crash on Raspberry Pi Docker containers, Safari infinite Chart.js resize bug, and cash/securities valuation percentages.
