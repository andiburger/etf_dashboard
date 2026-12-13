# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
