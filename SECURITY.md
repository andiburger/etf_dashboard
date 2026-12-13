# Security Policy

## Supported Versions

Security updates are applied to the latest release on the `main` branch and published via GitHub Releases & GitHub Container Registry (`ghcr.io/andiburger/etf_dashboard:latest`).

| Version | Supported |
| ------- | --------- |
| `1.1.x` / `latest` | ✅ |
| `< 1.1.0` | ❌ |

## Security Architecture & Hardening Controls

- **Multi-User Authentication & First-User Admin Lock:** Passwords are hashed with `PBKDF2-HMAC-SHA256` (600,000 iterations, 128-bit salt, constant-time verification) and protected by brute-force rate limiting. The first registered account becomes Admin and automatically disables open sign-ups.
- **WebAuthn Passkeys / Touch ID (`ES256` & `RS256`):** Supports phishing-resistant FIDO2/WebAuthn Passkeys with strict origin, RP-ID hash, user-presence flag, curve-point validation, and signature-counter clone checks.
- **Optional OIDC Single Sign-On:** Enforces `https://` discovery/token/JWKS endpoints, OAuth 2.0 PKCE (`S256`), browser-bound `HttpOnly` state cookies, cryptographic `nonce` verification, `RS256`/`ES256` JWKS signature verification, and explicit per-user opt-in (`oidc_enabled`) with subject (`sub`) binding.
- **Authenticated Encryption at Rest:** Per-user Parqet Client IDs, Parqet OAuth access/refresh tokens, and OIDC client secrets are encrypted at rest in SQLite (`0600`) using Encrypt-then-MAC (`HMAC-SHA256` stream + constant-time `HMAC-SHA256` authentication tag) keyed by `APP_SECRET_KEY` or `/app/data/.master.key` (`0600`).
- **Strict Content-Security-Policy (CSP Nonces):** Every HTML response generates a unique cryptographic CSP nonce (`script-src 'self' 'nonce-...'`), eliminating `'unsafe-inline'` script execution and inline HTML event handlers.
- **Container & Supply-Chain Hardening:** Pure-Python pinned dependencies (`--only-binary=:all:`), non-login UID `10001`, root-owned immutable source files, `read_only: true` root filesystem, `cap_drop: [ALL]`, `no-new-privileges:true`, Bandit SAST, `pip-audit`, >99% PyUnit coverage gate, and SLSA build provenance + SBOM attestations.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities. Instead, use GitHub's [Private Vulnerability Reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability) feature on this repository.
