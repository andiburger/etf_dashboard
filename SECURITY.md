# Security Policy

## Supported Versions

Security updates are applied to the latest release on the `main` branch and published via GitHub Releases & GitHub Container Registry (`ghcr.io/andiburger/etf_dashboard:latest`).

| Version | Supported |
| ------- | --------- |
| `latest` / latest `v*.*.*` tag | ✅ |
| Older tags | ❌ |

## Security Architecture & Hardening Controls

- **OAuth 2.0 PKCE (S256) & Browser-Bound State:** Authentication uses Parqet's official OAuth 2.0 PKCE flow (`portfolio:read` read-only scope) with single-use server-side `state` tokens bound to an `HttpOnly`, `SameSite=Lax` browser cookie to prevent both classic OAuth CSRF and Login CSRF.
- **Session Isolation (`HttpOnly` Cookie):** Authenticated sessions require a 256-bit cryptographically random `parqet_session` `HttpOnly` cookie; only its SHA-256 hash is stored on disk (`0600` permissions), preventing other devices on a local network from accessing `/api/*` endpoints.
- **Strict Content-Security-Policy (CSP Nonces):** Every HTML response generates a unique cryptographic CSP nonce (`script-src 'self' 'nonce-...'`), eliminating `'unsafe-inline'` script execution and mitigating XSS.
- **HTTP Hardening Headers:** Responses enforce `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, `Permissions-Policy`, `Cache-Control: no-store`, and `Strict-Transport-Security` over HTTPS.
- **Host & Proxy Header Validation:** `X-Forwarded-Host` and `X-Forwarded-Proto` are ignored unless `TRUST_PROXY_HEADERS=true` is explicitly configured behind a trusted reverse proxy.
- **Container Hardening:** Runs as non-login UID `10001` with root-owned immutable source files, `read_only: true` root filesystem, `cap_drop: [ALL]`, `no-new-privileges:true`, and a `noexec,nosuid,nodev` `/tmp` tmpfs.
- **Supply Chain & CI Security:** Exact pinned pure-Python dependencies (`--only-binary=:all:`), weekly Dependabot updates (`pip`, `docker`, `github-actions`), Bandit SAST + `pip-audit` vulnerability scanning on every push/PR, and SLSA build provenance + SBOM attestations on published GHCR images.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities. Instead, use GitHub's [Private Vulnerability Reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability) feature on this repository so the issue can be triaged and patched responsibly before disclosure.
