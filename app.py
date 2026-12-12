import asyncio
import base64
from contextlib import asynccontextmanager
import hashlib
import html
import json
import logging
import os
from pathlib import Path
import re
import secrets
import time
from urllib.parse import quote, urlencode, urlparse

from dotenv import load_dotenv
import httpx
from starlette.applications import Starlette
from starlette.exceptions import HTTPException
from starlette.middleware import Middleware
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route
from starlette.types import ASGIApp, Message, Receive, Scope, Send

load_dotenv()

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger("etf_dashboard")

BASE_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = BASE_DIR / "templates"
VERSION_FILE = BASE_DIR / "VERSION"


def load_app_version(version_file: Path = VERSION_FILE) -> str:
    """Reads the semantic release version from VERSION, falling back to 0.0.0-dev."""
    if version_file.is_file():
        return version_file.read_text(encoding="utf-8").strip() or "0.0.0-dev"
    return "0.0.0-dev"


__version__ = load_app_version()

# Configuration
CLIENT_ID = (os.getenv("PARQET_CLIENT_ID") or "").strip()
CONFIGURED_REDIRECT_URI = (os.getenv("REDIRECT_URI") or "").strip()
TRUST_PROXY_HEADERS = (os.getenv("TRUST_PROXY_HEADERS") or "false").strip().lower() in (
    "1",
    "true",
    "yes",
)
TOKEN_STORAGE_PATH = Path(
    os.getenv("TOKEN_STORAGE_PATH", str(BASE_DIR / "data" / "tokens.json"))
)

# Parqet Connect Endpoints
AUTH_URL = "https://connect.parqet.com/oauth2/authorize"
TOKEN_URL = "https://connect.parqet.com/oauth2/token"  # nosec B105
API_BASE_URL = "https://connect.parqet.com"

# Cookie & Session Security Constants
SESSION_COOKIE_NAME = "parqet_session"  # nosec B105
OAUTH_STATE_COOKIE_NAME = "parqet_oauth_state"  # nosec B105
SESSION_MAX_AGE_SECONDS = 30 * 24 * 3600  # 30 days
STATE_TTL_SECONDS = 900  # 15 minutes
MAX_PENDING_STATES = 64

UUID_PATTERN = re.compile(
    r"^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-"
    r"[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|"
    r"00000000-0000-0000-0000-000000000000|"
    r"ffffffff-ffff-ffff-ffff-ffffffffffff)$"
)
SAFE_ID_PATTERN = re.compile(r"^[A-Za-z0-9_\-]{1,64}$")
SAFE_HOST_PATTERN = re.compile(
    r"^([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*"
    r"|\[[0-9a-fA-F:]+\])(:[0-9]{1,5})?$"
)
INTERVAL_MAP = {
    "today": "1d",
    "7d": "1w",
    "1m": "1m",
    "1y": "1y",
    "ytd": "ytd",
    "max": "max",
}

def validate_client_id_config(client_id: str) -> None:
    """Logs clear startup diagnostics if PARQET_CLIENT_ID is missing or malformed."""
    if not client_id:
        logger.error(
            "PARQET_CLIENT_ID fehlt in der .env-Datei oder ist leer. "
            "Die Anwendung benötigt diese ID für den Parqet OAuth-Login."
        )
    elif not UUID_PATTERN.match(client_id):
        logger.warning(
            "PARQET_CLIENT_ID entspricht keinem Standard-UUID-Format. "
            "Bitte überprüfen Sie Ihre .env-Datei."
        )


validate_client_id_config(CLIENT_ID)

# Auth & OAuth PKCE State
pending_oauth_states: dict[str, dict[str, str | float]] = {}
auth_tokens: dict[str, str | float | None] = {
    "access_token": None,
    "refresh_token": None,
    "expires_at": 0.0,
    "session_token_hash": None,
}
token_refresh_lock = asyncio.Lock()


def hash_secret(token: str) -> str:
    """Computes a SHA-256 hex digest of a secret token for safe at-rest comparison."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def is_secure_request(request: Request) -> bool:
    """Returns True if the request arrived over HTTPS (directly or via trusted proxy)."""
    if TRUST_PROXY_HEADERS:
        proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
        if proto:
            return proto == "https"
    return (request.url.scheme or "").lower() == "https"


def validate_resource_id(value: str, label: str = "ID") -> str:
    """Validates path parameter IDs against injection or malformed input."""
    if not value or not SAFE_ID_PATTERN.match(value):
        raise HTTPException(status_code=400, detail=f"Ungültige {label}.")
    return quote(value, safe="")


class SecurityHeadersMiddleware:
    """Pure ASGI middleware adding strict security headers and per-request CSP nonces."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        nonce = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
        scope.setdefault("state", {})["csp_nonce"] = nonce
        path: str = scope.get("path", "")

        scheme = scope.get("scheme", "http")
        if TRUST_PROXY_HEADERS:
            for header_key, header_val in scope.get("headers", []):
                if header_key == b"x-forwarded-proto":
                    forwarded = header_val.decode("latin1").split(",")[0].strip().lower()
                    if forwarded in ("http", "https"):
                        scheme = forwarded
                    break

        csp = (
            "default-src 'self'; "
            f"script-src 'self' 'nonce-{nonce}' https://cdn.tailwindcss.com https://cdn.jsdelivr.net; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' https://developer.parqet.com data:; "
            "connect-src 'self'; "
            "font-src 'self'; "
            "object-src 'none'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "form-action 'self'"
        )

        async def send_with_security_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                raw_headers: list[tuple[bytes, bytes]] = list(message.get("headers", []))
                existing = {k.lower() for k, _ in raw_headers}

                security_headers = [
                    (b"content-security-policy", csp.encode("latin1")),
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"DENY"),
                    (b"referrer-policy", b"no-referrer"),
                    (b"cross-origin-opener-policy", b"same-origin"),
                    (b"cross-origin-resource-policy", b"same-origin"),
                    (
                        b"permissions-policy",
                        b"accelerometer=(), camera=(), geolocation=(), gyroscope=(), "
                        b"magnetometer=(), microphone=(), payment=(), usb=()",
                    ),
                ]
                if scheme == "https":
                    security_headers.append(
                        (
                            b"strict-transport-security",
                            b"max-age=63072000; includeSubDomains",
                        )
                    )
                if path != "/health" and b"cache-control" not in existing:
                    security_headers.append(
                        (b"cache-control", b"no-store, max-age=0")
                    )

                for h_name, h_val in security_headers:
                    if h_name not in existing:
                        raw_headers.append((h_name, h_val))
                message["headers"] = raw_headers

            await send(message)

        await self.app(scope, receive, send_with_security_headers)


def load_persisted_tokens() -> None:
    """Loads OAuth tokens and session hash from disk if available."""
    if not TOKEN_STORAGE_PATH.is_file():
        return
    try:
        data = json.loads(TOKEN_STORAGE_PATH.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            auth_tokens["access_token"] = data.get("access_token")
            auth_tokens["refresh_token"] = data.get("refresh_token")
            auth_tokens["expires_at"] = float(data.get("expires_at") or 0.0)
            auth_tokens["session_token_hash"] = data.get("session_token_hash")
            if auth_tokens["access_token"] or auth_tokens["refresh_token"]:
                logger.info("Gespeicherte OAuth-Sitzung geladen.")
    except Exception as exc:
        logger.warning("Konnte gespeicherte Tokens nicht lesen: %s", exc)


def persist_tokens() -> None:
    """Atomically persists OAuth tokens to disk with owner-only permissions (0600)."""
    try:
        TOKEN_STORAGE_PATH.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(TOKEN_STORAGE_PATH.parent, 0o700)
        except OSError as chmod_exc:
            logger.debug("chmod auf Token-Verzeichnis nicht möglich: %s", chmod_exc)
        payload = json.dumps(auth_tokens)
        tmp_path = TOKEN_STORAGE_PATH.with_suffix(".tmp")
        fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
        tmp_path.replace(TOKEN_STORAGE_PATH)
    except OSError as exc:
        logger.warning("Token-Persistierung übersprungen: %s", exc)


def clear_tokens() -> None:
    """Clears in-memory and persisted OAuth tokens and session hash."""
    auth_tokens["access_token"] = None
    auth_tokens["refresh_token"] = None
    auth_tokens["expires_at"] = 0.0
    auth_tokens["session_token_hash"] = None
    try:
        if TOKEN_STORAGE_PATH.exists():
            TOKEN_STORAGE_PATH.unlink()
    except OSError as exc:
        logger.debug("Konnte Token-Datei nicht löschen: %s", exc)


def require_authenticated_session(request: Request) -> None:
    """Ensures the caller presents a valid HttpOnly session cookie matching the active login."""
    expected_hash = auth_tokens.get("session_token_hash")
    cookie_token = request.cookies.get(SESSION_COOKIE_NAME)
    if (
        not isinstance(expected_hash, str)
        or not expected_hash
        or not cookie_token
        or not secrets.compare_digest(hash_secret(cookie_token), expected_hash)
    ):
        raise HTTPException(
            status_code=401,
            detail="Nicht authentifiziert. Bitte /login besuchen.",
        )


def generate_pkce_pair() -> tuple[str, str]:
    """Generates an RFC 7636 compliant S256 PKCE (code_verifier, code_challenge) pair."""
    code_verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    code_challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return code_verifier, code_challenge


def resolve_redirect_uri(request: Request) -> str:
    """
    Determines and validates the OAuth redirect URI.
    Uses REDIRECT_URI from environment if explicitly configured; otherwise derives
    it safely from the validated incoming request host.
    """
    if CONFIGURED_REDIRECT_URI:
        return CONFIGURED_REDIRECT_URI

    scheme = request.url.scheme or "http"
    host = request.headers.get("host") or request.url.netloc or "localhost:4444"

    if TRUST_PROXY_HEADERS:
        forwarded_proto = (
            request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
        )
        forwarded_host = (
            request.headers.get("x-forwarded-host", "").split(",")[0].strip()
        )
        if forwarded_proto:
            scheme = forwarded_proto
        if forwarded_host:
            host = forwarded_host

    if scheme not in ("http", "https") or not SAFE_HOST_PATTERN.match(host):
        raise HTTPException(status_code=400, detail="Ungültiger Host-Header.")

    return f"{scheme}://{host}/callback"


def get_csp_nonce(request: Request) -> str:
    state = getattr(request, "state", None)
    nonce = getattr(state, "csp_nonce", None) if state is not None else None
    if not nonce and hasattr(request, "scope"):
        nonce = (request.scope.get("state") or {}).get("csp_nonce")
    return nonce or ""


def render_template(filename: str, replacements: dict[str, str] | None = None) -> str:
    """Loads an HTML file from templates/ and performs safe placeholder substitution."""
    content = (TEMPLATES_DIR / filename).read_text(encoding="utf-8")
    if replacements:
        for key, value in replacements.items():
            content = content.replace(key, value)
    return content


def render_error_page(
    title: str, message: str, hint: str = "", status_code: int = 400
) -> HTMLResponse:
    """Renders a clean dark-mode error card for browser-facing errors."""
    safe_title = html.escape(title)
    safe_message = html.escape(message)
    hint_block = (
        f'<div style="margin-top:1rem;padding:0.85rem 1rem;background:rgba(255,255,255,0.05);'
        f'border-radius:0.75rem;font-size:0.85rem;color:#d1d5db;word-break:break-all;">'
        f"{html.escape(hint)}</div>"
        if hint
        else ""
    )
    page = f"""<!DOCTYPE html>
<html lang="de">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{safe_title}</title>
    <style>
        body {{
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
            background-color: #0b0f17;
            color: #f3f4f6;
            display: flex;
            justify-content: center;
            align-items: center;
            min-height: 100vh;
            margin: 0;
            padding: 1.5rem;
            box-sizing: border-box;
        }}
        .card {{
            background: #1c263d;
            padding: 2.5rem;
            border-radius: 1.25rem;
            max-width: 480px;
            width: 100%;
            text-align: center;
            border: 1px solid rgba(239, 68, 68, 0.3);
            box-shadow: 0 10px 30px rgba(0, 0, 0, 0.45);
        }}
        h2 {{ margin-top: 0; color: #f87171; font-size: 1.4rem; }}
        p {{ color: #9ca3af; line-height: 1.55; font-size: 0.95rem; }}
        a.btn {{
            display: inline-block;
            margin-top: 1.5rem;
            padding: 0.75rem 1.5rem;
            background: #009991;
            color: #fff;
            text-decoration: none;
            border-radius: 999px;
            font-weight: 600;
            font-size: 0.95rem;
        }}
        a.btn:hover {{ filter: brightness(1.1); }}
    </style>
</head>
<body>
    <div class="card">
        <h2>{safe_title}</h2>
        <p>{safe_message}</p>
        {hint_block}
        <a href="/login" class="btn">Zurück zum Login</a>
    </div>
</body>
</html>"""
    return HTMLResponse(page, status_code=status_code)


@asynccontextmanager
async def lifespan(app: Starlette):
    load_persisted_tokens()
    timeout = httpx.Timeout(25.0, connect=10.0)
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
        app.state.http_client = client
        yield


def get_http_client(request: Request) -> httpx.AsyncClient:
    client = getattr(request.app.state, "http_client", None)
    if client is None:
        client = httpx.AsyncClient(
            timeout=httpx.Timeout(25.0, connect=10.0), follow_redirects=False
        )
        request.app.state.http_client = client
    return client


async def get_valid_token(client: httpx.AsyncClient) -> str:
    """Returns a valid OAuth access token, refreshing it safely under an async lock if expired."""
    access_token = auth_tokens.get("access_token")
    expires_at = float(auth_tokens.get("expires_at") or 0.0)

    if isinstance(access_token, str) and access_token and time.time() < expires_at - 60:
        return access_token

    async with token_refresh_lock:
        access_token = auth_tokens.get("access_token")
        expires_at = float(auth_tokens.get("expires_at") or 0.0)
        if isinstance(access_token, str) and access_token and time.time() < expires_at - 60:
            return access_token

        refresh_token = auth_tokens.get("refresh_token")
        if not isinstance(refresh_token, str) or not refresh_token or not CLIENT_ID:
            raise HTTPException(
                status_code=401,
                detail="Nicht authentifiziert. Bitte /login besuchen.",
            )

        payload = {
            "grant_type": "refresh_token",
            "client_id": CLIENT_ID,
            "refresh_token": refresh_token,
        }
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/x-www-form-urlencoded",
        }
        try:
            response = await client.post(TOKEN_URL, data=payload, headers=headers)
        except httpx.HTTPError as exc:
            logger.error("Netzwerkfehler beim Token-Refresh: %s", exc)
            raise HTTPException(
                status_code=502,
                detail="Parqet-Authentifizierungsserver derzeit nicht erreichbar.",
            ) from exc

        if response.status_code != 200:
            clear_tokens()
            raise HTTPException(
                status_code=401,
                detail="Sitzung abgelaufen. Bitte erneut unter /login anmelden.",
            )

        data = response.json()
        new_access = data.get("access_token")
        if not new_access:
            clear_tokens()
            raise HTTPException(
                status_code=401,
                detail="Ungültige Token-Antwort von Parqet. Bitte erneut anmelden.",
            )

        auth_tokens["access_token"] = new_access
        if data.get("refresh_token"):
            auth_tokens["refresh_token"] = data["refresh_token"]
        auth_tokens["expires_at"] = time.time() + float(data.get("expires_in", 3600))
        persist_tokens()
        return new_access


def cleanup_expired_states() -> None:
    now = time.time()
    expired = [
        key
        for key, info in pending_oauth_states.items()
        if now - float(info.get("created_at", 0.0)) > STATE_TTL_SECONDS
    ]
    for key in expired:
        pending_oauth_states.pop(key, None)

    # Prevent unbounded memory growth from repeated /login hits
    while len(pending_oauth_states) >= MAX_PENDING_STATES:
        oldest_key = min(
            pending_oauth_states,
            key=lambda k: float(pending_oauth_states[k].get("created_at", 0.0)),
        )
        pending_oauth_states.pop(oldest_key, None)


async def health_check(request: Request) -> JSONResponse:
    return JSONResponse({"status": "ok", "version": __version__})


async def login(request: Request) -> HTMLResponse:
    """Generates PKCE parameters and displays the official Parqet Connect login page."""
    if not CLIENT_ID:
        return render_error_page(
            "Konfigurationsfehler",
            "Die Umgebungsvariable PARQET_CLIENT_ID fehlt oder ist leer.",
            "Bitte PARQET_CLIENT_ID in Ihrer .env-Datei setzen und den Container neu starten.",
            status_code=500,
        )

    cleanup_expired_states()
    code_verifier, code_challenge = generate_pkce_pair()
    state_token = secrets.token_urlsafe(24)
    browser_binding = secrets.token_urlsafe(24)
    redirect_uri = resolve_redirect_uri(request)

    pending_oauth_states[state_token] = {
        "code_verifier": code_verifier,
        "redirect_uri": redirect_uri,
        "browser_binding_hash": hash_secret(browser_binding),
        "created_at": time.time(),
    }

    query_string = urlencode(
        {
            "response_type": "code",
            "client_id": CLIENT_ID,
            "redirect_uri": redirect_uri,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "state": state_token,
            "scope": "portfolio:read",
        }
    )
    auth_url = f"{AUTH_URL}?{query_string}"

    page = render_template(
        "login.html",
        {
            "{{AUTH_URL}}": html.escape(auth_url, quote=True),
            "{{REDIRECT_URI}}": html.escape(redirect_uri),
        },
    )
    response = HTMLResponse(page)
    response.set_cookie(
        key=OAUTH_STATE_COOKIE_NAME,
        value=browser_binding,
        max_age=STATE_TTL_SECONDS,
        httponly=True,
        samesite="lax",
        secure=is_secure_request(request),
        path="/callback",
    )
    return response


async def callback(request: Request) -> Response:
    """Exchanges the OAuth authorization code for tokens and issues an HttpOnly session cookie."""
    cleanup_expired_states()

    oauth_error = request.query_params.get("error")
    if oauth_error:
        error_desc = request.query_params.get("error_description") or oauth_error
        expected_uri = resolve_redirect_uri(request)
        return render_error_page(
            "Parqet Authentifizierung fehlgeschlagen",
            f"Parqet hat die Anmeldung abgelehnt: {error_desc}",
            f"Hinweis: Stellen Sie sicher, dass '{expected_uri}' in der Parqet Developer Console als Redirect URI hinterlegt ist.",
        )

    code = request.query_params.get("code")
    state = request.query_params.get("state")

    if not code or not state:
        return render_error_page(
            "Ungültiger OAuth-Callback",
            "Autorisierungscode oder State-Parameter fehlt in der Anfrage.",
        )

    state_entry = pending_oauth_states.pop(state, None)
    if not state_entry:
        return render_error_page(
            "Sitzung ungültig oder abgelaufen",
            "Der OAuth-State konnte nicht verifiziert werden (möglicherweise wurde der Server neu gestartet oder der Login-Link war älter als 15 Minuten).",
        )

    # Verify browser cookie binding to prevent OAuth Login CSRF
    binding_cookie = request.cookies.get(OAUTH_STATE_COOKIE_NAME)
    expected_binding_hash = str(state_entry.get("browser_binding_hash") or "")
    if (
        not binding_cookie
        or not expected_binding_hash
        or not secrets.compare_digest(hash_secret(binding_cookie), expected_binding_hash)
    ):
        return render_error_page(
            "Sicherheitsprüfung fehlgeschlagen",
            "Die OAuth-Anmeldung wurde in einem anderen Browser gestartet oder Cookies sind deaktiviert. Bitte starten Sie den Login erneut.",
        )

    code_verifier = str(state_entry["code_verifier"])
    redirect_uri = str(state_entry["redirect_uri"])

    payload = {
        "grant_type": "authorization_code",
        "client_id": CLIENT_ID,
        "code": code,
        "redirect_uri": redirect_uri,
        "code_verifier": code_verifier,
    }
    headers = {
        "Accept": "application/json",
        "Content-Type": "application/x-www-form-urlencoded",
    }

    client = get_http_client(request)
    try:
        token_resp = await client.post(TOKEN_URL, data=payload, headers=headers)
    except httpx.HTTPError as exc:
        logger.error("Netzwerkfehler beim Token-Tausch: %s", exc)
        return render_error_page(
            "Verbindungsfehler",
            "Konnte den Parqet-Token-Endpunkt nicht erreichen.",
            status_code=502,
        )

    if token_resp.status_code != 200:
        logger.warning("Token-Tausch fehlgeschlagen mit Status %s", token_resp.status_code)
        return render_error_page(
            "Token-Tausch fehlgeschlagen",
            f"Parqet hat den Token-Tausch abgelehnt (HTTP {token_resp.status_code}).",
            f"Verwendete Redirect URI: {redirect_uri}",
        )

    data = token_resp.json()
    access_token = data.get("access_token")
    if not access_token:
        return render_error_page(
            "Token-Tausch fehlgeschlagen",
            "Antwort von Parqet enthielt keinen gültigen Access-Token.",
        )

    session_token = secrets.token_urlsafe(32)
    auth_tokens["access_token"] = access_token
    auth_tokens["refresh_token"] = data.get("refresh_token")
    auth_tokens["expires_at"] = time.time() + float(data.get("expires_in", 3600))
    auth_tokens["session_token_hash"] = hash_secret(session_token)
    persist_tokens()

    secure_flag = is_secure_request(request)
    redirect = RedirectResponse(url="/", status_code=303)
    redirect.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=session_token,
        max_age=SESSION_MAX_AGE_SECONDS,
        httponly=True,
        samesite="lax",
        secure=secure_flag,
        path="/",
    )
    redirect.delete_cookie(key=OAUTH_STATE_COOKIE_NAME, path="/callback")
    return redirect


def verify_same_origin(request: Request) -> None:
    """Blocks cross-origin state-changing POST requests (CSRF protection)."""
    origin = request.headers.get("origin")
    if origin:
        parsed_origin = urlparse(origin)
        expected_host = (
            request.headers.get("x-forwarded-host", "").split(",")[0].strip()
            if TRUST_PROXY_HEADERS
            else ""
        ) or request.headers.get("host") or request.url.netloc
        if parsed_origin.netloc != expected_host:
            raise HTTPException(status_code=403, detail="Cross-Origin-Anfrage abgelehnt.")


async def logout(request: Request) -> Response:
    """Clears stored OAuth tokens via CSRF-protected POST and redirects to login."""
    verify_same_origin(request)
    require_authenticated_session(request)
    clear_tokens()

    response = RedirectResponse(url="/login", status_code=303)
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
    return response


async def get_portfolios(request: Request) -> JSONResponse:
    require_authenticated_session(request)
    client = get_http_client(request)
    token = await get_valid_token(client)

    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    try:
        resp = await client.get(f"{API_BASE_URL}/portfolios", headers=headers)
    except httpx.HTTPError as exc:
        logger.error("Parqet API Fehler (/portfolios): %s", exc)
        raise HTTPException(
            status_code=502, detail="Parqet API derzeit nicht erreichbar."
        ) from exc

    if resp.status_code == 401:
        clear_tokens()
        raise HTTPException(status_code=401, detail="Nicht authentifiziert.")
    if resp.status_code != 200:
        raise HTTPException(
            status_code=502,
            detail=f"Parqet API Fehler (HTTP {resp.status_code}).",
        )

    return JSONResponse(resp.json())


async def fetch_ytd_interest(
    client: httpx.AsyncClient,
    token: str,
    safe_portfolio_id: str,
    ytd_start_date: str,
) -> float:
    """Fetches YTD activities (with cursor pagination) to sum interest payments."""
    get_headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    cursor: str | None = None
    interest_total = 0.0

    for _ in range(20):
        query = {"limit": "500"}
        if cursor:
            query["cursor"] = cursor
        url = f"{API_BASE_URL}/portfolios/{safe_portfolio_id}/activities?{urlencode(query)}"
        resp = await client.get(url, headers=get_headers)
        if resp.status_code != 200:
            break

        data = resp.json()
        activities = data.get("activities", [])
        if not activities:
            break

        reached_older_entries = False
        for act in activities:
            act_dt = act.get("datetime") or ""
            if not act_dt:
                continue
            if act_dt >= ytd_start_date:
                if act.get("type") == "interest":
                    interest_total += float(act.get("amount") or 0.0)
            else:
                reached_older_entries = True

        cursor = data.get("cursor")
        if not cursor or reached_older_entries:
            break

    return interest_total


def extract_asset_name(holding: dict) -> str:
    asset = holding.get("asset")
    asset_name = asset.get("name") if isinstance(asset, dict) else None
    return (
        asset_name
        or holding.get("nickname")
        or holding.get("name")
        or holding.get("title")
        or ""
    )


def extract_holding_value(holding: dict) -> float:
    pos = holding.get("position") if isinstance(holding.get("position"), dict) else {}
    quote_obj = holding.get("quote") if isinstance(holding.get("quote"), dict) else {}
    val = (
        pos.get("currentValue")
        or holding.get("currentValue")
        or holding.get("value")
        or holding.get("marketValue")
        or pos.get("value")
    )
    if val is None:
        shares = float(pos.get("shares") or holding.get("shares") or 0.0)
        price = float(
            pos.get("currentPrice")
            or quote_obj.get("price")
            or holding.get("price")
            or 0.0
        )
        val = shares * price
    return float(val or 0.0)


async def get_portfolio_details(request: Request) -> JSONResponse:
    require_authenticated_session(request)
    raw_portfolio_id = request.path_params["portfolio_id"]
    safe_portfolio_id = validate_resource_id(raw_portfolio_id, "Portfolio-ID")

    client = get_http_client(request)
    token = await get_valid_token(client)

    perf_url = f"{API_BASE_URL}/performance"
    post_headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
        "Content-Type": "application/json",
    }
    max_payload = {
        "portfolioIds": [raw_portfolio_id],
        "interval": {"type": "relative", "value": "max"},
        "currency": "EUR",
        "filter": {},
    }
    ytd_payload = {
        "portfolioIds": [raw_portfolio_id],
        "interval": {"type": "relative", "value": "ytd"},
        "currency": "EUR",
        "filter": {},
    }

    try:
        max_resp, ytd_resp = await asyncio.gather(
            client.post(perf_url, json=max_payload, headers=post_headers),
            client.post(perf_url, json=ytd_payload, headers=post_headers),
        )
    except httpx.HTTPError as exc:
        logger.error("Parqet API Fehler (/performance): %s", exc)
        raise HTTPException(
            status_code=502, detail="Parqet API derzeit nicht erreichbar."
        ) from exc

    if max_resp.status_code == 401 or ytd_resp.status_code == 401:
        clear_tokens()
        raise HTTPException(status_code=401, detail="Nicht authentifiziert.")

    perf_data = max_resp.json() if max_resp.status_code == 200 else {}
    ytd_perf_data = ytd_resp.json() if ytd_resp.status_code == 200 else {}
    ytd_kpis = ytd_perf_data.get("performance") or {}

    ytd_start_date = (
        (ytd_perf_data.get("interval") or {}).get("start")
        or f"{time.gmtime().tm_year}-01-01"
    )
    ytd_interest_gain_gross = await fetch_ytd_interest(
        client, token, safe_portfolio_id, ytd_start_date
    )

    ytd_dividends_gain_gross = float(
        ((ytd_kpis.get("dividends") or {}).get("inInterval") or {}).get("gainGross") or 0.0
    )
    ytd_unrealized_gain_gross = float(
        ((ytd_kpis.get("unrealizedGains") or {}).get("inInterval") or {}).get("gainGross")
        or 0.0
    )
    ytd_realized_gain_gross = float(
        ((ytd_kpis.get("realizedGains") or {}).get("inInterval") or {}).get("gainGross")
        or 0.0
    )

    ytd_gross_profit = (
        ytd_unrealized_gain_gross
        + ytd_realized_gain_gross
        + ytd_dividends_gain_gross
        + ytd_interest_gain_gross
    )

    ytd_total_fees = float(
        ((ytd_kpis.get("fees") or {}).get("inInterval") or {}).get("fees") or 0.0
    )
    ytd_total_taxes = float(
        ((ytd_kpis.get("taxes") or {}).get("inInterval") or {}).get("taxes") or 0.0
    )
    ytd_net_profit = ytd_gross_profit - ytd_total_fees - ytd_total_taxes

    holdings_list = perf_data.get("holdings") or []
    if not holdings_list:
        holdings_url = f"{API_BASE_URL}/portfolios/{safe_portfolio_id}/holdings"
        holdings_resp = await client.get(
            holdings_url,
            headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
        )
        if holdings_resp.status_code == 200:
            h_data = holdings_resp.json()
            if isinstance(h_data, dict):
                holdings_list = h_data.get("items") or h_data.get("holdings") or []
            elif isinstance(h_data, list):
                holdings_list = h_data

    for h in holdings_list:
        pos = h.get("position")
        name_lower = extract_asset_name(h).strip().lower()
        asset_type = (h.get("asset") or {}).get("type") if isinstance(h.get("asset"), dict) else None
        if isinstance(pos, dict) and name_lower != "verrechnungskonto" and asset_type != "cash":
            current_value = float(pos.get("currentValue") or 0.0)
            purchase_value = float(pos.get("purchaseValue") or 0.0)
            h["unrealized_gain"] = current_value - purchase_value
        else:
            h["unrealized_gain"] = 0.0

    unrealized_total = sum(float(h.get("unrealized_gain") or 0.0) for h in holdings_list)

    unrealized_details = sorted(
        [
            {
                "name": extract_asset_name(h) or "Unbekanntes Asset",
                "gain": float(h.get("unrealized_gain") or 0.0),
            }
            for h in holdings_list
            if (
                h.get("unrealized_gain") is not None
                and h.get("asset")
                and extract_asset_name(h).strip().lower()
                not in ("", "asset", "verrechnungskonto")
            )
        ],
        key=lambda item: abs(item["gain"]),
        reverse=True,
    )[:6]

    dividends_details_ytd = (ytd_kpis.get("dividends") or {}).get("inInterval") or {}

    cash_value = 0.0
    securities_value = 0.0
    for h in holdings_list:
        raw_name = extract_asset_name(h).strip().lower()
        if raw_name == "asset":
            continue
        value = extract_holding_value(h)
        asset_obj = h.get("asset") if isinstance(h.get("asset"), dict) else {}
        if raw_name == "verrechnungskonto" or asset_obj.get("type") == "cash":
            cash_value += value
        else:
            securities_value += value

    valuation_val = 0.0
    raw_val = perf_data.get("valuation")
    if isinstance(raw_val, (int, float)):
        valuation_val = float(raw_val)
    elif isinstance(raw_val, dict):
        valuation_val = float(
            raw_val.get("atIntervalEnd")
            or raw_val.get("current")
            or raw_val.get("value")
            or 0.0
        )

    if not valuation_val:
        valuation_val = cash_value + securities_value

    return JSONResponse(
        {
            "valuation": valuation_val,
            "cash_value": cash_value,
            "securities_value": securities_value,
            "unrealizedGains": {
                "total": unrealized_total,
                "details": unrealized_details,
            },
            "dividends_ytd": dividends_details_ytd,
            "ytd_performance": {
                "kpis": ytd_kpis,
                "gross_profit": ytd_gross_profit,
                "dividends_gainGross": ytd_dividends_gain_gross,
                "interest_gainGross": ytd_interest_gain_gross,
                "total_fees": ytd_total_fees,
                "total_taxes": ytd_total_taxes,
                "net_profit": ytd_net_profit,
            },
            "performance_raw": perf_data,
            "holdings": holdings_list,
        }
    )


async def get_holding_activities(request: Request) -> JSONResponse:
    """Fetches all paginated activities for a specific holding in a portfolio."""
    require_authenticated_session(request)
    safe_portfolio_id = validate_resource_id(
        request.path_params["portfolio_id"], "Portfolio-ID"
    )
    raw_holding_id = request.path_params["holding_id"]
    validate_resource_id(raw_holding_id, "Holding-ID")

    client = get_http_client(request)
    token = await get_valid_token(client)

    activities: list[dict] = []
    cursor: str | None = None
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}

    for _ in range(50):
        params = {"holdingId": raw_holding_id, "limit": "500"}
        if cursor:
            params["cursor"] = cursor
        url = f"{API_BASE_URL}/portfolios/{safe_portfolio_id}/activities?{urlencode(params)}"

        try:
            resp = await client.get(url, headers=headers)
        except httpx.HTTPError as exc:
            logger.error("Parqet API Fehler (/activities): %s", exc)
            raise HTTPException(
                status_code=502, detail="Parqet API derzeit nicht erreichbar."
            ) from exc

        if resp.status_code == 401:
            clear_tokens()
            raise HTTPException(status_code=401, detail="Nicht authentifiziert.")
        if resp.status_code != 200:
            raise HTTPException(
                status_code=502,
                detail=f"Parqet API Fehler beim Abrufen der Aktivitäten (HTTP {resp.status_code}).",
            )

        data = resp.json()
        activities.extend(data.get("activities") or [])
        cursor = data.get("cursor")
        if not cursor:
            break

    return JSONResponse({"activities": activities})


async def get_portfolio_performance(request: Request) -> JSONResponse:
    """Fetches the historical performance series for a portfolio and interval."""
    require_authenticated_session(request)
    raw_portfolio_id = request.path_params["portfolio_id"]
    validate_resource_id(raw_portfolio_id, "Portfolio-ID")

    interval = request.query_params.get("interval", "max")
    if interval not in INTERVAL_MAP:
        raise HTTPException(status_code=400, detail="Ungültiges Zeitintervall.")
    api_interval = INTERVAL_MAP[interval]

    client = get_http_client(request)
    token = await get_valid_token(client)

    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
        "Content-Type": "application/json",
    }
    payload = {
        "portfolioIds": [raw_portfolio_id],
        "interval": {"type": "relative", "value": api_interval},
    }

    try:
        resp = await client.post(
            f"{API_BASE_URL}/performance", json=payload, headers=headers
        )
    except httpx.HTTPError as exc:
        logger.error("Parqet API Fehler (/performance series): %s", exc)
        raise HTTPException(
            status_code=502, detail="Parqet API derzeit nicht erreichbar."
        ) from exc

    if resp.status_code == 401:
        clear_tokens()
        raise HTTPException(status_code=401, detail="Nicht authentifiziert.")
    if resp.status_code != 200:
        raise HTTPException(
            status_code=502,
            detail=f"Parqet API Fehler (HTTP {resp.status_code}).",
        )

    return JSONResponse(resp.json())


async def read_root(request: Request) -> HTMLResponse:
    """Serves the main Parqet Portfolio Dashboard frontend with a per-request CSP nonce."""
    nonce = get_csp_nonce(request)
    return HTMLResponse(
        render_template("index.html", {"{{CSP_NONCE}}": html.escape(nonce, quote=True)})
    )


async def http_exception_handler(request: Request, exc: HTTPException) -> Response:
    exc_headers = getattr(exc, "headers", None)
    if request.url.path.startswith("/api/"):
        return JSONResponse(
            {"detail": exc.detail},
            status_code=exc.status_code,
            headers=exc_headers,
        )
    resp = render_error_page(
        f"Fehler {exc.status_code}", str(exc.detail), status_code=exc.status_code
    )
    if exc_headers:
        resp.headers.update(exc_headers)
    return resp


routes = [
    Route("/", endpoint=read_root, methods=["GET"]),
    Route("/health", endpoint=health_check, methods=["GET"]),
    Route("/login", endpoint=login, methods=["GET"]),
    Route("/callback", endpoint=callback, methods=["GET"]),
    Route("/logout", endpoint=logout, methods=["POST"]),
    Route("/api/portfolios", endpoint=get_portfolios, methods=["GET"]),
    Route(
        "/api/portfolio/{portfolio_id}",
        endpoint=get_portfolio_details,
        methods=["GET"],
    ),
    Route(
        "/api/portfolio/{portfolio_id}/holding/{holding_id}/activities",
        endpoint=get_holding_activities,
        methods=["GET"],
    ),
    Route(
        "/api/portfolio/{portfolio_id}/performance",
        endpoint=get_portfolio_performance,
        methods=["GET"],
    ),
]

middleware = [
    Middleware(SecurityHeadersMiddleware),
]

exception_handlers = {
    HTTPException: http_exception_handler,
}

app = Starlette(
    debug=False,
    routes=routes,
    middleware=middleware,
    lifespan=lifespan,
    exception_handlers=exception_handlers,
)
