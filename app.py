import asyncio
import base64
from collections import deque
from contextlib import asynccontextmanager
from contextvars import ContextVar
import hashlib
import html
import itertools
import json
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import re
import secrets
import sys
import time
from typing import Any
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

from auth_crypto import (
    b64url_encode,
    load_or_create_master_key,
    parse_and_verify_registration,
    verify_authentication_assertion,
    verify_oidc_id_token,
)
from db import Database

load_dotenv()

REQUEST_ID_VAR: ContextVar[str] = ContextVar("request_id", default="-")
CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")
REQUEST_ID_PATTERN = re.compile(r"^[A-Za-z0-9_\-]{4,64}$")
SESSION_REF_PATTERN = re.compile(r"^[0-9a-f]{16}$")
AUDIT_LOG_BUFFER: deque[dict[str, Any]] = deque(maxlen=250)
PARQET_CACHE_TTL_SECONDS = 60
PARQET_CACHE_MAX_ENTRIES = 128


def sanitize_log_value(value: Any, max_len: int = 128) -> str:
    """Strips control characters (CRLF log-injection defense) and bounds length."""
    if value is None:
        return "-"
    cleaned = CONTROL_CHARS_RE.sub(" ", str(value)).strip()
    if not cleaned:
        return "-"
    if len(cleaned) > max_len:
        return f"{cleaned[:max_len]}..."
    return cleaned


def _parse_positive_int(raw: str | None, default: int) -> int:
    if raw and raw.strip().isdigit() and int(raw.strip()) > 0:
        return int(raw.strip())
    return default


class RequestContextFilter(logging.Filter):
    """Injects the active request correlation ID into every emitted LogRecord."""

    def filter(self, record: logging.LogRecord) -> bool:
        record.request_id = REQUEST_ID_VAR.get("-")
        return True


class JsonLogFormatter(logging.Formatter):
    """Formats log records as single-line UTC JSON objects for structured log collectors."""

    converter = time.gmtime

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": self.formatTime(record, "%Y-%m-%dT%H:%M:%SZ"),
            "level": record.levelname,
            "logger": record.name,
            "request_id": getattr(record, "request_id", "-"),
            "message": record.getMessage(),
        }
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False)


class MemoryAuditLogHandler(logging.Handler):
    """Retains recent INFO+ application & security audit events in a bounded ring buffer."""

    def emit(self, record: logging.LogRecord) -> None:
        AUDIT_LOG_BUFFER.append(
            {
                "timestamp": time.strftime(
                    "%Y-%m-%dT%H:%M:%SZ", time.gmtime(record.created)
                ),
                "level": record.levelname,
                "logger": record.name,
                "request_id": getattr(record, "request_id", "-"),
                "message": record.getMessage(),
            }
        )


def configure_logging(
    level_name: str | None = None,
    log_format: str | None = None,
    log_file: str | None = None,
    max_bytes: int | None = None,
    backup_count: int | None = None,
) -> logging.Logger:
    """Configures stdout and optional rotating file logging for `etf_dashboard`."""
    raw_level = (
        level_name if level_name is not None else os.getenv("LOG_LEVEL", "INFO")
    ).strip().upper() or "INFO"
    resolved_level = getattr(logging, raw_level, None)
    invalid_level: str | None = None
    if not isinstance(resolved_level, int):
        invalid_level = raw_level
        resolved_level = logging.INFO

    raw_format = (
        log_format if log_format is not None else os.getenv("LOG_FORMAT", "text")
    ).strip().lower()
    formatter: logging.Formatter = (
        JsonLogFormatter()
        if raw_format == "json"
        else logging.Formatter(
            "%(asctime)s [%(levelname)s] [req=%(request_id)s] %(name)s: %(message)s"
        )
    )

    target_logger = logging.getLogger("etf_dashboard")
    target_logger.setLevel(resolved_level)
    target_logger.propagate = False

    for existing_handler in list(target_logger.handlers):
        target_logger.removeHandler(existing_handler)
        existing_handler.close()

    ctx_filter = RequestContextFilter()
    stream_handler = logging.StreamHandler(sys.stdout)
    stream_handler.addFilter(ctx_filter)
    stream_handler.setFormatter(formatter)
    target_logger.addHandler(stream_handler)

    mem_handler = MemoryAuditLogHandler(level=logging.INFO)
    mem_handler.addFilter(ctx_filter)
    target_logger.addHandler(mem_handler)

    resolved_file = (
        log_file if log_file is not None else os.getenv("LOG_FILE", "")
    ).strip()
    if resolved_file:
        file_path = Path(resolved_file)
        file_path.parent.mkdir(parents=True, exist_ok=True)
        resolved_max_bytes = (
            max_bytes
            if max_bytes is not None
            else _parse_positive_int(os.getenv("LOG_MAX_BYTES"), 5 * 1024 * 1024)
        )
        resolved_backups = (
            backup_count
            if backup_count is not None
            else _parse_positive_int(os.getenv("LOG_BACKUP_COUNT"), 3)
        )
        file_handler = RotatingFileHandler(
            str(file_path),
            maxBytes=resolved_max_bytes,
            backupCount=resolved_backups,
            encoding="utf-8",
        )
        file_handler.addFilter(ctx_filter)
        file_handler.setFormatter(formatter)
        target_logger.addHandler(file_handler)
        os.chmod(file_path, 0o600)

    if invalid_level:
        target_logger.warning(
            "Ungültiges LOG_LEVEL '%s' – verwende Standard INFO.",
            sanitize_log_value(invalid_level, 32),
        )
    return target_logger


logger = configure_logging()

BASE_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = BASE_DIR / "templates"
STATIC_DIR = BASE_DIR / "static"
VERSION_FILE = BASE_DIR / "VERSION"
SUPPORTED_LANGUAGES = ("de", "en", "fr", "es", "it")


def load_app_version(version_file: Path = VERSION_FILE) -> str:
    """Reads the semantic release version from VERSION, falling back to 0.0.0-dev."""
    if version_file.is_file():
        return version_file.read_text(encoding="utf-8").strip() or "0.0.0-dev"
    return "0.0.0-dev"


__version__ = load_app_version()

# Environment Configuration (Optional Fallbacks & Storage Paths)
DEFAULT_PARQET_CLIENT_ID = (os.getenv("PARQET_CLIENT_ID") or "").strip()
CONFIGURED_REDIRECT_URI = (os.getenv("REDIRECT_URI") or "").strip()
TRUST_PROXY_HEADERS = (os.getenv("TRUST_PROXY_HEADERS") or "false").strip().lower() in (
    "1",
    "true",
    "yes",
)
DATA_DIR = Path(os.getenv("DATA_DIR", str(BASE_DIR / "data")))
DB_PATH = Path(os.getenv("DB_PATH", str(DATA_DIR / "dashboard.db")))
MASTER_KEY_PATH = Path(os.getenv("MASTER_KEY_PATH", str(DATA_DIR / ".master.key")))
APP_SECRET_KEY = os.getenv("APP_SECRET_KEY") or ""

# Parqet Connect Endpoints
AUTH_URL = "https://connect.parqet.com/oauth2/authorize"
TOKEN_URL = "https://connect.parqet.com/oauth2/token"  # nosec B105
API_BASE_URL = "https://connect.parqet.com"

# Cookie & Session Security Constants
SESSION_COOKIE_NAME = "parqet_session"  # nosec B105
OAUTH_STATE_COOKIE_NAME = "parqet_oauth_state"  # nosec B105
OIDC_STATE_COOKIE_NAME = "parqet_oidc_state"  # nosec B105
SESSION_MAX_AGE_SECONDS = 30 * 24 * 3600  # 30 days
STATE_TTL_SECONDS = 900  # 15 minutes
WEBAUTHN_TTL_SECONDS = 300  # 5 minutes
MAX_PENDING_STATES = 64
LOGIN_RATE_WINDOW_SECONDS = 300
LOGIN_RATE_MAX_FAILURES = 10

UUID_PATTERN = re.compile(
    r"^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-"
    r"[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|"
    r"00000000-0000-0000-0000-000000000000|"
    r"ffffffff-ffff-ffff-ffff-ffffffffffff)$"
)
USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_.\-]{3,32}$")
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
    """Logs diagnostics if an optional fallback PARQET_CLIENT_ID in .env is malformed."""
    if client_id and not UUID_PATTERN.match(client_id):
        logger.warning(
            "Optionale PARQET_CLIENT_ID in .env entspricht keinem Standard-UUID-Format."
        )


validate_client_id_config(DEFAULT_PARQET_CLIENT_ID)

# Initialize Database & Master Key
master_key = load_or_create_master_key(MASTER_KEY_PATH, APP_SECRET_KEY)
database = Database(DB_PATH, master_key)

# Ephemeral In-Memory Challenge / State / Response Caches
pending_oauth_states: dict[str, dict[str, Any]] = {}
pending_oidc_states: dict[str, dict[str, Any]] = {}
pending_webauthn_challenges: dict[str, dict[str, Any]] = {}
failed_login_attempts: dict[str, list[float]] = {}
parqet_response_cache: dict[tuple[int, int, str], dict[str, Any]] = {}
_CLIENT_CACHE_SEQ = itertools.count(1)
token_refresh_lock = asyncio.Lock()


def _client_cache_tag(client: Any) -> int:
    tag = getattr(client, "_etf_cache_uid", None)
    if not isinstance(tag, int):
        tag = next(_CLIENT_CACHE_SEQ)
        setattr(client, "_etf_cache_uid", tag)
    return tag


def invalidate_user_parqet_cache(user_id: int) -> None:
    """Clears cached Parqet upstream responses for a single user."""
    stale_keys = [k for k in parqet_response_cache if k[0] == user_id]
    for key in stale_keys:
        parqet_response_cache.pop(key, None)


def _parqet_cache_get(
    user_id: int, client: Any, key: str, refresh: bool = False
) -> tuple[Any, float] | None:
    now = time.time()
    expired = [
        k
        for k, v in parqet_response_cache.items()
        if now - float(v.get("fetched_at", 0.0)) > PARQET_CACHE_TTL_SECONDS
    ]
    for k in expired:
        parqet_response_cache.pop(k, None)

    full_key = (user_id, _client_cache_tag(client), key)
    if refresh:
        parqet_response_cache.pop(full_key, None)
        return None
    hit = parqet_response_cache.get(full_key)
    if not hit:
        return None
    return hit["data"], float(hit["fetched_at"])


def _parqet_cache_set(user_id: int, client: Any, key: str, data: Any) -> float:
    now = time.time()
    while len(parqet_response_cache) >= PARQET_CACHE_MAX_ENTRIES:
        oldest_key = min(
            parqet_response_cache,
            key=lambda k: float(parqet_response_cache[k].get("fetched_at", 0.0)),
        )
        parqet_response_cache.pop(oldest_key, None)
    parqet_response_cache[(user_id, _client_cache_tag(client), key)] = {
        "data": data,
        "fetched_at": now,
    }
    return now


def _wants_refresh(request: Request) -> bool:
    return request.query_params.get("refresh", "").strip().lower() in (
        "1",
        "true",
        "yes",
    )


def _json_with_cache_headers(
    data: Any, fetched_at: float, cached: bool
) -> JSONResponse:
    return JSONResponse(
        data,
        headers={
            "X-Fetched-At": str(int(fetched_at)),
            "X-Cache-Hit": "true" if cached else "false",
        },
    )


def hash_secret(token: str) -> str:
    """Computes a SHA-256 hex digest of a secret token for safe at-rest comparison."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def resolve_client_ip_from_scope(scope: Scope) -> str:
    """Extracts and sanitizes the caller's IP address from an ASGI scope."""
    if TRUST_PROXY_HEADERS:
        for header_key, header_val in scope.get("headers", []):
            if header_key == b"x-forwarded-for":
                forwarded_ip = header_val.decode("latin1").split(",")[0].strip()
                if forwarded_ip:
                    return sanitize_log_value(forwarded_ip, 64)
                break
    client = scope.get("client")
    if client and client[0]:
        return sanitize_log_value(client[0], 64)
    return "unknown"


def resolve_client_ip(request: Request) -> str:
    """Returns the sanitized client IP address for a Starlette Request."""
    return resolve_client_ip_from_scope(request.scope)


def resolve_request_origin(request: Request) -> tuple[str, str, str]:
    """
    Validates and returns `(scheme, host_with_port, rp_id_hostname)` for the incoming request.
    """
    scheme = (request.url.scheme or "http").lower()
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
        logger.warning(
            "Ungültiger Host/Scheme abgelehnt: scheme=%s host=%s ip=%s",
            sanitize_log_value(scheme, 16),
            sanitize_log_value(host, 96),
            resolve_client_ip(request),
        )
        raise HTTPException(status_code=400, detail="Ungültiger Host-Header.")

    parsed = urlparse(f"{scheme}://{host}")
    rp_id = (parsed.hostname or "localhost").lower()
    return scheme, host, rp_id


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


def validate_https_url(url: str, label: str) -> str:
    """Ensures external OIDC endpoints use HTTPS with a valid hostname."""
    cleaned = url.strip()
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        raise HTTPException(
            status_code=400,
            detail=f"{label} muss eine gültige https:// URL sein.",
        )
    return cleaned.rstrip("/")


class SecurityHeadersMiddleware:
    """Pure ASGI middleware adding strict security headers, CSP nonces, X-Request-ID, and sanitized access logging."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        start_ns = time.perf_counter_ns()
        nonce = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
        method = sanitize_log_value(scope.get("method", "GET"), 16)
        path: str = scope.get("path", "")
        safe_path = sanitize_log_value(path, 160)
        client_ip = resolve_client_ip_from_scope(scope)

        request_id = ""
        scheme = scope.get("scheme", "http")
        for header_key, header_val in scope.get("headers", []):
            if TRUST_PROXY_HEADERS and header_key == b"x-forwarded-proto":
                forwarded = header_val.decode("latin1").split(",")[0].strip().lower()
                if forwarded in ("http", "https"):
                    scheme = forwarded
            elif TRUST_PROXY_HEADERS and header_key == b"x-request-id":
                candidate = header_val.decode("latin1").strip()
                if REQUEST_ID_PATTERN.match(candidate):
                    request_id = candidate

        if not request_id:
            request_id = secrets.token_hex(6)

        state_dict = scope.setdefault("state", {})
        state_dict["csp_nonce"] = nonce
        state_dict["request_id"] = request_id
        req_token = REQUEST_ID_VAR.set(request_id)
        status_code = 500

        csp = (
            "default-src 'self'; "
            f"script-src 'self' 'nonce-{nonce}' https://cdn.jsdelivr.net; "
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
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = int(message.get("status", 200))
                raw_headers: list[tuple[bytes, bytes]] = list(message.get("headers", []))
                existing = {k.lower() for k, _ in raw_headers}

                security_headers = [
                    (b"x-request-id", request_id.encode("ascii")),
                    (b"content-security-policy", csp.encode("latin1")),
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"DENY"),
                    (b"referrer-policy", b"no-referrer"),
                    (b"cross-origin-opener-policy", b"same-origin"),
                    (b"cross-origin-resource-policy", b"same-origin"),
                    (
                        b"permissions-policy",
                        b"accelerometer=(), camera=(), geolocation=(), gyroscope=(), "
                        b"magnetometer=(), microphone=(), payment=(), usb=(), "
                        b"publickey-credentials-get=(self), publickey-credentials-create=(self)",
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

        try:
            await self.app(scope, receive, send_with_security_headers)
        except Exception:
            logger.exception(
                "Unbehandelter Serverfehler bei %s %s (ip=%s)",
                method,
                safe_path,
                client_ip,
            )
            raise
        finally:
            duration_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            if path == "/health" and status_code < 400:
                log_fn = logger.debug
            elif status_code >= 500:
                log_fn = logger.error
            elif status_code >= 400:
                log_fn = logger.warning
            else:
                log_fn = logger.info
            log_fn(
                "HTTP %s %s -> %d (%.1f ms, ip=%s)",
                method,
                safe_path,
                status_code,
                duration_ms,
                client_ip,
            )
            REQUEST_ID_VAR.reset(req_token)


def _prune_bounded_map(store: dict[str, dict[str, Any]], ttl: int) -> None:
    now = time.time()
    expired = [
        k for k, v in store.items() if now - float(v.get("created_at", 0.0)) > ttl
    ]
    for k in expired:
        store.pop(k, None)
    while len(store) >= MAX_PENDING_STATES:
        oldest = min(store, key=lambda k: float(store[k].get("created_at", 0.0)))
        store.pop(oldest, None)


def _check_login_rate_limit(key: str) -> None:
    now = time.time()
    recent = [
        ts
        for ts in failed_login_attempts.get(key, [])
        if now - ts < LOGIN_RATE_WINDOW_SECONDS
    ]
    if recent:
        failed_login_attempts[key] = recent
    else:
        failed_login_attempts.pop(key, None)
    if len(recent) >= LOGIN_RATE_MAX_FAILURES:
        logger.warning(
            "Anmelde-Rate-Limit ausgelöst für '%s' (%d Fehlversuche).",
            sanitize_log_value(key, 64),
            len(recent),
        )
        raise HTTPException(
            status_code=429,
            detail="Zu viele fehlgeschlagene Anmeldeversuche. Bitte warten Sie einige Minuten.",
        )


def _record_login_failure(key: str) -> None:
    now = time.time()
    recent = [
        ts
        for ts in failed_login_attempts.get(key, [])
        if now - ts < LOGIN_RATE_WINDOW_SECONDS
    ]
    recent.append(now)
    failed_login_attempts[key] = recent


def get_optional_user(request: Request) -> dict[str, Any] | None:
    cookie_token = request.cookies.get(SESSION_COOKIE_NAME)
    if not cookie_token:
        return None
    return database.get_user_by_session_hash(hash_secret(cookie_token))


def require_authenticated_user(request: Request) -> dict[str, Any]:
    """Returns the authenticated user for the current session cookie or raises 401."""
    user = get_optional_user(request)
    if not user:
        raise HTTPException(
            status_code=401,
            detail="Nicht authentifiziert. Bitte /login besuchen.",
        )
    return user


def require_admin_user(request: Request) -> dict[str, Any]:
    """Returns the authenticated Admin user or raises 403."""
    user = require_authenticated_user(request)
    if not user.get("is_admin"):
        logger.warning(
            "Unberechtigter Admin-Zugriffsversuch durch '%s' (id=%s, ip=%s).",
            sanitize_log_value(user["username"]),
            user["id"],
            resolve_client_ip(request),
        )
        raise HTTPException(
            status_code=403,
            detail="Administratorrechte erforderlich.",
        )
    return user


def issue_user_session(request: Request, response: Response, user_id: int) -> None:
    """Creates a hashed session in SQLite and attaches the HttpOnly session cookie."""
    raw_token = secrets.token_urlsafe(32)
    ua_raw = sanitize_log_value(request.headers.get("user-agent") or "", 160)
    database.create_session(
        user_id,
        hash_secret(raw_token),
        SESSION_MAX_AGE_SECONDS,
        ip_address=resolve_client_ip(request),
        user_agent="" if ua_raw == "-" else ua_raw,
    )
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_token,
        max_age=SESSION_MAX_AGE_SECONDS,
        httponly=True,
        samesite="lax",
        secure=is_secure_request(request),
        path="/",
    )


def verify_same_origin(request: Request) -> None:
    """Blocks cross-origin state-changing requests (CSRF protection)."""
    origin = request.headers.get("origin")
    if origin:
        parsed_origin = urlparse(origin)
        expected_host = (
            request.headers.get("x-forwarded-host", "").split(",")[0].strip()
            if TRUST_PROXY_HEADERS
            else ""
        ) or request.headers.get("host") or request.url.netloc
        if parsed_origin.netloc != expected_host:
            logger.warning(
                "CSRF-Schutz: Cross-Origin-Anfrage blockiert (origin=%s, host=%s, ip=%s).",
                sanitize_log_value(origin, 128),
                sanitize_log_value(expected_host, 128),
                resolve_client_ip(request),
            )
            raise HTTPException(status_code=403, detail="Cross-Origin-Anfrage abgelehnt.")


async def read_json_body(request: Request) -> dict[str, Any]:
    try:
        body = await request.json()
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Ungültiger JSON-Request.") from exc
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="JSON-Objekt erwartet.")
    return body


def generate_pkce_pair() -> tuple[str, str]:
    """Generates an RFC 7636 compliant S256 PKCE (code_verifier, code_challenge) pair."""
    code_verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return code_verifier, b64url_encode(digest)


def resolve_parqet_client_id(user: dict[str, Any]) -> str:
    return (user.get("parqet_client_id") or "").strip() or DEFAULT_PARQET_CLIENT_ID


def resolve_parqet_redirect_uri(request: Request, user: dict[str, Any]) -> str:
    user_uri = (user.get("parqet_redirect_uri") or "").strip()
    if user_uri:
        return user_uri
    if CONFIGURED_REDIRECT_URI:
        return CONFIGURED_REDIRECT_URI
    scheme, host, _ = resolve_request_origin(request)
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
    title: str,
    message: str,
    hint: str = "",
    status_code: int = 400,
    back_href: str = "/",
    back_label: str = "Zurück zum Dashboard",
) -> HTMLResponse:
    """Renders a clean dark-mode error card for browser-facing errors."""
    safe_title = html.escape(title)
    safe_message = html.escape(message)
    safe_href = html.escape(back_href, quote=True)
    safe_label = html.escape(back_label)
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
        <a href="{safe_href}" class="btn">{safe_label}</a>
    </div>
</body>
</html>"""
    return HTMLResponse(page, status_code=status_code)


@asynccontextmanager
async def lifespan(app: Starlette):
    logger.info(
        "Starte Parqet Portfolio Dashboard v%s (db=%s, trust_proxy=%s)",
        __version__,
        DB_PATH,
        TRUST_PROXY_HEADERS,
    )
    database.init_db()
    timeout = httpx.Timeout(25.0, connect=10.0)
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
        app.state.http_client = client
        yield
    logger.info("Parqet Portfolio Dashboard v%s beendet.", __version__)


def get_http_client(request: Request) -> httpx.AsyncClient:
    client = getattr(request.app.state, "http_client", None)
    if client is None:
        client = httpx.AsyncClient(
            timeout=httpx.Timeout(25.0, connect=10.0), follow_redirects=False
        )
        request.app.state.http_client = client
    return client


# --- Health & Frontend Pages ---


async def health_check(request: Request) -> JSONResponse:
    return JSONResponse({"status": "ok", "version": __version__})


async def serve_i18n_js(request: Request) -> Response:
    """Serves the shared multi-language dictionary and localization runtime."""
    content = (STATIC_DIR / "i18n.js").read_text(encoding="utf-8")
    return Response(content, media_type="application/javascript; charset=utf-8")


async def login_page(request: Request) -> Response:
    """Serves the multi-method login / initial setup page (Passkey, Password, OIDC)."""
    if get_optional_user(request):
        return RedirectResponse(url="/", status_code=303)
    nonce = get_csp_nonce(request)
    return HTMLResponse(
        render_template("login.html", {"{{CSP_NONCE}}": html.escape(nonce, quote=True)})
    )


async def read_root(request: Request) -> Response:
    """Serves the main Parqet Portfolio Dashboard frontend to authenticated users."""
    if not get_optional_user(request):
        return RedirectResponse(url="/login", status_code=303)
    nonce = get_csp_nonce(request)
    return HTMLResponse(
        render_template("index.html", {"{{CSP_NONCE}}": html.escape(nonce, quote=True)})
    )


# --- Local Account Authentication & Registration ---


async def public_auth_config(request: Request) -> JSONResponse:
    sys_cfg = database.get_system_settings()
    user_count = database.count_users()
    oidc_ready = bool(
        sys_cfg["oidc_enabled"]
        and sys_cfg["oidc_issuer_url"]
        and sys_cfg["oidc_client_id"]
    )
    return JSONResponse(
        {
            "needs_setup": user_count == 0,
            "allow_registration": user_count == 0 or sys_cfg["allow_registration"],
            "oidc_enabled": oidc_ready,
            "oidc_provider_name": sys_cfg["oidc_provider_name"],
        }
    )


def _validate_username_and_password(username: str, password: str) -> None:
    if not USERNAME_PATTERN.match(username):
        raise HTTPException(
            status_code=400,
            detail="Benutzername muss 3–32 Zeichen lang sein (Buchstaben, Zahlen, ., _, -).",
        )
    if len(password) < 8 or len(password) > 256:
        raise HTTPException(
            status_code=400,
            detail="Passwort muss mindestens 8 Zeichen lang sein.",
        )


async def register_account(request: Request) -> JSONResponse:
    verify_same_origin(request)
    data = await read_json_body(request)
    username = str(data.get("username") or "").strip()
    password = str(data.get("password") or "")
    email = str(data.get("email") or "").strip()
    raw_lang = str(data.get("language") or "").strip().lower()
    lang_val = raw_lang if raw_lang in SUPPORTED_LANGUAGES else ""

    _validate_username_and_password(username, password)

    try:
        user = database.create_user(
            username,
            password,
            email=email,
            language=lang_val,
            require_open_registration=True,
        )
    except PermissionError as exc:
        logger.warning(
            "Registrierung abgelehnt für '%s' (ip=%s): %s",
            sanitize_log_value(username),
            resolve_client_ip(request),
            exc,
        )
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        logger.warning(
            "Registrierungskonflikt für '%s' (ip=%s): %s",
            sanitize_log_value(username),
            resolve_client_ip(request),
            exc,
        )
        raise HTTPException(status_code=409, detail=str(exc)) from exc

    logger.info(
        "Benutzerkonto registriert: '%s' (id=%s, admin=%s, ip=%s)",
        sanitize_log_value(user["username"]),
        user["id"],
        user["is_admin"],
        resolve_client_ip(request),
    )
    resp = JSONResponse(
        {
            "status": "ok",
            "user": {
                "id": user["id"],
                "username": user["username"],
                "is_admin": user["is_admin"],
            },
        },
        status_code=201,
    )
    issue_user_session(request, resp, user["id"])
    return resp


async def password_login(request: Request) -> JSONResponse:
    verify_same_origin(request)
    data = await read_json_body(request)
    username = str(data.get("username") or "").strip()
    password = str(data.get("password") or "")

    rate_key = f"pw:{username.lower()}"
    _check_login_rate_limit(rate_key)

    if not username or not password:
        raise HTTPException(
            status_code=400, detail="Benutzername und Passwort erforderlich."
        )

    user = database.authenticate_password(username, password)
    if not user:
        _record_login_failure(rate_key)
        logger.warning(
            "Fehlgeschlagene Passwort-Anmeldung für '%s' (ip=%s).",
            sanitize_log_value(username),
            resolve_client_ip(request),
        )
        raise HTTPException(
            status_code=401, detail="Ungültiger Benutzername oder falsches Passwort."
        )

    failed_login_attempts.pop(rate_key, None)
    logger.info(
        "Passwort-Anmeldung erfolgreich: '%s' (id=%s, ip=%s).",
        sanitize_log_value(user["username"]),
        user["id"],
        resolve_client_ip(request),
    )
    resp = JSONResponse(
        {
            "status": "ok",
            "user": {
                "id": user["id"],
                "username": user["username"],
                "is_admin": user["is_admin"],
            },
        }
    )
    issue_user_session(request, resp, user["id"])
    return resp


async def logout(request: Request) -> Response:
    """Revokes the caller's session via CSRF-protected POST and redirects to /login."""
    verify_same_origin(request)
    cookie_token = request.cookies.get(SESSION_COOKIE_NAME)
    if cookie_token:
        database.delete_session(hash_secret(cookie_token))
        logger.info("Benutzer-Sitzung abgemeldet (ip=%s).", resolve_client_ip(request))

    response = RedirectResponse(url="/login", status_code=303)
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
    return response


# --- WebAuthn Passkeys / Touch ID ---


async def passkey_register_options(request: Request) -> JSONResponse:
    verify_same_origin(request)
    user = require_authenticated_user(request)
    scheme, host, rp_id = resolve_request_origin(request)
    origin = f"{scheme}://{host}"

    _prune_bounded_map(pending_webauthn_challenges, WEBAUTHN_TTL_SECONDS)
    challenge = b64url_encode(secrets.token_bytes(32))
    challenge_id = secrets.token_urlsafe(24)

    pending_webauthn_challenges[challenge_id] = {
        "purpose": "register",
        "user_id": user["id"],
        "challenge": challenge,
        "origin": origin,
        "rp_id": rp_id,
        "created_at": time.time(),
    }

    existing = database.list_user_passkeys(user["id"])
    user_handle = b64url_encode(str(user["id"]).encode("utf-8"))

    return JSONResponse(
        {
            "challenge_id": challenge_id,
            "publicKey": {
                "rp": {"name": "Parqet Portfolio Dashboard", "id": rp_id},
                "user": {
                    "id": user_handle,
                    "name": user["username"],
                    "displayName": user["username"],
                },
                "challenge": challenge,
                "pubKeyCredParams": [
                    {"type": "public-key", "alg": -7},  # ES256 (Touch ID / Face ID)
                    {"type": "public-key", "alg": -257},  # RS256
                ],
                "timeout": 60000,
                "attestation": "none",
                "authenticatorSelection": {
                    "residentKey": "preferred",
                    "userVerification": "preferred",
                },
                "excludeCredentials": [
                    {"type": "public-key", "id": pk["credential_id"]}
                    for pk in existing
                ],
            },
        }
    )


async def passkey_register_verify(request: Request) -> JSONResponse:
    verify_same_origin(request)
    user = require_authenticated_user(request)
    data = await read_json_body(request)

    _prune_bounded_map(pending_webauthn_challenges, WEBAUTHN_TTL_SECONDS)
    challenge_id = str(data.get("challenge_id") or "")
    entry = pending_webauthn_challenges.pop(challenge_id, None)
    if not entry or entry.get("purpose") != "register" or entry.get("user_id") != user["id"]:
        raise HTTPException(
            status_code=400, detail="Passkey-Registrierungssitzung abgelaufen oder ungültig."
        )

    credential = data.get("credential")
    if not isinstance(credential, dict) or not isinstance(credential.get("response"), dict):
        raise HTTPException(status_code=400, detail="Ungültige WebAuthn-Antwort.")

    resp_obj = credential["response"]
    try:
        verified = parse_and_verify_registration(
            attestation_object_b64=str(resp_obj.get("attestationObject") or ""),
            client_data_json_b64=str(resp_obj.get("clientDataJSON") or ""),
            expected_challenge=str(entry["challenge"]),
            expected_origin=str(entry["origin"]),
            expected_rp_id=str(entry["rp_id"]),
        )
    except (ValueError, KeyError) as exc:
        logger.warning(
            "Passkey-Registrierung fehlgeschlagen für '%s' (id=%s): %s",
            sanitize_log_value(user["username"]),
            user["id"],
            exc,
        )
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if database.get_passkey_by_credential_id(verified["credential_id"]):
        raise HTTPException(
            status_code=409, detail="Dieser Passkey ist bereits registriert."
        )

    pk_name = str(data.get("name") or "Passkey / Touch ID").strip()[:64]
    saved = database.add_passkey(
        user_id=user["id"],
        credential_id=verified["credential_id"],
        name=pk_name,
        public_key=verified["public_key"],
        sign_count=verified["sign_count"],
    )
    logger.info(
        "Passkey registriert für '%s' (id=%s, passkey_id=%s, name='%s').",
        sanitize_log_value(user["username"]),
        user["id"],
        saved["id"],
        sanitize_log_value(pk_name, 64),
    )
    return JSONResponse({"status": "ok", "passkey": saved}, status_code=201)


async def passkey_delete(request: Request) -> JSONResponse:
    verify_same_origin(request)
    user = require_authenticated_user(request)
    raw_id = request.path_params.get("passkey_id", "")
    if not raw_id.isdigit():
        raise HTTPException(status_code=400, detail="Ungültige Passkey-ID.")

    deleted = database.delete_passkey(user["id"], int(raw_id))
    if not deleted:
        raise HTTPException(status_code=404, detail="Passkey nicht gefunden.")
    logger.info(
        "Passkey gelöscht durch '%s' (id=%s, passkey_id=%s).",
        sanitize_log_value(user["username"]),
        user["id"],
        raw_id,
    )
    return JSONResponse({"status": "deleted"})


async def passkey_login_options(request: Request) -> JSONResponse:
    verify_same_origin(request)
    data = await read_json_body(request)
    username = str(data.get("username") or "").strip()

    scheme, host, rp_id = resolve_request_origin(request)
    origin = f"{scheme}://{host}"

    allow_credentials: list[dict[str, str]] = []
    if username:
        target_user = database.get_user_by_username(username)
        if target_user and target_user["passkey_enabled"]:
            allow_credentials = [
                {"type": "public-key", "id": pk["credential_id"]}
                for pk in database.list_user_passkeys(target_user["id"])
            ]

    _prune_bounded_map(pending_webauthn_challenges, WEBAUTHN_TTL_SECONDS)
    challenge = b64url_encode(secrets.token_bytes(32))
    challenge_id = secrets.token_urlsafe(24)

    pending_webauthn_challenges[challenge_id] = {
        "purpose": "login",
        "challenge": challenge,
        "origin": origin,
        "rp_id": rp_id,
        "created_at": time.time(),
    }

    return JSONResponse(
        {
            "challenge_id": challenge_id,
            "publicKey": {
                "challenge": challenge,
                "rpId": rp_id,
                "timeout": 60000,
                "userVerification": "preferred",
                "allowCredentials": allow_credentials,
            },
        }
    )


async def passkey_login_verify(request: Request) -> JSONResponse:
    verify_same_origin(request)
    data = await read_json_body(request)

    _prune_bounded_map(pending_webauthn_challenges, WEBAUTHN_TTL_SECONDS)
    challenge_id = str(data.get("challenge_id") or "")
    entry = pending_webauthn_challenges.pop(challenge_id, None)
    if not entry or entry.get("purpose") != "login":
        raise HTTPException(
            status_code=400, detail="Passkey-Anmeldesitzung abgelaufen oder ungültig."
        )

    credential = data.get("credential")
    if not isinstance(credential, dict) or not isinstance(credential.get("response"), dict):
        raise HTTPException(status_code=400, detail="Ungültige WebAuthn-Antwort.")

    cred_id = str(credential.get("id") or "")
    stored_pk = database.get_passkey_by_credential_id(cred_id)
    if not stored_pk:
        logger.warning(
            "Passkey-Anmeldung mit unbekannter Credential-ID abgelehnt (ip=%s).",
            resolve_client_ip(request),
        )
        raise HTTPException(
            status_code=401, detail="Unbekannter Passkey. Bitte registrieren Sie ihn zuerst."
        )

    user = database.get_user_by_id(stored_pk["user_id"])
    if not user or not user["passkey_enabled"]:
        logger.warning(
            "Passkey-Anmeldung abgelehnt: Passkey deaktiviert für Benutzer-ID %s (ip=%s).",
            stored_pk["user_id"],
            resolve_client_ip(request),
        )
        raise HTTPException(
            status_code=403,
            detail="Passkey-Anmeldung ist für dieses Konto deaktiviert.",
        )

    resp_obj = credential["response"]
    try:
        updated_count = verify_authentication_assertion(
            authenticator_data_b64=str(resp_obj.get("authenticatorData") or ""),
            client_data_json_b64=str(resp_obj.get("clientDataJSON") or ""),
            signature_b64=str(resp_obj.get("signature") or ""),
            expected_challenge=str(entry["challenge"]),
            expected_origin=str(entry["origin"]),
            expected_rp_id=str(entry["rp_id"]),
            public_key_info=stored_pk["public_key"],
            stored_sign_count=stored_pk["sign_count"],
        )
    except (ValueError, KeyError) as exc:
        logger.warning(
            "Passkey-Signaturprüfung fehlgeschlagen für '%s' (id=%s, ip=%s): %s",
            sanitize_log_value(user["username"]),
            user["id"],
            resolve_client_ip(request),
            exc,
        )
        raise HTTPException(status_code=401, detail=str(exc)) from exc

    database.update_passkey_usage(stored_pk["id"], updated_count)
    logger.info(
        "Passkey-Anmeldung erfolgreich: '%s' (id=%s, passkey_id=%s, ip=%s).",
        sanitize_log_value(user["username"]),
        user["id"],
        stored_pk["id"],
        resolve_client_ip(request),
    )
    resp = JSONResponse(
        {
            "status": "ok",
            "user": {
                "id": user["id"],
                "username": user["username"],
                "is_admin": user["is_admin"],
            },
        }
    )
    issue_user_session(request, resp, user["id"])
    return resp


# --- Optional OIDC Single Sign-On ---


async def oidc_login(request: Request) -> Response:
    sys_cfg = database.get_system_settings(include_secret=True)
    if (
        not sys_cfg["oidc_enabled"]
        or not sys_cfg["oidc_issuer_url"]
        or not sys_cfg["oidc_client_id"]
    ):
        return render_error_page(
            "OIDC nicht aktiviert",
            "Single Sign-On (OIDC) ist derzeit in den Einstellungen nicht aktiviert.",
            back_href="/login",
            back_label="Zurück zum Login",
        )

    issuer = validate_https_url(sys_cfg["oidc_issuer_url"], "OIDC Issuer URL")
    client = get_http_client(request)
    try:
        disc_resp = await client.get(
            f"{issuer}/.well-known/openid-configuration",
            headers={"Accept": "application/json"},
        )
    except httpx.HTTPError as exc:
        logger.error("OIDC Discovery fehlgeschlagen: %s", exc)
        return render_error_page(
            "OIDC Verbindungsfehler",
            "Konnte die OpenID-Konfiguration des Identity Providers nicht abrufen.",
            status_code=502,
            back_href="/login",
            back_label="Zurück zum Login",
        )

    if disc_resp.status_code != 200:
        return render_error_page(
            "OIDC Konfigurationsfehler",
            f"Discovery-Endpunkt antwortete mit HTTP {disc_resp.status_code}.",
            status_code=502,
            back_href="/login",
            back_label="Zurück zum Login",
        )

    disc = disc_resp.json()
    auth_endpoint = validate_https_url(
        str(disc.get("authorization_endpoint") or ""), "OIDC Authorization Endpoint"
    )
    token_endpoint = validate_https_url(
        str(disc.get("token_endpoint") or ""), "OIDC Token Endpoint"
    )
    jwks_uri = validate_https_url(str(disc.get("jwks_uri") or ""), "OIDC JWKS URI")
    userinfo_raw = str(disc.get("userinfo_endpoint") or "").strip()
    userinfo_endpoint = (
        validate_https_url(userinfo_raw, "OIDC UserInfo Endpoint")
        if userinfo_raw
        else ""
    )

    scheme, host, _ = resolve_request_origin(request)
    redirect_uri = f"{scheme}://{host}/auth/oidc/callback"

    _prune_bounded_map(pending_oidc_states, STATE_TTL_SECONDS)
    code_verifier, code_challenge = generate_pkce_pair()
    state_token = secrets.token_urlsafe(24)
    oidc_nonce = secrets.token_urlsafe(24)
    browser_binding = secrets.token_urlsafe(24)

    pending_oidc_states[state_token] = {
        "code_verifier": code_verifier,
        "nonce": oidc_nonce,
        "redirect_uri": redirect_uri,
        "issuer": str(disc.get("issuer") or issuer),
        "token_endpoint": token_endpoint,
        "jwks_uri": jwks_uri,
        "userinfo_endpoint": userinfo_endpoint,
        "browser_binding_hash": hash_secret(browser_binding),
        "created_at": time.time(),
    }

    qs = urlencode(
        {
            "response_type": "code",
            "client_id": sys_cfg["oidc_client_id"],
            "redirect_uri": redirect_uri,
            "scope": sys_cfg["oidc_scopes"],
            "state": state_token,
            "nonce": oidc_nonce,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        }
    )
    redirect = RedirectResponse(url=f"{auth_endpoint}?{qs}", status_code=303)
    redirect.set_cookie(
        key=OIDC_STATE_COOKIE_NAME,
        value=browser_binding,
        max_age=STATE_TTL_SECONDS,
        httponly=True,
        samesite="lax",
        secure=is_secure_request(request),
        path="/auth/oidc/callback",
    )
    return redirect


async def oidc_callback(request: Request) -> Response:
    _prune_bounded_map(pending_oidc_states, STATE_TTL_SECONDS)

    err = request.query_params.get("error")
    if err:
        desc = request.query_params.get("error_description") or err
        return render_error_page(
            "OIDC Anmeldung abgelehnt",
            f"Der Identity Provider meldete: {desc}",
            back_href="/login",
            back_label="Zurück zum Login",
        )

    code = request.query_params.get("code")
    state = request.query_params.get("state")
    if not code or not state:
        return render_error_page(
            "Ungültiger OIDC-Callback",
            "Code oder State fehlt.",
            back_href="/login",
            back_label="Zurück zum Login",
        )

    state_entry = pending_oidc_states.pop(state, None)
    if not state_entry:
        return render_error_page(
            "OIDC Sitzung abgelaufen",
            "State konnte nicht verifiziert werden. Bitte starten Sie den Login erneut.",
            back_href="/login",
            back_label="Zurück zum Login",
        )

    binding_cookie = request.cookies.get(OIDC_STATE_COOKIE_NAME)
    expected_hash = str(state_entry.get("browser_binding_hash") or "")
    if (
        not binding_cookie
        or not expected_hash
        or not secrets.compare_digest(hash_secret(binding_cookie), expected_hash)
    ):
        return render_error_page(
            "OIDC Sicherheitsprüfung fehlgeschlagen",
            "Browser-Cookie-Bindung stimmt nicht überein.",
            back_href="/login",
            back_label="Zurück zum Login",
        )

    sys_cfg = database.get_system_settings(include_secret=True)
    payload: dict[str, str] = {
        "grant_type": "authorization_code",
        "client_id": sys_cfg["oidc_client_id"],
        "code": code,
        "redirect_uri": str(state_entry["redirect_uri"]),
        "code_verifier": str(state_entry["code_verifier"]),
    }
    if sys_cfg.get("oidc_client_secret"):
        payload["client_secret"] = sys_cfg["oidc_client_secret"]

    client = get_http_client(request)
    try:
        tok_resp, jwks_resp = await asyncio.gather(
            client.post(
                str(state_entry["token_endpoint"]),
                data=payload,
                headers={
                    "Accept": "application/json",
                    "Content-Type": "application/x-www-form-urlencoded",
                },
            ),
            client.get(
                str(state_entry["jwks_uri"]), headers={"Accept": "application/json"}
            ),
        )
    except httpx.HTTPError as exc:
        logger.error("OIDC Token/JWKS Netzwerkfehler: %s", exc)
        return render_error_page(
            "OIDC Verbindungsfehler",
            "Token-Austausch mit dem Identity Provider fehlgeschlagen.",
            status_code=502,
            back_href="/login",
            back_label="Zurück zum Login",
        )

    if tok_resp.status_code != 200 or jwks_resp.status_code != 200:
        return render_error_page(
            "OIDC Token-Austausch fehlgeschlagen",
            f"Identity Provider antwortete mit HTTP {tok_resp.status_code}.",
            hint=f"Verwendete OIDC Redirect URI: {state_entry['redirect_uri']}",
            back_href="/login",
            back_label="Zurück zum Login",
        )

    tok_data = tok_resp.json()
    id_token = str(tok_data.get("id_token") or "")
    if not id_token:
        return render_error_page(
            "OIDC Fehler",
            "Kein ID-Token vom Identity Provider erhalten (prüfen Sie den 'openid' Scope).",
            back_href="/login",
            back_label="Zurück zum Login",
        )

    try:
        claims = verify_oidc_id_token(
            id_token=id_token,
            jwks=jwks_resp.json(),
            expected_issuer=str(state_entry["issuer"]),
            expected_client_id=sys_cfg["oidc_client_id"],
            expected_nonce=str(state_entry["nonce"]),
        )
    except ValueError as exc:
        logger.warning(
            "OIDC ID-Token-Prüfung fehlgeschlagen (ip=%s): %s",
            resolve_client_ip(request),
            exc,
        )
        return render_error_page(
            "OIDC Token ungültig",
            str(exc),
            back_href="/login",
            back_label="Zurück zum Login",
        )

    email = str(claims.get("email") or "")
    pref_user = str(claims.get("preferred_username") or "")
    if (not email or not pref_user) and state_entry.get("userinfo_endpoint") and tok_data.get("access_token"):
        try:
            ui_resp = await client.get(
                str(state_entry["userinfo_endpoint"]),
                headers={
                    "Authorization": f"Bearer {tok_data['access_token']}",
                    "Accept": "application/json",
                },
            )
            if ui_resp.status_code == 200:
                ui = ui_resp.json()
                email = email or str(ui.get("email") or "")
                pref_user = pref_user or str(ui.get("preferred_username") or "")
        except httpx.HTTPError as exc:
            logger.debug("OIDC UserInfo-Abruf fehlgeschlagen: %s", exc)

    matched_user = database.match_and_bind_oidc_user(
        subject=str(claims["sub"]),
        email=email,
        preferred_username=pref_user,
    )
    if not matched_user:
        logger.warning(
            "OIDC-Anmeldung abgelehnt: kein verknüpftes Konto (email='%s', user='%s', ip=%s).",
            sanitize_log_value(email, 96),
            sanitize_log_value(pref_user, 64),
            resolve_client_ip(request),
        )
        return render_error_page(
            "Kein verknüpftes Konto gefunden",
            "Es wurde kein lokales Benutzerkonto mit aktiviertem OIDC-Login für diese Identität gefunden.",
            hint="Melden Sie sich mit Passwort/Passkey an und aktivieren Sie 'OIDC Single Sign-On' in Ihren Benutzereinstellungen (mit passender E-Mail oder Benutzername).",
            status_code=403,
            back_href="/login",
            back_label="Zurück zum Login",
        )

    logger.info(
        "OIDC-Anmeldung erfolgreich: '%s' (id=%s, ip=%s).",
        sanitize_log_value(matched_user["username"]),
        matched_user["id"],
        resolve_client_ip(request),
    )
    redirect = RedirectResponse(url="/", status_code=303)
    issue_user_session(request, redirect, matched_user["id"])
    redirect.delete_cookie(key=OIDC_STATE_COOKIE_NAME, path="/auth/oidc/callback")
    return redirect


# --- User Settings & Admin Management Endpoints ---


async def get_current_user_settings(request: Request) -> JSONResponse:
    user = require_authenticated_user(request)
    scheme, host, _ = resolve_request_origin(request)
    base_origin = f"{scheme}://{host}"
    sys_cfg = database.get_system_settings()

    raw_cookie = request.cookies.get(SESSION_COOKIE_NAME) or ""
    current_hash = hash_secret(raw_cookie) if raw_cookie else ""
    effective_client_id = resolve_parqet_client_id(user)
    payload: dict[str, Any] = {
        "user": {
            "id": user["id"],
            "username": user["username"],
            "email": user["email"],
            "language": user["language"],
            "is_admin": user["is_admin"],
            "passkey_enabled": user["passkey_enabled"],
            "oidc_enabled": user["oidc_enabled"],
            "oidc_linked": bool(user["oidc_subject"]),
            "parqet_client_id": user["parqet_client_id"],
            "parqet_redirect_uri": user["parqet_redirect_uri"],
            "has_env_parqet_fallback": bool(DEFAULT_PARQET_CLIENT_ID),
            "parqet_configured": bool(effective_client_id),
            "parqet_connected": bool(
                user["parqet_access_token"] or user["parqet_refresh_token"]
            ),
        },
        "passkeys": database.list_user_passkeys(user["id"]),
        "sessions": database.list_user_sessions(user["id"], current_hash),
        "detected_parqet_callback_url": resolve_parqet_redirect_uri(request, user),
        "global_oidc_enabled": sys_cfg["oidc_enabled"],
        "global_oidc_provider_name": sys_cfg["oidc_provider_name"],
    }
    if user["is_admin"]:
        payload["admin_settings"] = sys_cfg
        payload["detected_oidc_callback_url"] = f"{base_origin}/auth/oidc/callback"
        payload["users"] = database.list_users()
    return JSONResponse(payload)


async def update_current_user_settings(request: Request) -> JSONResponse:
    verify_same_origin(request)
    user = require_authenticated_user(request)
    data = await read_json_body(request)

    parqet_cid = data.get("parqet_client_id")
    if parqet_cid is not None:
        parqet_cid = str(parqet_cid).strip()
        if parqet_cid and not UUID_PATTERN.match(parqet_cid):
            raise HTTPException(
                status_code=400,
                detail="Parqet Client ID muss ein gültiges UUID-Format haben.",
            )

    parqet_redir = data.get("parqet_redirect_uri")
    if parqet_redir is not None:
        parqet_redir = str(parqet_redir).strip()
        if parqet_redir:
            parsed = urlparse(parqet_redir)
            if parsed.scheme not in ("http", "https") or not parsed.netloc:
                raise HTTPException(
                    status_code=400,
                    detail="Parqet Redirect URI muss eine gültige http(s):// URL sein.",
                )

    email_val = str(data["email"]).strip() if "email" in data and data["email"] is not None else None
    lang_val: str | None = None
    if "language" in data and data["language"] is not None:
        candidate_lang = str(data["language"]).strip().lower()
        if candidate_lang and candidate_lang not in SUPPORTED_LANGUAGES:
            raise HTTPException(status_code=400, detail="Nicht unterstützte Sprache.")
        lang_val = candidate_lang
    pk_enabled = bool(data["passkey_enabled"]) if "passkey_enabled" in data else None
    oidc_enabled = bool(data["oidc_enabled"]) if "oidc_enabled" in data else None
    unlink_oidc = bool(data.get("unlink_oidc", False))

    updated = database.update_user_preferences(
        user["id"],
        email=email_val,
        language=lang_val,
        passkey_enabled=pk_enabled,
        oidc_enabled=oidc_enabled,
        unlink_oidc=unlink_oidc,
        parqet_client_id=parqet_cid,
        parqet_redirect_uri=parqet_redir,
    )
    if parqet_cid is not None or parqet_redir is not None:
        invalidate_user_parqet_cache(user["id"])
    logger.info(
        "Benutzereinstellungen aktualisiert für '%s' (id=%s).",
        sanitize_log_value(user["username"]),
        user["id"],
    )
    return JSONResponse(
        {
            "status": "ok",
            "parqet_connected": bool(
                updated["parqet_access_token"] or updated["parqet_refresh_token"]
            ),
        }
    )


async def change_user_password(request: Request) -> JSONResponse:
    verify_same_origin(request)
    user = require_authenticated_user(request)
    data = await read_json_body(request)

    current_pw = str(data.get("current_password") or "")
    new_pw = str(data.get("new_password") or "")
    if len(new_pw) < 8 or len(new_pw) > 256:
        raise HTTPException(
            status_code=400,
            detail="Das neue Passwort muss mindestens 8 Zeichen lang sein.",
        )

    try:
        database.update_user_password(user["id"], current_pw, new_pw)
    except PermissionError as exc:
        logger.warning(
            "Passwortänderung fehlgeschlagen für '%s' (id=%s, ip=%s).",
            sanitize_log_value(user["username"]),
            user["id"],
            resolve_client_ip(request),
        )
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    logger.info(
        "Passwort geändert für '%s' (id=%s, ip=%s).",
        sanitize_log_value(user["username"]),
        user["id"],
        resolve_client_ip(request),
    )
    return JSONResponse({"status": "ok"})


async def disconnect_parqet(request: Request) -> JSONResponse:
    verify_same_origin(request)
    user = require_authenticated_user(request)
    database.clear_user_parqet_tokens(user["id"])
    invalidate_user_parqet_cache(user["id"])
    logger.info(
        "Parqet-Verbindung getrennt durch '%s' (id=%s).",
        sanitize_log_value(user["username"]),
        user["id"],
    )
    return JSONResponse({"status": "disconnected"})


async def revoke_other_user_sessions(request: Request) -> JSONResponse:
    verify_same_origin(request)
    user = require_authenticated_user(request)
    raw_cookie = request.cookies.get(SESSION_COOKIE_NAME) or ""
    keep_hash = hash_secret(raw_cookie) if raw_cookie else ""
    revoked = database.revoke_other_sessions(user["id"], keep_hash)
    logger.info(
        "Andere Browser-Sitzungen widerrufen durch '%s' (id=%s, anzahl=%d).",
        sanitize_log_value(user["username"]),
        user["id"],
        revoked,
    )
    return JSONResponse({"status": "ok", "revoked": revoked})


async def revoke_single_user_session(request: Request) -> JSONResponse:
    verify_same_origin(request)
    user = require_authenticated_user(request)
    raw_ref = (request.path_params.get("session_ref") or "").strip().lower()
    if not SESSION_REF_PATTERN.match(raw_ref):
        raise HTTPException(status_code=400, detail="Ungültige Sitzungs-ID.")
    if not database.revoke_session_by_ref(user["id"], raw_ref):
        raise HTTPException(status_code=404, detail="Sitzung nicht gefunden.")
    logger.info(
        "Browser-Sitzung '%s' widerrufen durch '%s' (id=%s).",
        raw_ref,
        sanitize_log_value(user["username"]),
        user["id"],
    )
    resp = JSONResponse({"status": "deleted"})
    raw_cookie = request.cookies.get(SESSION_COOKIE_NAME) or ""
    if raw_cookie and hash_secret(raw_cookie)[:16] == raw_ref:
        resp.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
    return resp


async def admin_get_audit_logs(request: Request) -> JSONResponse:
    require_admin_user(request)
    level_filter = (request.query_params.get("level") or "ALL").strip().upper()
    limit = min(_parse_positive_int(request.query_params.get("limit"), 100), 250)
    entries = list(reversed(AUDIT_LOG_BUFFER))
    if level_filter == "WARNING":
        entries = [
            e for e in entries if e["level"] in ("WARNING", "ERROR", "CRITICAL")
        ]
    elif level_filter == "ERROR":
        entries = [e for e in entries if e["level"] in ("ERROR", "CRITICAL")]
    return JSONResponse({"logs": entries[:limit]})


async def admin_update_settings(request: Request) -> JSONResponse:
    verify_same_origin(request)
    admin = require_admin_user(request)
    data = await read_json_body(request)

    issuer = data.get("oidc_issuer_url")
    if issuer is not None:
        issuer = str(issuer).strip()
        if issuer:
            issuer = validate_https_url(issuer, "OIDC Issuer URL")

    secret_arg: str | None = None
    if data.get("clear_oidc_secret"):
        secret_arg = ""
    elif data.get("oidc_client_secret"):
        secret_arg = str(data["oidc_client_secret"]).strip()

    updated = database.update_system_settings(
        allow_registration=(
            bool(data["allow_registration"]) if "allow_registration" in data else None
        ),
        oidc_enabled=bool(data["oidc_enabled"]) if "oidc_enabled" in data else None,
        oidc_provider_name=(
            str(data["oidc_provider_name"]) if "oidc_provider_name" in data else None
        ),
        oidc_issuer_url=issuer,
        oidc_client_id=(
            str(data["oidc_client_id"]) if "oidc_client_id" in data else None
        ),
        oidc_client_secret=secret_arg,
        oidc_scopes=str(data["oidc_scopes"]) if "oidc_scopes" in data else None,
    )
    logger.info(
        "Admin '%s' (id=%s) hat Systemeinstellungen aktualisiert (allow_registration=%s, oidc_enabled=%s).",
        sanitize_log_value(admin["username"]),
        admin["id"],
        updated["allow_registration"],
        updated["oidc_enabled"],
    )
    return JSONResponse({"status": "ok", "admin_settings": updated})


async def admin_create_user(request: Request) -> JSONResponse:
    verify_same_origin(request)
    admin = require_admin_user(request)
    data = await read_json_body(request)

    username = str(data.get("username") or "").strip()
    password = str(data.get("password") or "")
    email = str(data.get("email") or "").strip()
    is_admin = bool(data.get("is_admin", False))

    _validate_username_and_password(username, password)

    try:
        created = database.create_user(
            username,
            password,
            email=email,
            is_admin=is_admin,
            require_open_registration=False,
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc

    logger.info(
        "Admin '%s' (id=%s) hat Benutzer '%s' (id=%s, admin=%s) erstellt.",
        sanitize_log_value(admin["username"]),
        admin["id"],
        sanitize_log_value(created["username"]),
        created["id"],
        created["is_admin"],
    )
    return JSONResponse(
        {
            "status": "ok",
            "user": {
                "id": created["id"],
                "username": created["username"],
                "email": created["email"],
                "is_admin": created["is_admin"],
            },
        },
        status_code=201,
    )


async def admin_delete_user(request: Request) -> JSONResponse:
    verify_same_origin(request)
    admin = require_admin_user(request)
    raw_id = request.path_params.get("user_id", "")
    if not raw_id.isdigit():
        raise HTTPException(status_code=400, detail="Ungültige Benutzer-ID.")
    target_id = int(raw_id)
    if target_id == admin["id"]:
        raise HTTPException(
            status_code=400,
            detail="Sie können Ihr eigenes Administratorkonto nicht löschen.",
        )
    if not database.delete_user(target_id):
        raise HTTPException(status_code=404, detail="Benutzer nicht gefunden.")
    invalidate_user_parqet_cache(target_id)
    logger.info(
        "Admin '%s' (id=%s) hat Benutzer (id=%s) gelöscht.",
        sanitize_log_value(admin["username"]),
        admin["id"],
        target_id,
    )
    return JSONResponse({"status": "deleted"})


# --- Per-User Parqet Connect OAuth & Portfolio Analytics ---


async def parqet_connect(request: Request) -> Response:
    """Starts the Parqet OAuth 2.0 PKCE flow using the logged-in user's API credentials."""
    user = get_optional_user(request)
    if not user:
        return RedirectResponse(url="/login", status_code=303)

    client_id = resolve_parqet_client_id(user)
    if not client_id:
        return render_error_page(
            "Parqet Client ID fehlt",
            "Bitte hinterlegen Sie zuerst Ihre Parqet Client ID in den Benutzereinstellungen (⚙️ Einstellungen → Parqet API).",
            status_code=400,
        )

    _prune_bounded_map(pending_oauth_states, STATE_TTL_SECONDS)
    code_verifier, code_challenge = generate_pkce_pair()
    state_token = secrets.token_urlsafe(24)
    browser_binding = secrets.token_urlsafe(24)
    redirect_uri = resolve_parqet_redirect_uri(request, user)

    pending_oauth_states[state_token] = {
        "user_id": user["id"],
        "client_id": client_id,
        "code_verifier": code_verifier,
        "redirect_uri": redirect_uri,
        "browser_binding_hash": hash_secret(browser_binding),
        "created_at": time.time(),
    }

    query_string = urlencode(
        {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "state": state_token,
            "scope": "portfolio:read",
        }
    )
    redirect = RedirectResponse(url=f"{AUTH_URL}?{query_string}", status_code=303)
    redirect.set_cookie(
        key=OAUTH_STATE_COOKIE_NAME,
        value=browser_binding,
        max_age=STATE_TTL_SECONDS,
        httponly=True,
        samesite="lax",
        secure=is_secure_request(request),
        path="/callback",
    )
    return redirect


async def callback(request: Request) -> Response:
    """Exchanges the Parqet OAuth authorization code and stores encrypted tokens per user."""
    user = get_optional_user(request)
    if not user:
        return RedirectResponse(url="/login", status_code=303)

    _prune_bounded_map(pending_oauth_states, STATE_TTL_SECONDS)

    oauth_error = request.query_params.get("error")
    if oauth_error:
        error_desc = request.query_params.get("error_description") or oauth_error
        expected_uri = resolve_parqet_redirect_uri(request, user)
        return render_error_page(
            "Parqet Authentifizierung fehlgeschlagen",
            f"Parqet hat die Verbindung abgelehnt: {error_desc}",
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
    if not state_entry or state_entry.get("user_id") != user["id"]:
        return render_error_page(
            "Sitzung ungültig oder abgelaufen",
            "Der OAuth-State konnte nicht verifiziert werden. Bitte starten Sie die Parqet-Verbindung erneut.",
        )

    binding_cookie = request.cookies.get(OAUTH_STATE_COOKIE_NAME)
    expected_binding_hash = str(state_entry.get("browser_binding_hash") or "")
    if (
        not binding_cookie
        or not expected_binding_hash
        or not secrets.compare_digest(hash_secret(binding_cookie), expected_binding_hash)
    ):
        return render_error_page(
            "Sicherheitsprüfung fehlgeschlagen",
            "Die Parqet-Verbindung wurde in einem anderen Browser gestartet. Bitte erneut verbinden.",
        )

    redirect_uri = str(state_entry["redirect_uri"])
    payload = {
        "grant_type": "authorization_code",
        "client_id": str(state_entry["client_id"]),
        "code": code,
        "redirect_uri": redirect_uri,
        "code_verifier": str(state_entry["code_verifier"]),
    }
    headers = {
        "Accept": "application/json",
        "Content-Type": "application/x-www-form-urlencoded",
    }

    client = get_http_client(request)
    try:
        token_resp = await client.post(TOKEN_URL, data=payload, headers=headers)
    except httpx.HTTPError as exc:
        logger.error("Netzwerkfehler beim Parqet Token-Tausch: %s", exc)
        return render_error_page(
            "Verbindungsfehler",
            "Konnte den Parqet-Token-Endpunkt nicht erreichen.",
            status_code=502,
        )

    if token_resp.status_code != 200:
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

    database.set_user_parqet_tokens(
        user["id"],
        access_token=str(access_token),
        refresh_token=str(data.get("refresh_token") or ""),
        expires_at=time.time() + float(data.get("expires_in", 3600)),
    )
    invalidate_user_parqet_cache(user["id"])
    logger.info(
        "Parqet-Konto verbunden für '%s' (id=%s).",
        sanitize_log_value(user["username"]),
        user["id"],
    )

    redirect = RedirectResponse(url="/", status_code=303)
    redirect.delete_cookie(key=OAUTH_STATE_COOKIE_NAME, path="/callback")
    return redirect


async def get_valid_parqet_token(
    client: httpx.AsyncClient, user: dict[str, Any]
) -> str:
    """Returns a valid Parqet access token for `user`, refreshing safely under lock if expired."""
    client_id = resolve_parqet_client_id(user)
    access_token = user.get("parqet_access_token") or ""
    expires_at = float(user.get("parqet_expires_at") or 0.0)

    if access_token and time.time() < expires_at - 60:
        return access_token

    async with token_refresh_lock:
        fresh_user = database.get_user_by_id(user["id"]) or user
        access_token = fresh_user.get("parqet_access_token") or ""
        expires_at = float(fresh_user.get("parqet_expires_at") or 0.0)
        if access_token and time.time() < expires_at - 60:
            return access_token

        refresh_token = fresh_user.get("parqet_refresh_token") or ""
        if not refresh_token or not client_id:
            raise HTTPException(
                status_code=428,
                detail="Parqet-Konto ist noch nicht verbunden.",
            )

        payload = {
            "grant_type": "refresh_token",
            "client_id": client_id,
            "refresh_token": refresh_token,
        }
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/x-www-form-urlencoded",
        }
        try:
            response = await client.post(TOKEN_URL, data=payload, headers=headers)
        except httpx.HTTPError as exc:
            logger.error("Netzwerkfehler beim Parqet Token-Refresh: %s", exc)
            raise HTTPException(
                status_code=502,
                detail="Parqet-Authentifizierungsserver derzeit nicht erreichbar.",
            ) from exc

        if response.status_code != 200:
            database.clear_user_parqet_tokens(user["id"])
            raise HTTPException(
                status_code=428,
                detail="Parqet-Verbindung abgelaufen. Bitte erneut mit Parqet verbinden.",
            )

        data = response.json()
        new_access = data.get("access_token")
        if not new_access:
            database.clear_user_parqet_tokens(user["id"])
            raise HTTPException(
                status_code=428,
                detail="Ungültige Token-Antwort von Parqet. Bitte erneut verbinden.",
            )

        rotated_refresh = (
            str(data["refresh_token"]) if data.get("refresh_token") else None
        )
        database.set_user_parqet_tokens(
            user["id"],
            access_token=str(new_access),
            refresh_token=rotated_refresh,
            expires_at=time.time() + float(data.get("expires_in", 3600)),
        )
        logger.info(
            "Parqet Access-Token erneuert für '%s' (id=%s).",
            sanitize_log_value(user["username"]),
            user["id"],
        )
        return str(new_access)


async def _fetch_user_portfolios_list(
    client: httpx.AsyncClient,
    user: dict[str, Any],
    token: str,
    refresh: bool = False,
) -> tuple[Any, list[dict[str, Any]], float, bool]:
    cached = _parqet_cache_get(user["id"], client, "portfolios", refresh=refresh)
    if cached is not None:
        raw_data, ts = cached
        was_cached = True
    else:
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
        try:
            resp = await client.get(f"{API_BASE_URL}/portfolios", headers=headers)
        except httpx.HTTPError as exc:
            logger.error("Parqet API Fehler (/portfolios): %s", exc)
            raise HTTPException(
                status_code=502, detail="Parqet API derzeit nicht erreichbar."
            ) from exc

        if resp.status_code == 401:
            database.clear_user_parqet_tokens(user["id"])
            invalidate_user_parqet_cache(user["id"])
            raise HTTPException(
                status_code=428,
                detail="Parqet-Sitzung abgelaufen. Bitte neu verbinden.",
            )
        if resp.status_code != 200:
            raise HTTPException(
                status_code=502,
                detail=f"Parqet API Fehler (HTTP {resp.status_code}).",
            )
        raw_data = resp.json()
        ts = _parqet_cache_set(user["id"], client, "portfolios", raw_data)
        was_cached = False

    if isinstance(raw_data, dict):
        items = raw_data.get("items") or raw_data.get("portfolios") or []
    elif isinstance(raw_data, list):
        items = raw_data
    else:
        items = []
    clean_items = [p for p in items if isinstance(p, dict)]
    return raw_data, clean_items, ts, was_cached


async def _resolve_target_portfolios(
    client: httpx.AsyncClient,
    user: dict[str, Any],
    token: str,
    raw_portfolio_id: str,
    refresh: bool = False,
) -> list[dict[str, str]]:
    if raw_portfolio_id == "all":
        _, items, _, _ = await _fetch_user_portfolios_list(
            client, user, token, refresh=refresh
        )
        resolved: list[dict[str, str]] = []
        for p in items:
            pid = str(p.get("id") or "").strip()
            if pid and SAFE_ID_PATTERN.match(pid):
                resolved.append(
                    {
                        "id": pid,
                        "safe_id": quote(pid, safe=""),
                        "name": str(p.get("name") or pid),
                    }
                )
        return resolved

    safe_id = validate_resource_id(raw_portfolio_id, "Portfolio-ID")
    return [{"id": raw_portfolio_id, "safe_id": safe_id, "name": raw_portfolio_id}]


async def get_portfolios(request: Request) -> JSONResponse:
    user = require_authenticated_user(request)
    client = get_http_client(request)
    token = await get_valid_parqet_token(client, user)
    raw_data, _, ts, was_cached = await _fetch_user_portfolios_list(
        client, user, token, refresh=_wants_refresh(request)
    )
    return _json_with_cache_headers(raw_data, ts, was_cached)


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
            if not isinstance(act, dict):
                continue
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
    user = require_authenticated_user(request)
    raw_portfolio_id = request.path_params["portfolio_id"]
    if raw_portfolio_id != "all":
        validate_resource_id(raw_portfolio_id, "Portfolio-ID")

    client = get_http_client(request)
    refresh = _wants_refresh(request)
    cache_key = f"details:{raw_portfolio_id}"
    cached = _parqet_cache_get(user["id"], client, cache_key, refresh=refresh)
    if cached is not None:
        return _json_with_cache_headers(cached[0], cached[1], True)

    token = await get_valid_parqet_token(client, user)
    targets = await _resolve_target_portfolios(
        client, user, token, raw_portfolio_id, refresh=refresh
    )
    if not targets:
        empty_payload = {
            "valuation": 0.0,
            "cash_value": 0.0,
            "securities_value": 0.0,
            "total_purchase_value": 0.0,
            "is_aggregated": raw_portfolio_id == "all",
            "portfolio_count": 0,
            "unrealizedGains": {"total": 0.0, "details": []},
            "dividends_ytd": {},
            "ytd_performance": {
                "kpis": {},
                "gross_profit": 0.0,
                "dividends_gainGross": 0.0,
                "interest_gainGross": 0.0,
                "total_fees": 0.0,
                "total_taxes": 0.0,
                "net_profit": 0.0,
            },
            "performance_raw": {},
            "holdings": [],
        }
        ts = _parqet_cache_set(user["id"], client, cache_key, empty_payload)
        return _json_with_cache_headers(empty_payload, ts, False)

    target_ids = [t["id"] for t in targets]
    perf_url = f"{API_BASE_URL}/performance"
    post_headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
        "Content-Type": "application/json",
    }
    max_payload = {
        "portfolioIds": target_ids,
        "interval": {"type": "relative", "value": "max"},
        "currency": "EUR",
        "filter": {},
    }
    ytd_payload = {
        "portfolioIds": target_ids,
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
        database.clear_user_parqet_tokens(user["id"])
        invalidate_user_parqet_cache(user["id"])
        raise HTTPException(
            status_code=428, detail="Parqet-Sitzung abgelaufen. Bitte neu verbinden."
        )

    perf_data = max_resp.json() if max_resp.status_code == 200 else {}
    ytd_perf_data = ytd_resp.json() if ytd_resp.status_code == 200 else {}
    ytd_kpis = ytd_perf_data.get("performance") or {}

    ytd_start_date = (
        (ytd_perf_data.get("interval") or {}).get("start")
        or f"{time.gmtime().tm_year}-01-01"
    )
    interest_parts = await asyncio.gather(
        *(
            fetch_ytd_interest(client, token, t["safe_id"], ytd_start_date)
            for t in targets
        )
    )
    ytd_interest_gain_gross = float(sum(interest_parts))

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

    holdings_list = list(perf_data.get("holdings") or [])
    if not holdings_list:
        for t in targets:
            holdings_url = f"{API_BASE_URL}/portfolios/{t['safe_id']}/holdings"
            holdings_resp = await client.get(
                holdings_url,
                headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
            )
            if holdings_resp.status_code == 200:
                h_data = holdings_resp.json()
                fetched_items = (
                    (h_data.get("items") or h_data.get("holdings") or [])
                    if isinstance(h_data, dict)
                    else (h_data if isinstance(h_data, list) else [])
                )
                for item in fetched_items:
                    if isinstance(item, dict):
                        item.setdefault("portfolio_id", t["id"])
                        holdings_list.append(item)

    cash_value = 0.0
    securities_value = 0.0
    total_purchase_value = 0.0

    for h in holdings_list:
        pos = h.get("position") if isinstance(h.get("position"), dict) else {}
        quote_obj = h.get("quote") if isinstance(h.get("quote"), dict) else {}
        asset_obj = h.get("asset") if isinstance(h.get("asset"), dict) else {}
        raw_name = extract_asset_name(h)
        name_lower = raw_name.strip().lower()
        asset_type = asset_obj.get("type")

        shares = float(pos.get("shares") or h.get("shares") or h.get("amount") or 0.0)
        current_price = float(
            pos.get("currentPrice") or quote_obj.get("price") or h.get("price") or 0.0
        )
        current_value = extract_holding_value(h)
        purchase_value = float(pos.get("purchaseValue") or h.get("purchaseValue") or 0.0)
        purchase_price = float(
            pos.get("purchasePrice")
            or (purchase_value / shares if shares > 0 and purchase_value > 0 else 0.0)
        )

        is_cash = name_lower == "verrechnungskonto" or asset_type == "cash"
        if isinstance(h.get("position"), dict) and not is_cash:
            p_cur = float(pos.get("currentValue") or 0.0)
            h["unrealized_gain"] = p_cur - purchase_value
        else:
            h["unrealized_gain"] = 0.0

        h["extracted_name"] = raw_name or "Unbekanntes Asset"
        h["isin"] = str(
            asset_obj.get("isin") or h.get("isin") or asset_obj.get("identifier") or ""
        )
        h["symbol"] = str(
            asset_obj.get("symbol") or asset_obj.get("ticker") or h.get("symbol") or ""
        )
        h["wkn"] = str(asset_obj.get("wkn") or h.get("wkn") or "")
        h["shares_num"] = shares
        h["current_price_num"] = current_price
        h["current_value_num"] = current_value
        h["purchase_value_num"] = purchase_value
        h["purchase_price_num"] = purchase_price
        h["unrealized_return_pct"] = (
            ((float(h["unrealized_gain"]) / purchase_value) * 100.0)
            if purchase_value > 0 and not is_cash
            else 0.0
        )
        if len(targets) == 1:
            h.setdefault("portfolio_id", targets[0]["id"])

        if name_lower == "asset":
            continue
        if is_cash:
            cash_value += current_value
        else:
            securities_value += current_value
            total_purchase_value += purchase_value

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

    weight_denom = securities_value if securities_value > 0 else valuation_val
    for h in holdings_list:
        val = float(h.get("current_value_num") or 0.0)
        h["weight_pct"] = (
            round((val / weight_denom) * 100.0, 2) if weight_denom > 0 else 0.0
        )

    result_payload = {
        "valuation": valuation_val,
        "cash_value": cash_value,
        "securities_value": securities_value,
        "total_purchase_value": total_purchase_value,
        "is_aggregated": raw_portfolio_id == "all",
        "portfolio_count": len(targets),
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
    ts = _parqet_cache_set(user["id"], client, cache_key, result_payload)
    return _json_with_cache_headers(result_payload, ts, False)


async def get_portfolio_activities(request: Request) -> JSONResponse:
    """Fetches portfolio-wide (or aggregated 'all') activities and builds a dividend/interest calendar."""
    user = require_authenticated_user(request)
    raw_portfolio_id = request.path_params["portfolio_id"]
    if raw_portfolio_id != "all":
        validate_resource_id(raw_portfolio_id, "Portfolio-ID")

    client = get_http_client(request)
    refresh = _wants_refresh(request)
    cache_key = f"portfolio_activities:{raw_portfolio_id}"
    cached = _parqet_cache_get(user["id"], client, cache_key, refresh=refresh)
    if cached is not None:
        return _json_with_cache_headers(cached[0], cached[1], True)

    token = await get_valid_parqet_token(client, user)
    targets = await _resolve_target_portfolios(
        client, user, token, raw_portfolio_id, refresh=refresh
    )

    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    normalized: list[dict[str, Any]] = []

    for target in targets:
        cursor: str | None = None
        for _ in range(25):
            params: dict[str, str] = {"limit": "500"}
            if cursor:
                params["cursor"] = cursor
            url = f"{API_BASE_URL}/portfolios/{target['safe_id']}/activities?{urlencode(params)}"
            try:
                resp = await client.get(url, headers=headers)
            except httpx.HTTPError as exc:
                logger.error("Parqet API Fehler (/activities): %s", exc)
                raise HTTPException(
                    status_code=502, detail="Parqet API derzeit nicht erreichbar."
                ) from exc

            if resp.status_code == 401:
                database.clear_user_parqet_tokens(user["id"])
                invalidate_user_parqet_cache(user["id"])
                raise HTTPException(
                    status_code=428,
                    detail="Parqet-Sitzung abgelaufen. Bitte neu verbinden.",
                )
            if resp.status_code != 200:
                raise HTTPException(
                    status_code=502,
                    detail=f"Parqet API Fehler beim Abrufen der Aktivitäten (HTTP {resp.status_code}).",
                )

            data = resp.json()
            raw_acts = data.get("activities") or []
            for act in raw_acts:
                if not isinstance(act, dict):
                    continue
                asset_obj = (
                    act.get("asset") if isinstance(act.get("asset"), dict) else {}
                )
                act_type = str(act.get("type") or "unknown")
                shares = float(act.get("shares") or 0.0)
                price = float(act.get("price") or 0.0)
                tax = float(act.get("tax") or act.get("taxes") or 0.0)
                fee = float(act.get("fee") or act.get("fees") or 0.0)
                gross = float(act.get("amount") or (shares * price) or 0.0)
                net = float(
                    act["amountNet"]
                    if act.get("amountNet") is not None
                    else (
                        gross - tax
                        if act_type in ("dividend", "interest")
                        else gross + fee + tax
                    )
                )
                default_label = (
                    "Zinsen / Cash" if act_type == "interest" else "Transaktion"
                )
                asset_name = str(
                    asset_obj.get("name")
                    or act.get("assetName")
                    or act.get("holdingName")
                    or default_label
                )
                isin = str(
                    asset_obj.get("isin")
                    or act.get("isin")
                    or asset_obj.get("identifier")
                    or ""
                )
                dt = str(act.get("datetime") or act.get("date") or "")
                normalized.append(
                    {
                        "id": str(act.get("id") or ""),
                        "datetime": dt,
                        "type": act_type,
                        "asset_type": str(asset_obj.get("type") or "").lower(),
                        "asset_name": asset_name,
                        "isin": isin,
                        "holding_id": str(act.get("holdingId") or ""),
                        "portfolio_id": target["id"],
                        "portfolio_name": target["name"],
                        "shares": shares,
                        "price": price,
                        "amount_gross": gross,
                        "amount_net": net,
                        "tax": tax,
                        "fee": fee,
                    }
                )
            cursor = data.get("cursor")
            if not cursor or not raw_acts:
                break

    normalized.sort(key=lambda a: a["datetime"], reverse=True)

    monthly: dict[str, dict[str, float]] = {}
    yearly: dict[str, dict[str, float]] = {}
    payer_totals: dict[str, float] = {}
    ttm_cutoff = time.strftime(
        "%Y-%m-%d", time.gmtime(time.time() - 365 * 24 * 3600)
    )
    ttm_gross = 0.0
    ttm_net = 0.0
    all_time_gross = 0.0
    all_time_net = 0.0

    for item in normalized:
        atype = item["type"]
        if atype not in ("dividend", "interest"):
            continue
        dt_str = item["datetime"]
        gross_val = float(item["amount_gross"])
        net_val = float(item["amount_net"])
        tax_val = float(item["tax"])

        all_time_gross += gross_val
        all_time_net += net_val
        if dt_str[:10] >= ttm_cutoff:
            ttm_gross += gross_val
            ttm_net += net_val

        if len(dt_str) >= 7:
            ym = dt_str[:7]
            yr = dt_str[:4]
            m_bucket = monthly.setdefault(
                ym, {"dividends": 0.0, "interest": 0.0, "taxes": 0.0, "net": 0.0}
            )
            y_bucket = yearly.setdefault(
                yr, {"dividends": 0.0, "interest": 0.0, "total": 0.0, "net": 0.0}
            )
            if atype == "dividend":
                m_bucket["dividends"] += gross_val
                y_bucket["dividends"] += gross_val
            else:
                m_bucket["interest"] += gross_val
                y_bucket["interest"] += gross_val
            m_bucket["taxes"] += tax_val
            m_bucket["net"] += net_val
            y_bucket["total"] += gross_val
            y_bucket["net"] += net_val

        payer_name = item["asset_name"]
        payer_totals[payer_name] = payer_totals.get(payer_name, 0.0) + gross_val

    top_payers = [
        {"name": k, "total": round(v, 2)}
        for k, v in sorted(payer_totals.items(), key=lambda kv: kv[1], reverse=True)[
            :10
        ]
    ]

    payload = {
        "activities": normalized,
        "dividend_calendar": {
            "monthly": dict(sorted(monthly.items())),
            "yearly": dict(sorted(yearly.items())),
            "ttm_gross": round(ttm_gross, 2),
            "ttm_net": round(ttm_net, 2),
            "all_time_gross": round(all_time_gross, 2),
            "all_time_net": round(all_time_net, 2),
            "top_payers": top_payers,
        },
    }
    ts = _parqet_cache_set(user["id"], client, cache_key, payload)
    return _json_with_cache_headers(payload, ts, False)


async def get_holding_activities(request: Request) -> JSONResponse:
    """Fetches all paginated activities for a specific holding in a portfolio."""
    user = require_authenticated_user(request)
    safe_portfolio_id = validate_resource_id(
        request.path_params["portfolio_id"], "Portfolio-ID"
    )
    raw_holding_id = request.path_params["holding_id"]
    validate_resource_id(raw_holding_id, "Holding-ID")

    client = get_http_client(request)
    token = await get_valid_parqet_token(client, user)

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
            database.clear_user_parqet_tokens(user["id"])
            raise HTTPException(
                status_code=428, detail="Parqet-Sitzung abgelaufen. Bitte neu verbinden."
            )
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
    """Fetches the historical performance series for a portfolio (or 'all') and interval."""
    user = require_authenticated_user(request)
    raw_portfolio_id = request.path_params["portfolio_id"]
    if raw_portfolio_id != "all":
        validate_resource_id(raw_portfolio_id, "Portfolio-ID")

    interval = request.query_params.get("interval", "max")
    if interval not in INTERVAL_MAP:
        raise HTTPException(status_code=400, detail="Ungültiges Zeitintervall.")
    api_interval = INTERVAL_MAP[interval]

    client = get_http_client(request)
    refresh = _wants_refresh(request)
    cache_key = f"perf:{raw_portfolio_id}:{interval}"
    cached = _parqet_cache_get(user["id"], client, cache_key, refresh=refresh)
    if cached is not None:
        return _json_with_cache_headers(cached[0], cached[1], True)

    token = await get_valid_parqet_token(client, user)
    targets = await _resolve_target_portfolios(
        client, user, token, raw_portfolio_id, refresh=refresh
    )
    if not targets:
        empty_perf = {"charts": [], "performance": {}}
        ts = _parqet_cache_set(user["id"], client, cache_key, empty_perf)
        return _json_with_cache_headers(empty_perf, ts, False)

    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
        "Content-Type": "application/json",
    }
    payload = {
        "portfolioIds": [t["id"] for t in targets],
        "interval": {"type": "relative", "value": api_interval},
        "currency": "EUR",
        "filter": {},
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
        database.clear_user_parqet_tokens(user["id"])
        invalidate_user_parqet_cache(user["id"])
        raise HTTPException(
            status_code=428, detail="Parqet-Sitzung abgelaufen. Bitte neu verbinden."
        )
    if resp.status_code != 200:
        raise HTTPException(
            status_code=502,
            detail=f"Parqet API Fehler (HTTP {resp.status_code}).",
        )

    perf_json = resp.json()
    charts_sample = perf_json.get("charts")
    if isinstance(charts_sample, list) and charts_sample and isinstance(charts_sample[0], dict):
        vals_sample = charts_sample[0].get("values")
        logger.debug(
            "Parqet /performance (%s) charts=%d keys=%s values_keys=%s",
            api_interval,
            len(charts_sample),
            list(charts_sample[0].keys()),
            list(vals_sample.keys()) if isinstance(vals_sample, dict) else type(vals_sample).__name__,
        )
    ts = _parqet_cache_set(user["id"], client, cache_key, perf_json)
    return _json_with_cache_headers(perf_json, ts, False)


async def http_exception_handler(request: Request, exc: HTTPException) -> Response:
    exc_headers = getattr(exc, "headers", None)
    if request.url.path.startswith("/api/"):
        return JSONResponse(
            {"detail": exc.detail},
            status_code=exc.status_code,
            headers=exc_headers,
        )
    resp = render_error_page(
        f"Fehler {exc.status_code}",
        str(exc.detail),
        status_code=exc.status_code,
        back_href="/login",
        back_label="Zurück zum Login",
    )
    if exc_headers:
        resp.headers.update(exc_headers)
    return resp


routes = [
    Route("/", endpoint=read_root, methods=["GET"]),
    Route("/health", endpoint=health_check, methods=["GET"]),
    Route("/static/i18n.js", endpoint=serve_i18n_js, methods=["GET"]),
    Route("/login", endpoint=login_page, methods=["GET"]),
    Route("/logout", endpoint=logout, methods=["POST"]),
    # Auth, Passkey & OIDC APIs
    Route("/api/auth/public-config", endpoint=public_auth_config, methods=["GET"]),
    Route("/api/auth/register", endpoint=register_account, methods=["POST"]),
    Route("/api/auth/login", endpoint=password_login, methods=["POST"]),
    Route(
        "/api/auth/passkeys/register/options",
        endpoint=passkey_register_options,
        methods=["POST"],
    ),
    Route(
        "/api/auth/passkeys/register/verify",
        endpoint=passkey_register_verify,
        methods=["POST"],
    ),
    Route(
        "/api/auth/passkeys/{passkey_id}",
        endpoint=passkey_delete,
        methods=["DELETE"],
    ),
    Route(
        "/api/auth/passkeys/login/options",
        endpoint=passkey_login_options,
        methods=["POST"],
    ),
    Route(
        "/api/auth/passkeys/login/verify",
        endpoint=passkey_login_verify,
        methods=["POST"],
    ),
    Route("/auth/oidc/login", endpoint=oidc_login, methods=["GET"]),
    Route("/auth/oidc/callback", endpoint=oidc_callback, methods=["GET"]),
    # User & Admin Settings APIs
    Route("/api/user/me", endpoint=get_current_user_settings, methods=["GET"]),
    Route("/api/user/settings", endpoint=update_current_user_settings, methods=["PUT"]),
    Route("/api/user/password", endpoint=change_user_password, methods=["POST"]),
    Route(
        "/api/user/sessions/revoke-others",
        endpoint=revoke_other_user_sessions,
        methods=["POST"],
    ),
    Route(
        "/api/user/sessions/{session_ref}",
        endpoint=revoke_single_user_session,
        methods=["DELETE"],
    ),
    Route("/api/parqet/disconnect", endpoint=disconnect_parqet, methods=["POST"]),
    Route("/api/admin/settings", endpoint=admin_update_settings, methods=["PUT"]),
    Route("/api/admin/users", endpoint=admin_create_user, methods=["POST"]),
    Route("/api/admin/users/{user_id}", endpoint=admin_delete_user, methods=["DELETE"]),
    Route("/api/admin/logs", endpoint=admin_get_audit_logs, methods=["GET"]),
    # Parqet Connect OAuth & Portfolio Analytics
    Route("/parqet/connect", endpoint=parqet_connect, methods=["GET"]),
    Route("/callback", endpoint=callback, methods=["GET"]),
    Route("/api/portfolios", endpoint=get_portfolios, methods=["GET"]),
    Route(
        "/api/portfolio/{portfolio_id}",
        endpoint=get_portfolio_details,
        methods=["GET"],
    ),
    Route(
        "/api/portfolio/{portfolio_id}/activities",
        endpoint=get_portfolio_activities,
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
