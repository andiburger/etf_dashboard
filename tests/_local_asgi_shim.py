"""
Pure-stdlib ASGI & HTTPX compatibility shim used ONLY when running `python -m unittest`
in a bare Python environment where `starlette` / `httpx` are not installed.
In GitHub Actions CI (`CI=true`) or a virtualenv with `requirements.txt` installed,
the real `starlette` and `httpx` libraries are always used.
"""

from __future__ import annotations

from http.cookies import SimpleCookie
import json as _json
import re
import sys
import types
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse


def install_shims_if_needed() -> None:
    # dotenv
    if "dotenv" not in sys.modules:
        try:
            import dotenv  # noqa: F401
        except ModuleNotFoundError:
            dotenv_mod = types.ModuleType("dotenv")
            dotenv_mod.load_dotenv = lambda *a, **kw: False
            sys.modules["dotenv"] = dotenv_mod

    # starlette
    try:
        import starlette  # noqa: F401
    except ModuleNotFoundError:
        _install_starlette_shim()

    # httpx
    try:
        import httpx  # noqa: F401
    except ModuleNotFoundError:
        _install_httpx_shim()


def _install_starlette_shim() -> None:
    for mod_name in (
        "starlette",
        "starlette.applications",
        "starlette.exceptions",
        "starlette.middleware",
        "starlette.requests",
        "starlette.responses",
        "starlette.routing",
        "starlette.types",
    ):
        sys.modules[mod_name] = types.ModuleType(mod_name)

    class HTTPException(Exception):
        def __init__(
            self,
            status_code: int,
            detail: str = "",
            headers: dict[str, str] | None = None,
        ) -> None:
            super().__init__(detail)
            self.status_code = status_code
            self.detail = detail
            self.headers = headers

    class _CIMultiHeaders:
        def __init__(self, raw: list[tuple[bytes, bytes]] | None = None) -> None:
            self._items: list[tuple[str, str]] = [
                (k.decode("latin1"), v.decode("latin1")) for k, v in (raw or [])
            ]

        def get(self, key: str, default: str | None = None) -> str | None:
            kl = key.lower()
            for k, v in self._items:
                if k.lower() == kl:
                    return v
            return default

        def update(self, mapping: dict[str, str]) -> None:
            for k, v in mapping.items():
                self[k] = v

        def __setitem__(self, key: str, value: str) -> None:
            kl = key.lower()
            self._items = [(k, v) for k, v in self._items if k.lower() != kl]
            self._items.append((key, value))

        def __contains__(self, key: str) -> bool:
            return self.get(key) is not None

        def raw_items(self) -> list[tuple[bytes, bytes]]:
            return [(k.encode("latin1"), v.encode("latin1")) for k, v in self._items]

    class Request:
        def __init__(self, scope: dict, receive=None) -> None:
            self.scope = scope
            self._receive = receive
            self.app = scope.get("app")
            self.method = scope.get("method", "GET")
            self.headers = _CIMultiHeaders(scope.get("headers", []))
            scheme = scope.get("scheme", "http")
            host = self.headers.get("host") or "localhost"
            path = scope.get("path", "/")
            qs = scope.get("query_string", b"").decode("latin1")
            self.url = types.SimpleNamespace(
                scheme=scheme, netloc=host, path=path, query=qs
            )
            self.query_params = dict(parse_qsl(qs, keep_blank_values=True))
            self.path_params = dict(scope.get("path_params", {}))
            state_dict = scope.get("state") or {}
            self.state = types.SimpleNamespace(**state_dict)

            self.cookies: dict[str, str] = {}
            cookie_hdr = self.headers.get("cookie")
            if cookie_hdr:
                jar = SimpleCookie()
                jar.load(cookie_hdr)
                for k, morsel in jar.items():
                    self.cookies[k] = morsel.value

        async def body(self) -> bytes:
            if not self._receive:
                return b""
            chunks: list[bytes] = []
            while True:
                msg = await self._receive()
                chunks.append(msg.get("body", b""))
                if not msg.get("more_body", False):
                    break
            return b"".join(chunks)

        async def json(self):
            raw = await self.body()
            return _json.loads(raw.decode("utf-8"))

    class Response:
        media_type = "text/plain"

        def __init__(
            self,
            content: str | bytes = "",
            status_code: int = 200,
            headers: dict[str, str] | None = None,
            media_type: str | None = None,
        ) -> None:
            if isinstance(content, bytes):
                self.body = content
            else:
                self.body = str(content).encode("utf-8")
            self.status_code = status_code
            effective_mt = media_type or self.media_type
            self.headers = _CIMultiHeaders()
            self.headers["content-type"] = (
                effective_mt
                if "charset=" in effective_mt
                else f"{effective_mt}; charset=utf-8"
            )
            if headers:
                self.headers.update(headers)
            self._set_cookies: list[str] = []

        def set_cookie(
            self,
            key: str,
            value: str = "",
            max_age: int | None = None,
            httponly: bool = False,
            samesite: str = "lax",
            secure: bool = False,
            path: str = "/",
        ) -> None:
            parts = [f"{key}={value}", f"Path={path}"]
            if max_age is not None:
                parts.append(f"Max-Age={max_age}")
            if httponly:
                parts.append("HttpOnly")
            if secure:
                parts.append("Secure")
            if samesite:
                parts.append(f"SameSite={samesite}")
            self._set_cookies.append("; ".join(parts))

        def delete_cookie(self, key: str, path: str = "/") -> None:
            self.set_cookie(key=key, value="", max_age=0, path=path)

        async def __call__(self, scope: dict, receive, send) -> None:
            raw_headers = self.headers.raw_items()
            for c_val in self._set_cookies:
                raw_headers.append((b"set-cookie", c_val.encode("latin1")))
            await send(
                {
                    "type": "http.response.start",
                    "status": self.status_code,
                    "headers": raw_headers,
                }
            )
            await send({"type": "http.response.body", "body": self.body})

    class HTMLResponse(Response):
        media_type = "text/html"

    class JSONResponse(Response):
        media_type = "application/json"

        def __init__(
            self,
            content,
            status_code: int = 200,
            headers: dict[str, str] | None = None,
        ) -> None:
            super().__init__(
                _json.dumps(content), status_code=status_code, headers=headers
            )

    class RedirectResponse(Response):
        def __init__(self, url: str, status_code: int = 307) -> None:
            super().__init__("", status_code=status_code, headers={"location": url})

    class Middleware:
        def __init__(self, cls, *args, **kwargs) -> None:
            self.cls = cls
            self.args = args
            self.kwargs = kwargs

        def __iter__(self):
            return iter((self.cls, self.args, self.kwargs))

    class Route:
        def __init__(self, path: str, endpoint, methods: list[str] | None = None) -> None:
            self.path = path
            self.endpoint = endpoint
            self.methods = [m.upper() for m in (methods or ["GET"])]
            pattern = re.sub(r"\{([a-zA-Z_][a-zA-Z0-9_]*)\}", r"(?P<\1>[^/]+)", path)
            self._regex = re.compile(f"^{pattern}$")

        def match_path(self, path: str) -> dict[str, str] | None:
            m = self._regex.match(path)
            return m.groupdict() if m else None

    class Starlette:
        def __init__(
            self,
            debug: bool = False,
            routes: list[Route] | None = None,
            middleware: list[Middleware] | None = None,
            lifespan=None,
            exception_handlers: dict | None = None,
        ) -> None:
            self.debug = debug
            self.routes = list(routes or [])
            self.user_middleware = list(middleware or [])
            self.lifespan = lifespan
            self.exception_handlers = dict(exception_handlers or {})
            self.state = types.SimpleNamespace()
            self._stack = None

        async def _router_app(self, scope: dict, receive, send) -> None:
            req = Request(scope, receive)
            try:
                allowed_methods: list[str] = []
                matched_route: Route | None = None
                for route in self.routes:
                    params = route.match_path(scope.get("path", "/"))
                    if params is not None:
                        if req.method.upper() in route.methods:
                            matched_route = route
                            scope["path_params"] = params
                            req = Request(scope, receive)
                            break
                        allowed_methods.extend(route.methods)

                if matched_route is not None:
                    resp = await matched_route.endpoint(req)
                elif allowed_methods:
                    allow_str = ", ".join(dict.fromkeys(allowed_methods))
                    raise HTTPException(
                        status_code=405,
                        detail="Method Not Allowed",
                        headers={"allow": allow_str},
                    )
                else:
                    raise HTTPException(status_code=404, detail="Not Found")
            except HTTPException as exc:
                handler = self.exception_handlers.get(HTTPException)
                if handler:
                    resp = await handler(req, exc)
                else:
                    resp = Response(exc.detail, status_code=exc.status_code)
            await resp(scope, receive, send)

        async def __call__(self, scope: dict, receive, send) -> None:
            scope["app"] = self
            if self._stack is None:
                app = self._router_app
                for cls, args, kwargs in reversed(self.user_middleware):
                    app = cls(app, *args, **kwargs)
                self._stack = app
            await self._stack(scope, receive, send)

    sys.modules["starlette.exceptions"].HTTPException = HTTPException
    sys.modules["starlette.middleware"].Middleware = Middleware
    sys.modules["starlette.requests"].Request = Request
    sys.modules["starlette.responses"].Response = Response
    sys.modules["starlette.responses"].HTMLResponse = HTMLResponse
    sys.modules["starlette.responses"].JSONResponse = JSONResponse
    sys.modules["starlette.responses"].RedirectResponse = RedirectResponse
    sys.modules["starlette.routing"].Route = Route
    sys.modules["starlette.applications"].Starlette = Starlette
    for sym in ("ASGIApp", "Message", "Receive", "Scope", "Send"):
        setattr(sys.modules["starlette.types"], sym, object)


def _install_httpx_shim() -> None:
    httpx_mod = types.ModuleType("httpx")

    class HTTPError(Exception):
        pass

    class Timeout:
        def __init__(self, *args, **kwargs) -> None:
            pass

    class _CaseInsensitiveDict(dict):
        def __init__(self, items: list[tuple[str, str]] | dict | None = None) -> None:
            super().__init__()
            self._raw: list[tuple[str, str]] = []
            if isinstance(items, dict):
                for k, v in items.items():
                    self._raw.append((k, v))
                    super().__setitem__(k.lower(), v)
            elif items:
                for k, v in items:
                    self._raw.append((k, v))
                    super().__setitem__(k.lower(), v)

        def get(self, key: str, default=None):
            return super().get(key.lower(), default)

        def __getitem__(self, key: str):
            return super().__getitem__(key.lower())

        def __contains__(self, key: object) -> bool:
            return isinstance(key, str) and super().__contains__(key.lower())

    class Response:
        def __init__(
            self,
            status_code: int = 200,
            *,
            json=None,
            text: str | None = None,
            content: bytes | None = None,
            headers: list[tuple[str, str]] | dict | None = None,
            cookies: dict[str, str] | None = None,
        ) -> None:
            self.status_code = status_code
            if json is not None:
                self.content = _json.dumps(json).encode("utf-8")
            elif content is not None:
                self.content = content
            elif text is not None:
                self.content = text.encode("utf-8")
            else:
                self.content = b""
            self.text = self.content.decode("utf-8", errors="replace")
            self.headers = _CaseInsensitiveDict(headers)
            self.cookies = dict(cookies or {})

        def json(self):
            return _json.loads(self.text)

    class ASGITransport:
        def __init__(self, app) -> None:
            self.app = app

    class AsyncClient:
        def __init__(
            self,
            *,
            transport: ASGITransport | None = None,
            base_url: str = "http://localhost",
            timeout: Timeout | None = None,
            follow_redirects: bool = False,
        ) -> None:
            self._transport = transport
            self._base_url = base_url
            self.cookies: dict[str, str] = {}

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            await self.aclose()

        async def aclose(self) -> None:
            pass

        async def request(
            self,
            method: str,
            url: str,
            *,
            params: dict | None = None,
            headers: dict[str, str] | None = None,
            data: dict | None = None,
            json=None,
        ) -> Response:
            assert self._transport is not None, "Shim AsyncClient requires ASGITransport"
            full_url = urljoin(self._base_url, url)
            parsed = urlparse(full_url)
            qs = parsed.query
            if params:
                extra = urlencode(params)
                qs = f"{qs}&{extra}" if qs else extra

            raw_headers: list[tuple[bytes, bytes]] = []
            has_host = False
            for k, v in (headers or {}).items():
                if k.lower() == "host":
                    has_host = True
                raw_headers.append((k.lower().encode("latin1"), v.encode("latin1")))
            if not has_host:
                raw_headers.append((b"host", parsed.netloc.encode("latin1")))
            if self.cookies:
                cookie_str = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
                raw_headers.append((b"cookie", cookie_str.encode("latin1")))

            req_body = b""
            if json is not None:
                req_body = _json.dumps(json).encode("utf-8")
                raw_headers.append((b"content-type", b"application/json"))
            elif isinstance(data, (bytes, bytearray)):
                req_body = bytes(data)
            elif isinstance(data, str):
                req_body = data.encode("utf-8")
            elif isinstance(data, dict):
                req_body = urlencode(data).encode("utf-8")

            scope = {
                "type": "http",
                "asgi": {"version": "3.0"},
                "http_version": "1.1",
                "method": method.upper(),
                "scheme": parsed.scheme or "http",
                "path": parsed.path or "/",
                "query_string": qs.encode("latin1"),
                "headers": raw_headers,
            }

            sent_messages: list[dict] = []
            body_consumed = False

            async def receive():
                nonlocal body_consumed
                if not body_consumed:
                    body_consumed = True
                    return {"type": "http.request", "body": req_body, "more_body": False}
                return {"type": "http.request", "body": b"", "more_body": False}

            async def send(msg: dict):
                sent_messages.append(msg)

            await self._transport.app(scope, receive, send)

            start_msg = next(
                m for m in sent_messages if m["type"] == "http.response.start"
            )
            body_bytes = b"".join(
                m.get("body", b"")
                for m in sent_messages
                if m["type"] == "http.response.body"
            )

            resp_headers: list[tuple[str, str]] = []
            resp_cookies: dict[str, str] = {}
            for hk, hv in start_msg.get("headers", []):
                hk_s = hk.decode("latin1")
                hv_s = hv.decode("latin1")
                resp_headers.append((hk_s, hv_s))
                if hk_s.lower() == "set-cookie":
                    jar = SimpleCookie()
                    jar.load(hv_s)
                    for ck, morsel in jar.items():
                        if morsel["max-age"] == "0":
                            self.cookies.pop(ck, None)
                        else:
                            resp_cookies[ck] = morsel.value
                            self.cookies[ck] = morsel.value

            return Response(
                start_msg["status"],
                content=body_bytes,
                headers=resp_headers,
                cookies=resp_cookies,
            )

        async def get(self, url: str, **kwargs) -> Response:
            return await self.request("GET", url, **kwargs)

        async def post(self, url: str, **kwargs) -> Response:
            return await self.request("POST", url, **kwargs)

        async def put(self, url: str, **kwargs) -> Response:
            return await self.request("PUT", url, **kwargs)

        async def delete(self, url: str, **kwargs) -> Response:
            return await self.request("DELETE", url, **kwargs)

    httpx_mod.HTTPError = HTTPError
    httpx_mod.Timeout = Timeout
    httpx_mod.Response = Response
    httpx_mod.ASGITransport = ASGITransport
    httpx_mod.AsyncClient = AsyncClient
    sys.modules["httpx"] = httpx_mod
