import asyncio
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import time
import types
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlparse

if os.getenv("CI", "").lower() != "true":
    from tests._local_asgi_shim import install_shims_if_needed

    install_shims_if_needed()

import httpx  # noqa: E402

_TMP_DIR = tempfile.TemporaryDirectory()
os.environ["PARQET_CLIENT_ID"] = "123e4567-e89b-12d3-a456-426614174000"
os.environ.pop("REDIRECT_URI", None)
os.environ["TRUST_PROXY_HEADERS"] = "false"
os.environ["TOKEN_STORAGE_PATH"] = str(Path(_TMP_DIR.name) / "tokens.json")

import app as dashboard_app  # noqa: E402


class DashboardSecurityAndApiTests(unittest.IsolatedAsyncioTestCase):
    """Comprehensive PyUnit suite targeting >99% code coverage across all app.py paths."""

    def _build_mock_upstream(
        self,
        *,
        empty_perf_holdings: bool = False,
        holdings_as_list: bool = False,
        numeric_valuation: float | None = None,
        token_status: int = 200,
        token_missing_access: bool = False,
        token_network_error: bool = False,
        refresh_status: int = 200,
        refresh_missing_access: bool = False,
        refresh_omit_rotated: bool = False,
        refresh_network_error: bool = False,
        portfolios_status: int = 200,
        portfolios_network_error: bool = False,
        perf_status: int = 200,
        perf_network_error: bool = False,
        activities_status: int = 200,
        activities_network_error: bool = False,
        ytd_activities_mode: str = "normal",
    ):
        class MockUpstreamClient:
            def __init__(self) -> None:
                self.refresh_calls = 0

            async def get(self, url: str, headers: dict | None = None):
                if url.endswith("/portfolios"):
                    if portfolios_network_error:
                        raise httpx.HTTPError("upstream unreachable")
                    return httpx.Response(
                        portfolios_status,
                        json={
                            "items": [
                                {
                                    "id": "port_1",
                                    "name": "Core ETF Portfolio",
                                    "currency": "EUR",
                                    "createdAt": "2024-01-15T00:00:00Z",
                                }
                            ]
                        },
                    )
                if url.endswith("/holdings"):
                    item = {
                        "id": "hold_fallback_1",
                        "title": "Fallback World ETF",
                        "quote": {"price": 100.0},
                        "shares": 10,
                    }
                    payload = [item] if holdings_as_list else {"holdings": [item]}
                    return httpx.Response(200, json=payload)

                if "/activities" in url:
                    if "holdingId=" in url:
                        if activities_network_error:
                            raise httpx.HTTPError("activities network failure")
                        if activities_status != 200:
                            return httpx.Response(
                                activities_status, json={"detail": "err"}
                            )
                        if "cursor=page2" not in url:
                            return httpx.Response(
                                200,
                                json={
                                    "activities": [
                                        {
                                            "datetime": "2026-04-01T10:00:00Z",
                                            "type": "buy",
                                            "shares": 5,
                                            "price": 110.0,
                                            "amountNet": 550.0,
                                        }
                                    ],
                                    "cursor": "page2",
                                },
                            )
                        return httpx.Response(
                            200,
                            json={
                                "activities": [
                                    {
                                        "datetime": "2026-02-01T10:00:00Z",
                                        "type": "dividend",
                                        "amountNet": 25.0,
                                    }
                                ],
                                "cursor": None,
                            },
                        )

                    # YTD interest activities pagination modes
                    if ytd_activities_mode == "error":
                        return httpx.Response(500, json={"detail": "fail"})
                    if ytd_activities_mode == "empty":
                        return httpx.Response(200, json={"activities": []})
                    if ytd_activities_mode == "paginated":
                        if "cursor=ytd2" not in url:
                            return httpx.Response(
                                200,
                                json={
                                    "activities": [
                                        {"type": "interest", "amount": 10.0},  # missing datetime -> skipped
                                        {
                                            "datetime": "2026-04-01T10:00:00Z",
                                            "type": "dividend",
                                            "amount": 99.0,
                                        },
                                        {
                                            "datetime": "2026-03-10T10:00:00Z",
                                            "type": "interest",
                                            "amount": 20.0,
                                        },
                                    ],
                                    "cursor": "ytd2",
                                },
                            )
                        return httpx.Response(
                            200,
                            json={
                                "activities": [
                                    {
                                        "datetime": "2026-02-01T10:00:00Z",
                                        "type": "interest",
                                        "amount": 30.0,
                                    }
                                ],
                                "cursor": None,
                            },
                        )

                    return httpx.Response(
                        200,
                        json={
                            "activities": [
                                {
                                    "datetime": "2026-03-10T10:00:00Z",
                                    "type": "interest",
                                    "amount": 50.0,
                                    "amountNet": 50.0,
                                },
                                {
                                    "datetime": "2025-11-01T10:00:00Z",
                                    "type": "interest",
                                    "amount": 999.0,
                                },
                            ],
                            "cursor": "unused_since_older_reached",
                        },
                    )
                return httpx.Response(404, json={"detail": "Not found"})

            async def post(
                self,
                url: str,
                data: dict | None = None,
                json: dict | None = None,
                headers: dict | None = None,
            ):
                if url == dashboard_app.TOKEN_URL:
                    if data and data.get("grant_type") == "authorization_code":
                        if token_network_error:
                            raise httpx.HTTPError("token endpoint down")
                        if token_status != 200:
                            return httpx.Response(
                                token_status, json={"error": "invalid_grant"}
                            )
                        if token_missing_access:
                            return httpx.Response(200, json={"expires_in": 3600})
                        if data.get("code") == "valid_oauth_code":
                            return httpx.Response(
                                200,
                                json={
                                    "access_token": "parqet_access_123",
                                    "refresh_token": "parqet_refresh_456",
                                    "expires_in": 3600,
                                },
                            )
                    if data and data.get("grant_type") == "refresh_token":
                        self.refresh_calls += 1
                        if refresh_network_error:
                            raise httpx.HTTPError("refresh network error")
                        if refresh_status != 200:
                            return httpx.Response(
                                refresh_status, json={"error": "expired"}
                            )
                        if refresh_missing_access:
                            return httpx.Response(200, json={})
                        body = {
                            "access_token": "parqet_access_refreshed",
                            "expires_in": 3600,
                        }
                        if not refresh_omit_rotated:
                            body["refresh_token"] = "parqet_refresh_rotated"
                        return httpx.Response(200, json=body)
                    return httpx.Response(400, json={"error": "invalid_grant"})

                if url.endswith("/performance"):
                    if perf_network_error:
                        raise httpx.HTTPError("performance endpoint unreachable")
                    if perf_status != 200:
                        return httpx.Response(perf_status, json={"detail": "perf err"})

                    interval_val = ((json or {}).get("interval") or {}).get("value")
                    if interval_val == "max":
                        holdings = (
                            []
                            if empty_perf_holdings
                            else [
                                {
                                    "id": "hold_etf_1",
                                    "asset": {
                                        "name": "Vanguard FTSE All-World UCITS ETF",
                                        "type": "security",
                                    },
                                    "position": {
                                        "shares": 150,
                                        "currentPrice": 120.0,
                                        "currentValue": 18000.0,
                                        "purchaseValue": 15000.0,
                                    },
                                },
                                {
                                    "id": "hold_dummy_asset",
                                    "asset": {"name": "Asset", "type": "security"},
                                    "position": {
                                        "currentValue": 999.0,
                                        "purchaseValue": 999.0,
                                    },
                                },
                                {
                                    "id": "hold_cash_1",
                                    "nickname": "Verrechnungskonto",
                                    "asset": {
                                        "name": "Verrechnungskonto",
                                        "type": "cash",
                                    },
                                    "position": {
                                        "currentValue": 2000.0,
                                        "purchaseValue": 2000.0,
                                    },
                                },
                            ]
                        )
                        valuation_field = (
                            numeric_valuation
                            if numeric_valuation is not None
                            else (
                                0.0
                                if empty_perf_holdings
                                else {"atIntervalEnd": 20000.0}
                            )
                        )
                        return httpx.Response(
                            200,
                            json={
                                "valuation": valuation_field,
                                "charts": [
                                    {
                                        "date": "2026-01-01",
                                        "values": {"history": 18000.0},
                                    },
                                    {
                                        "date": "2026-06-01",
                                        "values": {"history": 20000.0},
                                    },
                                ],
                                "holdings": holdings,
                            },
                        )
                    return httpx.Response(
                        200,
                        json={
                            "interval": {"start": "2026-01-01"},
                            "charts": [
                                {"date": "2026-01-01", "values": {"history": 19500.0}}
                            ],
                            "performance": {
                                "dividends": {
                                    "inInterval": {
                                        "gainGross": 300.0,
                                        "gainNet": 240.0,
                                        "taxes": 60.0,
                                    }
                                },
                                "unrealizedGains": {
                                    "inInterval": {"gainGross": 1500.0}
                                },
                                "realizedGains": {"inInterval": {"gainGross": 200.0}},
                                "fees": {"inInterval": {"fees": 15.0}},
                                "taxes": {"inInterval": {"taxes": 60.0}},
                            },
                        },
                    )
                return httpx.Response(404, json={"detail": "Unknown upstream"})

        return MockUpstreamClient()

    async def asyncSetUp(self):
        dashboard_app.CLIENT_ID = "123e4567-e89b-12d3-a456-426614174000"
        dashboard_app.CONFIGURED_REDIRECT_URI = ""
        dashboard_app.TRUST_PROXY_HEADERS = False
        dashboard_app.TOKEN_STORAGE_PATH = Path(_TMP_DIR.name) / "tokens.json"
        dashboard_app.clear_tokens()
        dashboard_app.pending_oauth_states.clear()
        self.upstream = self._build_mock_upstream()
        dashboard_app.app.state.http_client = self.upstream
        transport = httpx.ASGITransport(app=dashboard_app.app)
        self.client = httpx.AsyncClient(
            transport=transport, base_url="http://192.168.178.50:4444"
        )

    async def asyncTearDown(self):
        await self.client.aclose()
        dashboard_app.clear_tokens()
        dashboard_app.TRUST_PROXY_HEADERS = False
        dashboard_app.CONFIGURED_REDIRECT_URI = ""
        dashboard_app.CLIENT_ID = "123e4567-e89b-12d3-a456-426614174000"

    async def _complete_login(self):
        login_res = await self.client.get("/login")
        self.assertEqual(login_res.status_code, 200)
        self.assertIn(dashboard_app.OAUTH_STATE_COOKIE_NAME, login_res.cookies)

        match = re.search(
            r'href="(https://connect\.parqet\.com[^"]+)"', login_res.text
        )
        self.assertIsNotNone(match)
        auth_url = match.group(1).replace("&amp;", "&")
        parsed = urlparse(auth_url)
        qs = parse_qs(parsed.query)
        state = qs["state"][0]

        cb_res = await self.client.get(
            "/callback",
            params={"code": "valid_oauth_code", "state": state},
        )
        self.assertEqual(cb_res.status_code, 303)
        self.assertIn(dashboard_app.SESSION_COOKIE_NAME, self.client.cookies)

    async def test_client_id_config_validation_and_version_health(self):
        self.assertEqual(
            dashboard_app.load_app_version(Path("/nonexistent/VERSION")), "0.0.0-dev"
        )
        self.assertEqual(
            dashboard_app.load_app_version(dashboard_app.VERSION_FILE),
            dashboard_app.__version__,
        )
        self.assertEqual(dashboard_app.extract_asset_name({}), "")
        self.assertEqual(
            dashboard_app.extract_holding_value({"shares": 4, "price": 25.0}), 100.0
        )
        self.assertEqual(dashboard_app.extract_holding_value({}), 0.0)

        dashboard_app.validate_client_id_config("")
        dashboard_app.validate_client_id_config("not-a-valid-uuid")
        dashboard_app.validate_client_id_config("123e4567-e89b-12d3-a456-426614174000")

        health = await self.client.get("/health")
        self.assertEqual(health.status_code, 200)
        self.assertEqual(
            health.json(), {"status": "ok", "version": dashboard_app.__version__}
        )
        self.assertEqual(health.headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(health.headers.get("x-frame-options"), "DENY")
        self.assertEqual(health.headers.get("referrer-policy"), "no-referrer")

        root = await self.client.get("/")
        self.assertEqual(root.status_code, 200)
        csp = root.headers.get("content-security-policy", "")
        nonce_match = re.search(r"'nonce-([A-Za-z0-9+/=]+)'", csp)
        self.assertIsNotNone(nonce_match)
        nonce = nonce_match.group(1)
        self.assertIn(f'nonce="{nonce}"', root.text)
        script_src = [d for d in csp.split(";") if "script-src" in d][0]
        self.assertNotIn("unsafe-inline", script_src)

    async def test_middleware_non_http_passthrough_and_lifespan_and_lazy_client(self):
        # Non-HTTP ASGI scope passthrough
        called = False

        async def inner_app(scope, receive, send):
            nonlocal called
            called = True

        mw = dashboard_app.SecurityHeadersMiddleware(inner_app)
        await mw({"type": "lifespan"}, None, None)
        self.assertTrue(called)

        # Lifespan context manager initializes and closes real/shimmed AsyncClient
        dummy_app = types.SimpleNamespace(state=types.SimpleNamespace())
        async with dashboard_app.lifespan(dummy_app):
            self.assertIsNotNone(dummy_app.state.http_client)

        # Lazy client creation when app.state.http_client is None
        empty_app = types.SimpleNamespace(state=types.SimpleNamespace(http_client=None))
        dummy_req = types.SimpleNamespace(app=empty_app)
        lazy_client = dashboard_app.get_http_client(dummy_req)
        self.assertIsNotNone(lazy_client)
        await lazy_client.aclose()

        # CSP nonce fallback from scope when request.state lacks csp_nonce
        scope_only_req = types.SimpleNamespace(
            state=types.SimpleNamespace(),
            scope={"state": {"csp_nonce": "SCOPE_NONCE"}},
        )
        self.assertEqual(dashboard_app.get_csp_nonce(scope_only_req), "SCOPE_NONCE")
        # render_template without replacements
        raw_login = dashboard_app.render_template("login.html")
        self.assertIn("{{AUTH_URL}}", raw_login)

    async def test_token_persistence_edge_cases_and_os_errors(self):
        # Load when file missing
        dashboard_app.load_persisted_tokens()

        # Load corrupted JSON and non-dict JSON
        token_path = dashboard_app.TOKEN_STORAGE_PATH
        token_path.parent.mkdir(parents=True, exist_ok=True)
        token_path.write_text("{corrupted-json", encoding="utf-8")
        dashboard_app.load_persisted_tokens()
        token_path.write_text("[]", encoding="utf-8")
        dashboard_app.load_persisted_tokens()

        # Normal persist & reload
        await self._complete_login()
        self.assertTrue(token_path.is_file())
        self.assertEqual(stat.S_IMODE(token_path.stat().st_mode), 0o600)

        saved_hash = dashboard_app.auth_tokens["session_token_hash"]
        dashboard_app.auth_tokens["access_token"] = None
        dashboard_app.load_persisted_tokens()
        self.assertEqual(dashboard_app.auth_tokens["access_token"], "parqet_access_123")
        self.assertEqual(dashboard_app.auth_tokens["session_token_hash"], saved_hash)

        # chmod OSError and open OSError resilience in persist_tokens, unlink OSError in clear_tokens
        with patch("os.chmod", side_effect=OSError("chmod denied")):
            dashboard_app.persist_tokens()
        with patch("os.open", side_effect=OSError("read-only fs")):
            dashboard_app.persist_tokens()
        with patch.object(Path, "unlink", side_effect=OSError("unlink denied")):
            dashboard_app.clear_tokens()

    async def test_token_refresh_concurrency_and_failure_branches(self):
        await self._complete_login()

        # 1. Double-checked lock branch: while lock is held, token gets refreshed by first caller
        dashboard_app.auth_tokens["expires_at"] = time.time() - 10
        async with dashboard_app.token_refresh_lock:
            task = asyncio.create_task(dashboard_app.get_valid_token(self.upstream))
            await asyncio.sleep(0.01)
            dashboard_app.auth_tokens["access_token"] = "already_refreshed_token"
            dashboard_app.auth_tokens["expires_at"] = time.time() + 3600
        self.assertEqual(await task, "already_refreshed_token")
        self.assertEqual(self.upstream.refresh_calls, 0)

        # 2. Successful refresh WITH rotated refresh token
        dashboard_app.auth_tokens["expires_at"] = time.time() - 10
        res = await self.client.get("/api/portfolios")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(self.upstream.refresh_calls, 1)

        # 3. Successful refresh WITHOUT rotated refresh token
        dashboard_app.app.state.http_client = self._build_mock_upstream(
            refresh_omit_rotated=True
        )
        dashboard_app.auth_tokens["refresh_token"] = "parqet_refresh_456"
        dashboard_app.auth_tokens["expires_at"] = time.time() - 10
        self.assertEqual((await self.client.get("/api/portfolios")).status_code, 200)

        # 4. Refresh network error -> 502
        dashboard_app.app.state.http_client = self._build_mock_upstream(
            refresh_network_error=True
        )
        dashboard_app.auth_tokens["expires_at"] = time.time() - 10
        self.assertEqual((await self.client.get("/api/portfolios")).status_code, 502)

        # 5. Refresh missing access_token -> 401
        await self._complete_login()
        dashboard_app.app.state.http_client = self._build_mock_upstream(
            refresh_missing_access=True
        )
        dashboard_app.auth_tokens["expires_at"] = time.time() - 10
        self.assertEqual((await self.client.get("/api/portfolios")).status_code, 401)

        # 6. Refresh HTTP 400 -> 401
        dashboard_app.app.state.http_client = self._build_mock_upstream(
            refresh_status=400
        )
        await self._complete_login()
        dashboard_app.auth_tokens["expires_at"] = time.time() - 10
        self.assertEqual((await self.client.get("/api/portfolios")).status_code, 401)

        # 7. Expired access token with NO refresh_token -> 401
        await self._complete_login()
        dashboard_app.auth_tokens["refresh_token"] = None
        dashboard_app.auth_tokens["expires_at"] = time.time() - 10
        self.assertEqual((await self.client.get("/api/portfolios")).status_code, 401)

    async def test_login_and_callback_all_error_branches(self):
        # Missing CLIENT_ID on /login -> 500
        dashboard_app.CLIENT_ID = ""
        no_cid = await self.client.get("/login")
        self.assertEqual(no_cid.status_code, 500)
        dashboard_app.CLIENT_ID = "123e4567-e89b-12d3-a456-426614174000"

        # Explicit CONFIGURED_REDIRECT_URI branch
        dashboard_app.CONFIGURED_REDIRECT_URI = "https://my.pi.local/callback"
        cfg_login = await self.client.get("/login")
        self.assertIn("https://my.pi.local/callback", cfg_login.text)
        dashboard_app.CONFIGURED_REDIRECT_URI = ""

        # Expired pending state cleanup (> STATE_TTL_SECONDS)
        dashboard_app.pending_oauth_states["expired_state"] = {
            "code_verifier": "v",
            "redirect_uri": "http://localhost/callback",
            "browser_binding_hash": "h",
            "created_at": time.time() - dashboard_app.STATE_TTL_SECONDS - 100,
        }
        await self.client.get("/login")
        self.assertNotIn("expired_state", dashboard_app.pending_oauth_states)

        # OAuth provider returned ?error=access_denied
        err_cb = await self.client.get(
            "/callback",
            params={"error": "access_denied", "error_description": "User cancelled"},
        )
        self.assertEqual(err_cb.status_code, 400)

        # Missing state / unknown state
        self.assertEqual(
            (await self.client.get("/callback", params={"code": "c"})).status_code, 400
        )
        self.assertEqual(
            (
                await self.client.get(
                    "/callback", params={"code": "c", "state": "nonexistent"}
                )
            ).status_code,
            400,
        )

        # Missing browser cookie (Login CSRF)
        await self.client.get("/login")
        st = next(iter(dashboard_app.pending_oauth_states.keys()))
        self.client.cookies.clear()
        self.assertEqual(
            (
                await self.client.get("/callback", params={"code": "c", "state": st})
            ).status_code,
            400,
        )

        # Token exchange network error -> 502
        dashboard_app.app.state.http_client = self._build_mock_upstream(
            token_network_error=True
        )
        await self.client.get("/login")
        st = list(dashboard_app.pending_oauth_states.keys())[-1]
        self.assertEqual(
            (
                await self.client.get(
                    "/callback", params={"code": "valid_oauth_code", "state": st}
                )
            ).status_code,
            502,
        )

        # Token exchange HTTP 400 -> 400
        dashboard_app.app.state.http_client = self._build_mock_upstream(
            token_status=400
        )
        await self.client.get("/login")
        st = list(dashboard_app.pending_oauth_states.keys())[-1]
        self.assertEqual(
            (
                await self.client.get(
                    "/callback", params={"code": "valid_oauth_code", "state": st}
                )
            ).status_code,
            400,
        )

        # Token exchange missing access_token -> 400
        dashboard_app.app.state.http_client = self._build_mock_upstream(
            token_missing_access=True
        )
        await self.client.get("/login")
        st = list(dashboard_app.pending_oauth_states.keys())[-1]
        self.assertEqual(
            (
                await self.client.get(
                    "/callback", params={"code": "valid_oauth_code", "state": st}
                )
            ).status_code,
            400,
        )

        # Cap MAX_PENDING_STATES
        for _ in range(dashboard_app.MAX_PENDING_STATES + 5):
            await self.client.get("/login")
        self.assertLessEqual(
            len(dashboard_app.pending_oauth_states), dashboard_app.MAX_PENDING_STATES
        )

    async def test_host_header_injection_and_trusted_proxy_headers(self):
        res = await self.client.get(
            "/login", headers={"X-Forwarded-Host": "evil.attacker.tld"}
        )
        self.assertEqual(res.status_code, 200)
        self.assertNotIn("evil.attacker.tld", res.text)

        bad_host_res = await self.client.get(
            "/login", headers={"Host": "evil.com/path?x=1"}
        )
        self.assertEqual(bad_host_res.status_code, 400)

        dashboard_app.TRUST_PROXY_HEADERS = True
        proxy_res = await self.client.get(
            "/login",
            headers={
                "X-Next-Header": "ignored",
                "X-Forwarded-Proto": "https",
                "X-Forwarded-Host": "parqet.home.arpa",
            },
        )
        self.assertEqual(proxy_res.status_code, 200)
        self.assertIn("https://parqet.home.arpa/callback", proxy_res.text)
        self.assertIn("strict-transport-security", proxy_res.headers)

        # TRUST_PROXY_HEADERS=True without X-Forwarded-Proto header falls back to request scheme
        plain_proxy = await self.client.get("/login")
        self.assertEqual(plain_proxy.status_code, 200)

    async def test_api_endpoints_all_upstream_error_and_data_branches(self):
        await self._complete_login()

        # Unauthenticated LAN client blocked
        transport = httpx.ASGITransport(app=dashboard_app.app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://192.168.178.50:4444"
        ) as lan_intruder:
            self.assertEqual((await lan_intruder.get("/api/portfolios")).status_code, 401)

        # Default dict valuation + older YTD interest cutoff branch
        dashboard_app.app.state.http_client = self._build_mock_upstream()
        default_details = await self.client.get("/api/portfolio/port_1")
        self.assertEqual(default_details.status_code, 200)
        self.assertEqual(default_details.json()["valuation"], 20000.0)
        self.assertEqual(
            default_details.json()["ytd_performance"]["interest_gainGross"], 50.0
        )

        # Normal portfolio details + paginated YTD interest + numeric valuation
        dashboard_app.app.state.http_client = self._build_mock_upstream(
            numeric_valuation=20000.0, ytd_activities_mode="paginated"
        )
        details = await self.client.get("/api/portfolio/port_1")
        self.assertEqual(details.status_code, 200)
        body = details.json()
        self.assertEqual(body["valuation"], 20000.0)
        self.assertEqual(body["securities_value"], 18000.0)
        self.assertEqual(body["cash_value"], 2000.0)
        self.assertEqual(body["ytd_performance"]["interest_gainGross"], 50.0)

        # YTD interest empty & error modes + fallback holdings as dict and as list
        dashboard_app.app.state.http_client = self._build_mock_upstream(
            empty_perf_holdings=True,
            holdings_as_list=False,
            ytd_activities_mode="empty",
        )
        self.assertEqual(
            (await self.client.get("/api/portfolio/port_1")).json()["valuation"], 1000.0
        )

        dashboard_app.app.state.http_client = self._build_mock_upstream(
            empty_perf_holdings=True,
            holdings_as_list=True,
            ytd_activities_mode="error",
        )
        self.assertEqual(
            (await self.client.get("/api/portfolio/port_1")).json()["valuation"], 1000.0
        )

        # Empty performance response fallback (missing interval.start, missing gains, dict valuation fallback to 0.0)
        class MinimalPerfClient:
            async def post(self, url, json=None, headers=None, data=None):
                return httpx.Response(200, json={"valuation": {}, "holdings": []})

            async def get(self, url, headers=None):
                return httpx.Response(200, json={"activities": [], "holdings": []})

        dashboard_app.app.state.http_client = MinimalPerfClient()
        min_res = await self.client.get("/api/portfolio/port_1")
        self.assertEqual(min_res.status_code, 200)
        self.assertEqual(min_res.json()["valuation"], 0.0)

        # Cursor-paginated holding activities + upstream error branches (network, 500, 401)
        dashboard_app.app.state.http_client = self._build_mock_upstream()
        acts = await self.client.get(
            "/api/portfolio/port_1/holding/hold_etf_1/activities"
        )
        self.assertEqual(len(acts.json()["activities"]), 2)

        dashboard_app.app.state.http_client = self._build_mock_upstream(
            activities_network_error=True
        )
        self.assertEqual(
            (
                await self.client.get(
                    "/api/portfolio/port_1/holding/hold_etf_1/activities"
                )
            ).status_code,
            502,
        )

        dashboard_app.app.state.http_client = self._build_mock_upstream(
            activities_status=500
        )
        self.assertEqual(
            (
                await self.client.get(
                    "/api/portfolio/port_1/holding/hold_etf_1/activities"
                )
            ).status_code,
            502,
        )

        dashboard_app.app.state.http_client = self._build_mock_upstream(
            activities_status=401
        )
        self.assertEqual(
            (
                await self.client.get(
                    "/api/portfolio/port_1/holding/hold_etf_1/activities"
                )
            ).status_code,
            401,
        )

        # Re-login and test /api/portfolios error branches (network, 500, 401)
        dashboard_app.app.state.http_client = self._build_mock_upstream()
        await self._complete_login()

        dashboard_app.app.state.http_client = self._build_mock_upstream(
            portfolios_network_error=True
        )
        self.assertEqual((await self.client.get("/api/portfolios")).status_code, 502)

        dashboard_app.app.state.http_client = self._build_mock_upstream(
            portfolios_status=500
        )
        self.assertEqual((await self.client.get("/api/portfolios")).status_code, 502)

        dashboard_app.app.state.http_client = self._build_mock_upstream(
            portfolios_status=401
        )
        self.assertEqual((await self.client.get("/api/portfolios")).status_code, 401)

        # Re-login and test /api/portfolio/{id} & /performance error branches
        dashboard_app.app.state.http_client = self._build_mock_upstream()
        await self._complete_login()
        self.assertEqual(
            (
                await self.client.get(
                    "/api/portfolio/port_1/performance?interval=7d"
                )
            ).status_code,
            200,
        )
        self.assertEqual(
            (
                await self.client.get(
                    "/api/portfolio/port_1/performance?interval=invalid"
                )
            ).status_code,
            400,
        )
        self.assertEqual(
            (await self.client.get("/api/portfolio/bad$id!")).status_code, 400
        )

        dashboard_app.app.state.http_client = self._build_mock_upstream(
            perf_network_error=True
        )
        self.assertEqual(
            (await self.client.get("/api/portfolio/port_1")).status_code, 502
        )
        self.assertEqual(
            (
                await self.client.get(
                    "/api/portfolio/port_1/performance?interval=max"
                )
            ).status_code,
            502,
        )

        dashboard_app.app.state.http_client = self._build_mock_upstream(perf_status=500)
        self.assertEqual(
            (
                await self.client.get(
                    "/api/portfolio/port_1/performance?interval=max"
                )
            ).status_code,
            502,
        )

        dashboard_app.app.state.http_client = self._build_mock_upstream(perf_status=401)
        self.assertEqual(
            (await self.client.get("/api/portfolio/port_1")).status_code, 401
        )
        dashboard_app.app.state.http_client = self._build_mock_upstream()
        await self._complete_login()
        dashboard_app.app.state.http_client = self._build_mock_upstream(perf_status=401)
        self.assertEqual(
            (
                await self.client.get(
                    "/api/portfolio/port_1/performance?interval=max"
                )
            ).status_code,
            401,
        )

    async def test_logout_csrf_and_method_protection(self):
        await self._complete_login()

        get_logout = await self.client.get("/logout")
        self.assertEqual(get_logout.status_code, 405)
        self.assertEqual(get_logout.headers.get("allow"), "POST")

        csrf_logout = await self.client.post(
            "/logout", headers={"Origin": "https://malicious.example"}
        )
        self.assertEqual(csrf_logout.status_code, 403)

        # POST without Origin header (e.g. strict Referrer-Policy: no-referrer) allowed with valid session cookie
        ok_logout = await self.client.post("/logout")
        self.assertEqual(ok_logout.status_code, 303)
        self.assertEqual((await self.client.get("/api/portfolios")).status_code, 401)

        # Also verify POST with matching Origin header (and behind TRUST_PROXY_HEADERS) succeeds
        await self._complete_login()
        dashboard_app.TRUST_PROXY_HEADERS = True
        ok_origin_logout = await self.client.post(
            "/logout",
            headers={
                "Origin": "https://parqet.home.arpa",
                "X-Forwarded-Host": "parqet.home.arpa",
            },
        )
        self.assertEqual(ok_origin_logout.status_code, 303)


if __name__ == "__main__":
    unittest.main()
