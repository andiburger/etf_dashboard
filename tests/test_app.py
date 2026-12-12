import os
from pathlib import Path
import re
import stat
import tempfile
import time
import unittest
from urllib.parse import parse_qs, urlparse

try:
    import httpx
    import starlette  # noqa: F401

    HAS_ASGI_DEPS = True
except ModuleNotFoundError:
    if os.getenv("CI", "").lower() == "true":
        raise
    HAS_ASGI_DEPS = False

if HAS_ASGI_DEPS:
    _TMP_DIR = tempfile.TemporaryDirectory()
    os.environ["PARQET_CLIENT_ID"] = "123e4567-e89b-12d3-a456-426614174000"
    os.environ.pop("REDIRECT_URI", None)
    os.environ["TRUST_PROXY_HEADERS"] = "false"
    os.environ["TOKEN_STORAGE_PATH"] = str(Path(_TMP_DIR.name) / "tokens.json")

    import app as dashboard_app


@unittest.skipUnless(HAS_ASGI_DEPS, "Requires starlette and httpx installed")
class DashboardSecurityAndApiTests(unittest.IsolatedAsyncioTestCase):
    """End-to-end PyUnit suite for ASGI routes, OAuth PKCE, CSRF, token refresh, and analytics."""

    def _build_mock_upstream(self, empty_perf_holdings: bool = False):
        class MockUpstreamClient:
            def __init__(self) -> None:
                self.refresh_calls = 0

            async def get(self, url: str, headers: dict | None = None):
                if url.endswith("/portfolios"):
                    return httpx.Response(
                        200,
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
                    return httpx.Response(
                        200,
                        json={
                            "holdings": [
                                {
                                    "id": "hold_fallback_1",
                                    "asset": {"name": "Fallback World ETF", "type": "security"},
                                    "position": {
                                        "shares": 10,
                                        "currentPrice": 100.0,
                                        "currentValue": 1000.0,
                                        "purchaseValue": 800.0,
                                    },
                                }
                            ]
                        },
                    )
                if "/activities" in url:
                    if "holdingId=" in url:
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
                            ]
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
                        if data.get("refresh_token") == "parqet_refresh_456":
                            return httpx.Response(
                                200,
                                json={
                                    "access_token": "parqet_access_refreshed",
                                    "refresh_token": "parqet_refresh_rotated",
                                    "expires_in": 3600,
                                },
                            )
                    return httpx.Response(400, json={"error": "invalid_grant"})

                if url.endswith("/performance"):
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
                        return httpx.Response(
                            200,
                            json={
                                "valuation": (
                                    0.0
                                    if empty_perf_holdings
                                    else {"atIntervalEnd": 20000.0}
                                ),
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
        dashboard_app.TRUST_PROXY_HEADERS = False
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
        self.assertEqual(
            qs["redirect_uri"][0], "http://192.168.178.50:4444/callback"
        )
        state = qs["state"][0]

        cb_res = await self.client.get(
            "/callback",
            params={"code": "valid_oauth_code", "state": state},
        )
        self.assertEqual(cb_res.status_code, 303)
        self.assertIn(dashboard_app.SESSION_COOKIE_NAME, self.client.cookies)

    async def test_health_and_security_headers_and_csp_nonce(self):
        health = await self.client.get("/health")
        self.assertEqual(health.status_code, 200)
        self.assertEqual(health.json(), {"status": "ok"})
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
        self.assertNotIn("{{CSP_NONCE}}", root.text)
        script_src = [d for d in csp.split(";") if "script-src" in d][0]
        self.assertNotIn("unsafe-inline", script_src)

    async def test_token_persistence_permissions_and_reload(self):
        await self._complete_login()
        token_path = dashboard_app.TOKEN_STORAGE_PATH
        self.assertTrue(token_path.is_file())
        mode = stat.S_IMODE(token_path.stat().st_mode)
        self.assertEqual(mode, 0o600)

        saved_hash = dashboard_app.auth_tokens["session_token_hash"]
        dashboard_app.auth_tokens["access_token"] = None
        dashboard_app.auth_tokens["session_token_hash"] = None
        dashboard_app.load_persisted_tokens()
        self.assertEqual(dashboard_app.auth_tokens["access_token"], "parqet_access_123")
        self.assertEqual(dashboard_app.auth_tokens["session_token_hash"], saved_hash)

    async def test_automatic_refresh_token_rotation_when_expired(self):
        await self._complete_login()
        dashboard_app.auth_tokens["expires_at"] = time.time() - 10

        res = await self.client.get("/api/portfolios")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(self.upstream.refresh_calls, 1)
        self.assertEqual(
            dashboard_app.auth_tokens["access_token"], "parqet_access_refreshed"
        )
        self.assertEqual(
            dashboard_app.auth_tokens["refresh_token"], "parqet_refresh_rotated"
        )

    async def test_unauthenticated_api_blocked_even_when_server_has_tokens(self):
        await self._complete_login()

        transport = httpx.ASGITransport(app=dashboard_app.app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://192.168.178.50:4444"
        ) as lan_intruder:
            res = await lan_intruder.get("/api/portfolios")
            self.assertEqual(res.status_code, 401)

    async def test_oauth_csrf_cookie_binding_and_pending_state_cap(self):
        res_no_state = await self.client.get("/callback", params={"code": "abc"})
        self.assertEqual(res_no_state.status_code, 400)

        await self.client.get("/login")
        state = next(iter(dashboard_app.pending_oauth_states.keys()))
        self.client.cookies.clear()
        res_no_cookie = await self.client.get(
            "/callback", params={"code": "valid_oauth_code", "state": state}
        )
        self.assertEqual(res_no_cookie.status_code, 400)

        # Verify pending state memory cap (MAX_PENDING_STATES)
        for _ in range(dashboard_app.MAX_PENDING_STATES + 10):
            await self.client.get("/login")
        self.assertLessEqual(
            len(dashboard_app.pending_oauth_states), dashboard_app.MAX_PENDING_STATES
        )

    async def test_host_header_injection_and_trusted_proxy_headers(self):
        # Untrusted proxy headers ignored by default
        res = await self.client.get(
            "/login", headers={"X-Forwarded-Host": "evil.attacker.tld"}
        )
        self.assertEqual(res.status_code, 200)
        self.assertNotIn("evil.attacker.tld", res.text)

        # Malformed Host header rejected
        bad_host_res = await self.client.get(
            "/login", headers={"Host": "evil.com/path?x=1"}
        )
        self.assertEqual(bad_host_res.status_code, 400)

        # Trusted reverse proxy mode honors X-Forwarded-Proto & X-Forwarded-Host + emits HSTS
        dashboard_app.TRUST_PROXY_HEADERS = True
        proxy_res = await self.client.get(
            "/login",
            headers={
                "X-Forwarded-Proto": "https",
                "X-Forwarded-Host": "parqet.home.arpa",
            },
        )
        self.assertEqual(proxy_res.status_code, 200)
        self.assertIn("https://parqet.home.arpa/callback", proxy_res.text)
        self.assertIn("strict-transport-security", proxy_res.headers)

    async def test_authenticated_portfolio_analytics_pagination_and_validation(self):
        await self._complete_login()

        details = await self.client.get("/api/portfolio/port_1")
        self.assertEqual(details.status_code, 200)
        body = details.json()
        self.assertEqual(body["valuation"], 20000.0)
        self.assertEqual(body["securities_value"], 18000.0)
        self.assertEqual(body["cash_value"], 2000.0)
        self.assertEqual(body["unrealizedGains"]["total"], 3000.0)
        # Only 2026 interest (50.0) counted, 2025 interest (999.0) excluded
        self.assertEqual(body["ytd_performance"]["interest_gainGross"], 50.0)
        self.assertEqual(body["ytd_performance"]["gross_profit"], 2050.0)
        self.assertEqual(body["ytd_performance"]["net_profit"], 1975.0)

        # Cursor-paginated holding activities (2 pages merged)
        acts = await self.client.get(
            "/api/portfolio/port_1/holding/hold_etf_1/activities"
        )
        self.assertEqual(acts.status_code, 200)
        self.assertEqual(len(acts.json()["activities"]), 2)

        # Performance interval series
        perf = await self.client.get(
            "/api/portfolio/port_1/performance?interval=7d"
        )
        self.assertEqual(perf.status_code, 200)
        self.assertTrue(len(perf.json()["charts"]) >= 1)

        # Fallback /holdings endpoint when /performance omits holdings
        dashboard_app.app.state.http_client = self._build_mock_upstream(
            empty_perf_holdings=True
        )
        fallback_details = await self.client.get("/api/portfolio/port_1")
        self.assertEqual(fallback_details.status_code, 200)
        self.assertEqual(fallback_details.json()["valuation"], 1000.0)

        # Invalid interval & invalid ID rejected with 400
        bad_interval = await self.client.get(
            "/api/portfolio/port_1/performance?interval=invalid"
        )
        self.assertEqual(bad_interval.status_code, 400)
        bad_id = await self.client.get("/api/portfolio/bad$id!")
        self.assertEqual(bad_id.status_code, 400)

    async def test_logout_csrf_and_method_protection(self):
        await self._complete_login()

        get_logout = await self.client.get("/logout")
        self.assertEqual(get_logout.status_code, 405)
        self.assertEqual(get_logout.headers.get("allow"), "POST")

        csrf_logout = await self.client.post(
            "/logout", headers={"Origin": "https://malicious.example"}
        )
        self.assertEqual(csrf_logout.status_code, 403)

        ok_logout = await self.client.post(
            "/logout", headers={"Origin": "http://192.168.178.50:4444"}
        )
        self.assertEqual(ok_logout.status_code, 303)

        after = await self.client.get("/api/portfolios")
        self.assertEqual(after.status_code, 401)


if __name__ == "__main__":
    unittest.main()
