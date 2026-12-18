import asyncio
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import struct
import tempfile
import time
import types
import unittest
from urllib.parse import parse_qs, urlparse

if os.getenv("CI", "").lower() != "true":
    from tests._local_asgi_shim import install_shims_if_needed

    install_shims_if_needed()

import httpx  # noqa: E402

import auth_crypto as ac  # noqa: E402
from tests.test_crypto_and_db import (  # noqa: E402
    RSA_E,
    RSA_N,
    cbor_encode,
    encode_der_ecdsa,
    p256_sign_raw,
    rsa_sign_rs256,
)

_TMP_DIR = tempfile.TemporaryDirectory()
os.environ["PARQET_CLIENT_ID"] = "123e4567-e89b-12d3-a456-426614174000"
os.environ.pop("REDIRECT_URI", None)
os.environ["TRUST_PROXY_HEADERS"] = "false"
os.environ["DATA_DIR"] = _TMP_DIR.name
os.environ["DB_PATH"] = str(Path(_TMP_DIR.name) / "dashboard.db")
os.environ["MASTER_KEY_PATH"] = str(Path(_TMP_DIR.name) / ".master.key")

import app as dashboard_app  # noqa: E402


class DashboardMultiUserAndSecurityTests(unittest.IsolatedAsyncioTestCase):
    """End-to-end PyUnit suite covering accounts, Passkeys, OIDC SSO, Settings, and Parqet APIs."""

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
        oidc_disc_status: int = 200,
        oidc_disc_network_error: bool = False,
        oidc_token_status: int = 200,
        oidc_token_network_error: bool = False,
        oidc_omit_id_token: bool = False,
        oidc_invalid_id_token: bool = False,
        oidc_nonce_holder: dict | None = None,
        oidc_omit_email_in_jwt: bool = False,
        oidc_userinfo_network_error: bool = False,
    ):
        class MockUpstreamClient:
            def __init__(self) -> None:
                self.refresh_calls = 0

            async def get(self, url: str, headers: dict | None = None):
                if "/.well-known/openid-configuration" in url:
                    if oidc_disc_network_error:
                        raise httpx.HTTPError("oidc discovery unreachable")
                    if oidc_disc_status != 200:
                        return httpx.Response(oidc_disc_status, json={})
                    return httpx.Response(
                        200,
                        json={
                            "issuer": "https://sso.example.com",
                            "authorization_endpoint": "https://sso.example.com/authorize",
                            "token_endpoint": "https://sso.example.com/token",
                            "jwks_uri": "https://sso.example.com/jwks",
                            "userinfo_endpoint": "https://sso.example.com/userinfo",
                        },
                    )
                if url == "https://sso.example.com/jwks":
                    return httpx.Response(
                        200,
                        json={
                            "keys": [
                                {
                                    "kty": "RSA",
                                    "kid": "k1",
                                    "n": ac.b64url_encode(RSA_N.to_bytes(256, "big")),
                                    "e": ac.b64url_encode(RSA_E.to_bytes(3, "big")),
                                }
                            ]
                        },
                    )
                if url == "https://sso.example.com/userinfo":
                    if oidc_userinfo_network_error:
                        raise httpx.HTTPError("userinfo down")
                    return httpx.Response(
                        200,
                        json={
                            "email": "admin@example.com",
                            "preferred_username": "admin",
                        },
                    )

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
                            return httpx.Response(activities_status, json={"detail": "err"})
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
                                        {"type": "interest", "amount": 10.0},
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

                    if "cursor=unused_since_older_reached" in url:
                        return httpx.Response(
                            200, json={"activities": [], "cursor": None}
                        )
                    return httpx.Response(
                        200,
                        json={
                            "activities": [
                                "skip_non_dict",
                                {
                                    "id": "act_int_1",
                                    "datetime": "2026-03-10T10:00:00Z",
                                    "type": "interest",
                                    "amount": 50.0,
                                    "amountNet": 50.0,
                                },
                                {
                                    "id": "act_div_1",
                                    "datetime": "2026-03-05T10:00:00Z",
                                    "type": "dividend",
                                    "asset": {"name": "Vanguard FTSE All-World", "isin": "IE00BK5BQT80"},
                                    "amount": 80.0,
                                    "tax": 12.0,
                                },
                                {
                                    "id": "act_buy_1",
                                    "datetime": "2025-12-01T10:00:00Z",
                                    "type": "buy",
                                    "asset": {"name": "Vanguard FTSE All-World", "isin": "IE00BK5BQT80"},
                                    "shares": 4,
                                    "price": 100.0,
                                    "fee": 1.5,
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
                if url == "https://sso.example.com/token":
                    if oidc_token_network_error:
                        raise httpx.HTTPError("oidc token network err")
                    if oidc_token_status != 200:
                        return httpx.Response(oidc_token_status, json={"error": "bad"})
                    if oidc_omit_id_token:
                        return httpx.Response(200, json={"access_token": "oidc_acc"})
                    if oidc_invalid_id_token:
                        return httpx.Response(200, json={"id_token": "invalid.jwt"})
                    nonce_val = (oidc_nonce_holder or {}).get("nonce", "")
                    claims = {
                        "iss": "https://sso.example.com",
                        "aud": "oidc-client-1",
                        "exp": time.time() + 300,
                        "nonce": nonce_val,
                        "sub": (oidc_nonce_holder or {}).get("sub", "oidc-sub-admin"),
                    }
                    if not oidc_omit_email_in_jwt:
                        claims["email"] = (oidc_nonce_holder or {}).get(
                            "email", "admin@example.com"
                        )
                    import json as _j

                    hb = ac.b64url_encode(_j.dumps({"alg": "RS256", "kid": "k1"}).encode())
                    pb = ac.b64url_encode(_j.dumps(claims).encode())
                    sig = rsa_sign_rs256(f"{hb}.{pb}".encode("ascii"))
                    return httpx.Response(
                        200,
                        json={
                            "access_token": "oidc_acc_1",
                            "id_token": f"{hb}.{pb}.{ac.b64url_encode(sig)}",
                        },
                    )

                if url == dashboard_app.TOKEN_URL:
                    if data and data.get("grant_type") == "authorization_code":
                        if token_network_error:
                            raise httpx.HTTPError("token endpoint down")
                        if token_status != 200:
                            return httpx.Response(token_status, json={"error": "invalid"})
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
                            return httpx.Response(refresh_status, json={"error": "exp"})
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
                                    }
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
                                "unrealizedGains": {"inInterval": {"gainGross": 1500.0}},
                                "realizedGains": {"inInterval": {"gainGross": 200.0}},
                                "fees": {"inInterval": {"fees": 15.0}},
                                "taxes": {"inInterval": {"taxes": 60.0}},
                            },
                        },
                    )
                return httpx.Response(404, json={"detail": "Unknown upstream"})

        return MockUpstreamClient()

    async def asyncSetUp(self):
        self._case_tmp = tempfile.TemporaryDirectory()
        db_file = Path(self._case_tmp.name) / "dashboard.db"
        dashboard_app.database = dashboard_app.Database(db_file, dashboard_app.master_key)
        dashboard_app.database.init_db()
        dashboard_app.DEFAULT_PARQET_CLIENT_ID = "123e4567-e89b-12d3-a456-426614174000"
        dashboard_app.CONFIGURED_REDIRECT_URI = ""
        dashboard_app.TRUST_PROXY_HEADERS = False
        dashboard_app.pending_oauth_states.clear()
        dashboard_app.pending_oidc_states.clear()
        dashboard_app.pending_webauthn_challenges.clear()
        dashboard_app.failed_login_attempts.clear()

        self.upstream = self._build_mock_upstream()
        dashboard_app.app.state.http_client = self.upstream
        transport = httpx.ASGITransport(app=dashboard_app.app)
        self.client = httpx.AsyncClient(
            transport=transport, base_url="http://192.168.178.50:4444"
        )

    async def asyncTearDown(self):
        await self.client.aclose()
        self._case_tmp.cleanup()
        dashboard_app.TRUST_PROXY_HEADERS = False
        dashboard_app.CONFIGURED_REDIRECT_URI = ""
        dashboard_app.DEFAULT_PARQET_CLIENT_ID = "123e4567-e89b-12d3-a456-426614174000"

    async def _register_admin_and_connect_parqet(self):
        reg_res = await self.client.post(
            "/api/auth/register",
            json={
                "username": "admin",
                "password": "AdminPassword123!",
                "email": "admin@example.com",
            },
        )
        self.assertEqual(reg_res.status_code, 201)
        self.assertTrue(reg_res.json()["user"]["is_admin"])

        conn_res = await self.client.get("/parqet/connect")
        self.assertEqual(conn_res.status_code, 303)
        loc = conn_res.headers["location"]
        qs = parse_qs(urlparse(loc).query)
        state = qs["state"][0]

        cb_res = await self.client.get(
            "/callback", params={"code": "valid_oauth_code", "state": state}
        )
        self.assertEqual(cb_res.status_code, 303)

    async def test_initial_setup_registration_login_rate_limit_and_headers(self):
        self.assertEqual(
            dashboard_app.load_app_version(Path("/nonexistent/VERSION")), "0.0.0-dev"
        )
        dashboard_app.validate_client_id_config("bad-uuid")
        dashboard_app.validate_client_id_config("123e4567-e89b-12d3-a456-426614174000")
        self.assertEqual(dashboard_app.extract_asset_name({}), "")
        self.assertEqual(
            dashboard_app.extract_holding_value({"shares": 4, "price": 25.0}), 100.0
        )
        self.assertEqual(dashboard_app.extract_holding_value({}), 0.0)

        # Bounded state map TTL pruning & MAX_PENDING_STATES eviction
        sample_map = {
            "expired": {"created_at": time.time() - 9999},
            **{f"k{i}": {"created_at": time.time() + i} for i in range(dashboard_app.MAX_PENDING_STATES + 3)},
        }
        dashboard_app._prune_bounded_map(sample_map, 60)
        self.assertNotIn("expired", sample_map)
        self.assertLess(len(sample_map), dashboard_app.MAX_PENDING_STATES)

        # Unauthenticated / redirects to /login
        root_unauth = await self.client.get("/")
        self.assertEqual(root_unauth.status_code, 303)

        health = await self.client.get("/health")
        self.assertEqual(health.status_code, 200)
        self.assertEqual(health.json()["version"], dashboard_app.__version__)

        i18n_js = await self.client.get("/static/i18n.js")
        self.assertEqual(i18n_js.status_code, 200)
        self.assertIn("application/javascript", i18n_js.headers.get("content-type", ""))
        self.assertIn("ParqetI18n", i18n_js.text)

        login_html = await self.client.get("/login")
        self.assertEqual(login_html.status_code, 200)
        csp = login_html.headers.get("content-security-policy", "")
        self.assertIn("nonce-", csp)
        self.assertIn("publickey-credentials-get=(self)", login_html.headers.get("permissions-policy", ""))

        pub_cfg = (await self.client.get("/api/auth/public-config")).json()
        self.assertTrue(pub_cfg["needs_setup"])
        self.assertTrue(pub_cfg["allow_registration"])

        # Validation errors on register & malformed JSON
        self.assertEqual(
            (await self.client.post("/api/auth/register", data="not-json")).status_code,
            400,
        )
        self.assertEqual(
            (await self.client.request("POST", "/api/auth/register", data="[1,2]")).status_code,
            400,
        )
        self.assertEqual(
            (
                await self.client.post(
                    "/api/auth/register", json={"username": "a!", "password": "Password123"}
                )
            ).status_code,
            400,
        )
        self.assertEqual(
            (
                await self.client.post(
                    "/api/auth/register", json={"username": "validuser", "password": "short"}
                )
            ).status_code,
            400,
        )

        # Register initial admin with language preference
        reg = await self.client.post(
            "/api/auth/register",
            json={
                "username": "admin",
                "password": "AdminPassword123!",
                "email": "admin@example.com",
                "language": "en",
            },
        )
        self.assertEqual(reg.status_code, 201)
        self.assertEqual((await self.client.get("/api/user/me")).json()["user"]["language"], "en")

        # Update language preference via /api/user/settings (valid & unsupported)
        self.assertEqual(
            (await self.client.put("/api/user/settings", json={"language": "xx"})).status_code,
            400,
        )
        self.assertEqual(
            (await self.client.put("/api/user/settings", json={"language": "fr"})).status_code,
            200,
        )
        self.assertEqual((await self.client.get("/api/user/me")).json()["user"]["language"], "fr")

        # Authenticated /login redirects to /; / renders dashboard
        self.assertEqual((await self.client.get("/login")).status_code, 303)
        self.assertEqual((await self.client.get("/")).status_code, 200)

        # 2nd public registration now blocked (403)
        transport = httpx.ASGITransport(app=dashboard_app.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://192.168.178.50:4444") as anon:
            self.assertEqual(
                (
                    await anon.post(
                        "/api/auth/register",
                        json={"username": "second", "password": "Password123!"},
                    )
                ).status_code,
                403,
            )
            # Duplicate username when admin enables registration -> 409
            await self.client.put("/api/admin/settings", json={"allow_registration": True})
            self.assertEqual(
                (
                    await anon.post(
                        "/api/auth/register",
                        json={"username": "admin", "password": "Password123!"},
                    )
                ).status_code,
                409,
            )

            # Password login empty, wrong password, rate limit (429), and valid login
            self.assertEqual(
                (await anon.post("/api/auth/login", json={"username": "", "password": ""})).status_code,
                400,
            )
            for _ in range(dashboard_app.LOGIN_RATE_MAX_FAILURES):
                self.assertEqual(
                    (
                        await anon.post(
                            "/api/auth/login",
                            json={"username": "admin", "password": "wrong"},
                        )
                    ).status_code,
                    401,
                )
            self.assertEqual(
                (
                    await anon.post(
                        "/api/auth/login",
                        json={"username": "admin", "password": "AdminPassword123!"},
                    )
                ).status_code,
                429,
            )
            dashboard_app.failed_login_attempts.clear()
            ok_login = await anon.post(
                "/api/auth/login",
                json={"username": "admin", "password": "AdminPassword123!"},
            )
            self.assertEqual(ok_login.status_code, 200)

    async def test_webauthn_passkey_registration_login_and_management(self):
        await self._register_admin_and_connect_parqet()

        opt_res = await self.client.post("/api/auth/passkeys/register/options")
        self.assertEqual(opt_res.status_code, 200)
        opt = opt_res.json()
        challenge = opt["publicKey"]["challenge"]
        challenge_id = opt["challenge_id"]
        rp_id = opt["publicKey"]["rp"]["id"]
        origin = "http://192.168.178.50:4444"
        rp_hash = hashlib.sha256(rp_id.encode()).digest()

        # Generate real P-256 keypair and build valid WebAuthn attestationObject
        priv = secrets.randbelow(ac.P256_N - 1) + 1
        pub = ac._p256_mul(priv, (ac.P256_GX, ac.P256_GY))
        assert pub is not None
        cose_key = {
            1: 2,
            3: -7,
            -1: 1,
            -2: pub[0].to_bytes(32, "big"),
            -3: pub[1].to_bytes(32, "big"),
        }
        raw_cred_id = b"touch-id-credential-1"
        cred_id_b64 = ac.b64url_encode(raw_cred_id)
        auth_data = (
            rp_hash
            + bytes([0x45])
            + struct.pack(">I", 1)
            + (b"\x00" * 16)
            + struct.pack(">H", len(raw_cred_id))
            + raw_cred_id
            + cbor_encode(cose_key)
        )
        att_b64 = ac.b64url_encode(cbor_encode({"fmt": "none", "authData": auth_data}))
        cd_reg_b64 = ac.b64url_encode(
            json.dumps(
                {"type": "webauthn.create", "challenge": challenge, "origin": origin}
            ).encode()
        )

        # Invalid challenge_id & malformed credential branches
        self.assertEqual(
            (
                await self.client.post(
                    "/api/auth/passkeys/register/verify", json={"challenge_id": "bad"}
                )
            ).status_code,
            400,
        )
        ver_res = await self.client.post(
            "/api/auth/passkeys/register/verify",
            json={
                "challenge_id": challenge_id,
                "name": "MacBook Touch ID",
                "credential": {
                    "id": cred_id_b64,
                    "response": {
                        "attestationObject": att_b64,
                        "clientDataJSON": cd_reg_b64,
                    },
                },
            },
        )
        self.assertEqual(ver_res.status_code, 201)
        pk_db_id = ver_res.json()["passkey"]["id"]

        # Duplicate credential_id rejected with 409; invalid attestation rejected with 400
        opt2 = (await self.client.post("/api/auth/passkeys/register/options")).json()
        self.assertEqual(len(opt2["publicKey"]["excludeCredentials"]), 1)
        cd_reg2 = ac.b64url_encode(
            json.dumps(
                {
                    "type": "webauthn.create",
                    "challenge": opt2["publicKey"]["challenge"],
                    "origin": origin,
                }
            ).encode()
        )
        self.assertEqual(
            (
                await self.client.post(
                    "/api/auth/passkeys/register/verify",
                    json={
                        "challenge_id": opt2["challenge_id"],
                        "credential": {
                            "id": cred_id_b64,
                            "response": {
                                "attestationObject": att_b64,
                                "clientDataJSON": cd_reg2,
                            },
                        },
                    },
                )
            ).status_code,
            409,
        )

        opt3 = (await self.client.post("/api/auth/passkeys/register/options")).json()
        self.assertEqual(
            (
                await self.client.post(
                    "/api/auth/passkeys/register/verify",
                    json={"challenge_id": opt3["challenge_id"], "credential": "bad"},
                )
            ).status_code,
            400,
        )
        opt4 = (await self.client.post("/api/auth/passkeys/register/options")).json()
        self.assertEqual(
            (
                await self.client.post(
                    "/api/auth/passkeys/register/verify",
                    json={
                        "challenge_id": opt4["challenge_id"],
                        "credential": {
                            "response": {
                                "attestationObject": att_b64,
                                "clientDataJSON": cd_reg_b64,  # mismatched challenge
                            }
                        },
                    },
                )
            ).status_code,
            400,
        )

        # Authenticate via Passkey / Touch ID in a fresh anonymous client
        transport = httpx.ASGITransport(app=dashboard_app.app)
        async with httpx.AsyncClient(transport=transport, base_url=origin) as pk_client:
            l_opt = (
                await pk_client.post(
                    "/api/auth/passkeys/login/options", json={"username": "admin"}
                )
            ).json()
            self.assertEqual(len(l_opt["publicKey"]["allowCredentials"]), 1)

            cd_get = json.dumps(
                {
                    "type": "webauthn.get",
                    "challenge": l_opt["publicKey"]["challenge"],
                    "origin": origin,
                }
            ).encode()
            ad_get = rp_hash + bytes([0x05]) + struct.pack(">I", 2)
            r, s = p256_sign_raw(priv, ad_get + hashlib.sha256(cd_get).digest())

            ok_pk_login = await pk_client.post(
                "/api/auth/passkeys/login/verify",
                json={
                    "challenge_id": l_opt["challenge_id"],
                    "credential": {
                        "id": cred_id_b64,
                        "response": {
                            "authenticatorData": ac.b64url_encode(ad_get),
                            "clientDataJSON": ac.b64url_encode(cd_get),
                            "signature": ac.b64url_encode(encode_der_ecdsa(r, s)),
                        },
                    },
                },
            )
            self.assertEqual(ok_pk_login.status_code, 200)
            self.assertEqual((await pk_client.get("/api/user/me")).status_code, 200)

            # Error branches on passkey login verify
            self.assertEqual(
                (
                    await pk_client.post(
                        "/api/auth/passkeys/login/verify", json={"challenge_id": "bad"}
                    )
                ).status_code,
                400,
            )
            lo_bad1 = (await pk_client.post("/api/auth/passkeys/login/options", json={})).json()
            self.assertEqual(
                (
                    await pk_client.post(
                        "/api/auth/passkeys/login/verify",
                        json={"challenge_id": lo_bad1["challenge_id"], "credential": "bad"},
                    )
                ).status_code,
                400,
            )
            lo_bad2 = (await pk_client.post("/api/auth/passkeys/login/options", json={})).json()
            self.assertEqual(
                (
                    await pk_client.post(
                        "/api/auth/passkeys/login/verify",
                        json={
                            "challenge_id": lo_bad2["challenge_id"],
                            "credential": {"id": "unknown", "response": {}},
                        },
                    )
                ).status_code,
                401,
            )

            # Bad signature -> 401
            lo_bad3 = (await pk_client.post("/api/auth/passkeys/login/options", json={})).json()
            self.assertEqual(
                (
                    await pk_client.post(
                        "/api/auth/passkeys/login/verify",
                        json={
                            "challenge_id": lo_bad3["challenge_id"],
                            "credential": {
                                "id": cred_id_b64,
                                "response": {
                                    "authenticatorData": ac.b64url_encode(ad_get),
                                    "clientDataJSON": ac.b64url_encode(cd_get),
                                    "signature": ac.b64url_encode(encode_der_ecdsa(1, 1)),
                                },
                            },
                        },
                    )
                ).status_code,
                401,
            )

            # Disable passkeys in user settings -> passkey login blocked with 403
            await self.client.put("/api/user/settings", json={"passkey_enabled": False})
            lo_dis = (await pk_client.post("/api/auth/passkeys/login/options", json={})).json()
            self.assertEqual(
                (
                    await pk_client.post(
                        "/api/auth/passkeys/login/verify",
                        json={
                            "challenge_id": lo_dis["challenge_id"],
                            "credential": {"id": cred_id_b64, "response": {}},
                        },
                    )
                ).status_code,
                403,
            )

        # Delete passkey validation & cleanup
        self.assertEqual(
            (await self.client.delete("/api/auth/passkeys/notnum")).status_code, 400
        )
        self.assertEqual(
            (await self.client.delete("/api/auth/passkeys/9999")).status_code, 404
        )
        self.assertEqual(
            (await self.client.delete(f"/api/auth/passkeys/{pk_db_id}")).status_code,
            200,
        )

    async def test_oidc_sso_flow_and_user_admin_settings(self):
        await self._register_admin_and_connect_parqet()

        # OIDC login before enabling -> 400 error page
        self.assertEqual((await self.client.get("/auth/oidc/login")).status_code, 400)

        # Admin configures OIDC (rejects non-https issuer!)
        self.assertEqual(
            (
                await self.client.put(
                    "/api/admin/settings",
                    json={"oidc_issuer_url": "http://insecure.local"},
                )
            ).status_code,
            400,
        )
        adm_res = await self.client.put(
            "/api/admin/settings",
            json={
                "oidc_enabled": True,
                "oidc_provider_name": "Authentik",
                "oidc_issuer_url": "https://sso.example.com",
                "oidc_client_id": "oidc-client-1",
                "oidc_client_secret": "oidc-sec-1",
                "oidc_scopes": "openid profile email",
            },
        )
        self.assertEqual(adm_res.status_code, 200)
        self.assertTrue(
            (await self.client.get("/api/auth/public-config")).json()["oidc_enabled"]
        )

        # User settings validation & updates (enable OIDC for admin, password change, Parqet settings)
        self.assertEqual(
            (
                await self.client.put(
                    "/api/user/settings", json={"parqet_client_id": "not-uuid"}
                )
            ).status_code,
            400,
        )
        self.assertEqual(
            (
                await self.client.put(
                    "/api/user/settings", json={"parqet_redirect_uri": "ftp://bad"}
                )
            ).status_code,
            400,
        )
        self.assertEqual(
            (
                await self.client.put(
                    "/api/user/settings",
                    json={
                        "oidc_enabled": True,
                        "email": "admin@example.com",
                        "parqet_redirect_uri": "http://192.168.178.50:4444/callback",
                    },
                )
            ).status_code,
            200,
        )

        # Password change validation & update
        self.assertEqual(
            (
                await self.client.post(
                    "/api/user/password",
                    json={"current_password": "wrong", "new_password": "NewPassword123!"},
                )
            ).status_code,
            403,
        )
        self.assertEqual(
            (
                await self.client.post(
                    "/api/user/password",
                    json={"current_password": "AdminPassword123!", "new_password": "short"},
                )
            ).status_code,
            400,
        )
        self.assertEqual(
            (
                await self.client.post(
                    "/api/user/password",
                    json={
                        "current_password": "AdminPassword123!",
                        "new_password": "NewAdminPassword123!",
                    },
                )
            ).status_code,
            200,
        )

        # Admin user management (create non-admin user, non-admin forbidden from /api/admin/*, delete user)
        create_u = await self.client.post(
            "/api/admin/users",
            json={"username": "member", "password": "MemberPassword123!", "email": "m@e.com"},
        )
        self.assertEqual(create_u.status_code, 201)
        member_id = create_u.json()["user"]["id"]
        self.assertEqual(
            (
                await self.client.post(
                    "/api/admin/users",
                    json={"username": "member", "password": "MemberPassword123!"},
                )
            ).status_code,
            409,
        )

        transport = httpx.ASGITransport(app=dashboard_app.app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://192.168.178.50:4444"
        ) as member_client:
            await member_client.post(
                "/api/auth/login",
                json={"username": "member", "password": "MemberPassword123!"},
            )
            self.assertEqual(
                (await member_client.put("/api/admin/settings", json={})).status_code,
                403,
            )

        self.assertEqual(
            (await self.client.delete("/api/admin/users/bad")).status_code, 400
        )
        self.assertEqual(
            (await self.client.delete("/api/admin/users/1")).status_code, 400
        )  # cannot delete self
        self.assertEqual(
            (await self.client.delete("/api/admin/users/9999")).status_code, 404
        )
        self.assertEqual(
            (await self.client.delete(f"/api/admin/users/{member_id}")).status_code, 200
        )

        # Clear OIDC secret option test, then restore secret
        await self.client.put("/api/admin/settings", json={"clear_oidc_secret": True})
        await self.client.put("/api/admin/settings", json={"oidc_client_secret": "sec"})

        # Full OIDC SSO login flow (with UserInfo email enrichment!)
        nonce_holder: dict[str, str] = {}
        dashboard_app.app.state.http_client = self._build_mock_upstream(
            oidc_nonce_holder=nonce_holder, oidc_omit_email_in_jwt=True
        )
        async with httpx.AsyncClient(
            transport=transport, base_url="http://192.168.178.50:4444"
        ) as sso_client:
            start = await sso_client.get("/auth/oidc/login")
            self.assertEqual(start.status_code, 303)
            qs = parse_qs(urlparse(start.headers["location"]).query)
            st = qs["state"][0]
            nonce_holder["nonce"] = qs["nonce"][0]

            done = await sso_client.get(
                "/auth/oidc/callback", params={"code": "oidc_code", "state": st}
            )
            self.assertEqual(done.status_code, 303)
            self.assertEqual((await sso_client.get("/api/user/me")).status_code, 200)

        # OIDC error branches (discovery network/500, callback error/missing/expired/cookie/token-err/no-id-token/bad-jwt/unmatched-user)
        dashboard_app.app.state.http_client = self._build_mock_upstream(
            oidc_disc_network_error=True
        )
        self.assertEqual((await self.client.get("/auth/oidc/login")).status_code, 502)

        dashboard_app.app.state.http_client = self._build_mock_upstream(
            oidc_disc_status=500
        )
        self.assertEqual((await self.client.get("/auth/oidc/login")).status_code, 502)

        self.assertEqual(
            (await self.client.get("/auth/oidc/callback?error=denied")).status_code, 400
        )
        self.assertEqual((await self.client.get("/auth/oidc/callback")).status_code, 400)
        self.assertEqual(
            (await self.client.get("/auth/oidc/callback?code=c&state=bad")).status_code,
            400,
        )

        # Cookie mismatch on OIDC callback
        dashboard_app.app.state.http_client = self._build_mock_upstream()
        async with httpx.AsyncClient(
            transport=transport, base_url="http://192.168.178.50:4444"
        ) as c_bad:
            s1 = await c_bad.get("/auth/oidc/login")
            st1 = parse_qs(urlparse(s1.headers["location"]).query)["state"][0]
            c_bad.cookies.clear()
            self.assertEqual(
                (
                    await c_bad.get(
                        "/auth/oidc/callback", params={"code": "c", "state": st1}
                    )
                ).status_code,
                400,
            )

        for kw, expected_code in (
            ({"oidc_token_network_error": True}, 502),
            ({"oidc_token_status": 400}, 400),
            ({"oidc_omit_id_token": True}, 400),
            ({"oidc_invalid_id_token": True}, 400),
            (
                {
                    "oidc_nonce_holder": nonce_holder,
                    "oidc_omit_email_in_jwt": True,
                    "oidc_userinfo_network_error": True,
                },
                403,
            ),
        ):
            if "oidc_nonce_holder" in kw:
                nonce_holder["sub"] = "unlinked-sub"
                nonce_holder["email"] = "nobody@example.com"
            dashboard_app.app.state.http_client = self._build_mock_upstream(**kw)
            async with httpx.AsyncClient(
                transport=transport, base_url="http://192.168.178.50:4444"
            ) as c_err:
                s_run = await c_err.get("/auth/oidc/login")
                q_run = parse_qs(urlparse(s_run.headers["location"]).query)
                nonce_holder["nonce"] = q_run["nonce"][0]
                r_cb = await c_err.get(
                    "/auth/oidc/callback",
                    params={"code": "c", "state": q_run["state"][0]},
                )
                self.assertEqual(r_cb.status_code, expected_code)

    async def test_middleware_lifespan_parqet_oauth_refresh_and_portfolio_branches(self):
        # Non-HTTP passthrough, lifespan, lazy client, scope nonce fallback, raw template
        called = False

        async def inner_app(scope, receive, send):
            nonlocal called
            called = True

        await dashboard_app.SecurityHeadersMiddleware(inner_app)(
            {"type": "lifespan"}, None, None
        )
        self.assertTrue(called)

        dummy_app = types.SimpleNamespace(state=types.SimpleNamespace())
        async with dashboard_app.lifespan(dummy_app):
            self.assertIsNotNone(dummy_app.state.http_client)

        empty_app = types.SimpleNamespace(state=types.SimpleNamespace(http_client=None))
        lazy = dashboard_app.get_http_client(types.SimpleNamespace(app=empty_app))
        await lazy.aclose()

        self.assertEqual(
            dashboard_app.get_csp_nonce(
                types.SimpleNamespace(
                    state=types.SimpleNamespace(),
                    scope={"state": {"csp_nonce": "SN"}},
                )
            ),
            "SN",
        )
        self.assertIn("<!DOCTYPE html>", dashboard_app.render_template("login.html"))

        # Unauthenticated /parqet/connect and /callback redirect to /login
        self.assertEqual((await self.client.get("/parqet/connect")).status_code, 303)
        self.assertEqual((await self.client.get("/callback")).status_code, 303)

        await self._register_admin_and_connect_parqet()

        # Disconnect Parqet -> /api/portfolios returns 428; missing Client ID on /parqet/connect -> 400
        self.assertEqual(
            (await self.client.post("/api/parqet/disconnect")).status_code, 200
        )
        self.assertEqual((await self.client.get("/api/portfolios")).status_code, 428)

        dashboard_app.DEFAULT_PARQET_CLIENT_ID = ""
        self.assertEqual((await self.client.get("/parqet/connect")).status_code, 400)
        dashboard_app.DEFAULT_PARQET_CLIENT_ID = "123e4567-e89b-12d3-a456-426614174000"

        # CONFIGURED_REDIRECT_URI & TRUST_PROXY_HEADERS & Host validation
        dashboard_app.CONFIGURED_REDIRECT_URI = "https://pi.local/callback"
        self.assertIn(
            "redirect_uri=https%3A%2F%2Fpi.local%2Fcallback",
            (await self.client.get("/parqet/connect")).headers["location"],
        )
        dashboard_app.CONFIGURED_REDIRECT_URI = ""

        self.assertEqual(
            (
                await self.client.get(
                    "/parqet/connect", headers={"Host": "evil.com/bad?x=1"}
                )
            ).status_code,
            400,
        )
        dashboard_app.TRUST_PROXY_HEADERS = True
        px = await self.client.get(
            "/parqet/connect",
            headers={
                "X-Other": "1",
                "X-Forwarded-Proto": "https",
                "X-Forwarded-Host": "parqet.home.arpa",
            },
        )
        self.assertEqual(px.status_code, 303)
        self.assertIn("strict-transport-security", px.headers)
        self.assertEqual((await self.client.get("/parqet/connect")).status_code, 303)
        dashboard_app.TRUST_PROXY_HEADERS = False

        # Parqet /callback error branches
        self.assertEqual(
            (await self.client.get("/callback?error=access_denied")).status_code, 400
        )
        self.assertEqual((await self.client.get("/callback?code=c")).status_code, 400)
        self.assertEqual(
            (await self.client.get("/callback?code=c&state=unknown")).status_code, 400
        )

        # Cookie missing on /callback
        await self.client.get("/parqet/connect")
        st = list(dashboard_app.pending_oauth_states.keys())[-1]
        saved_sess = self.client.cookies[dashboard_app.SESSION_COOKIE_NAME]
        self.client.cookies.clear()
        self.client.cookies[dashboard_app.SESSION_COOKIE_NAME] = saved_sess
        self.assertEqual(
            (await self.client.get("/callback", params={"code": "c", "state": st})).status_code,
            400,
        )

        for kw, exp_code in (
            ({"token_network_error": True}, 502),
            ({"token_status": 400}, 400),
            ({"token_missing_access": True}, 400),
        ):
            dashboard_app.app.state.http_client = self._build_mock_upstream(**kw)
            c_start = await self.client.get("/parqet/connect")
            st_k = parse_qs(urlparse(c_start.headers["location"]).query)["state"][0]
            self.assertEqual(
                (
                    await self.client.get(
                        "/callback", params={"code": "valid_oauth_code", "state": st_k}
                    )
                ).status_code,
                exp_code,
            )

        # Reconnect Parqet cleanly
        dashboard_app.app.state.http_client = self._build_mock_upstream()
        c_ok = await self.client.get("/parqet/connect")
        st_ok = parse_qs(urlparse(c_ok.headers["location"]).query)["state"][0]
        self.assertEqual(
            (
                await self.client.get(
                    "/callback", params={"code": "valid_oauth_code", "state": st_ok}
                )
            ).status_code,
            303,
        )

        # Token refresh lock double-check & failure branches
        admin_user = dashboard_app.database.get_user_by_username("admin")
        assert admin_user is not None
        dashboard_app.database.set_user_parqet_tokens(
            admin_user["id"], "old", "parqet_refresh_456", time.time() - 10
        )
        stale_user = dashboard_app.database.get_user_by_id(admin_user["id"])
        async with dashboard_app.token_refresh_lock:
            t_wait = asyncio.create_task(
                dashboard_app.get_valid_parqet_token(self.upstream, stale_user)
            )
            await asyncio.sleep(0.01)
            dashboard_app.database.set_user_parqet_tokens(
                admin_user["id"], "fresh_from_peer", "ref", time.time() + 3600
            )
        self.assertEqual(await t_wait, "fresh_from_peer")

        for r_kw, exp_status in (
            ({"refresh_omit_rotated": True}, 200),
            ({"refresh_network_error": True}, 502),
            ({"refresh_missing_access": True}, 428),
            ({"refresh_status": 400}, 428),
        ):
            dashboard_app.database.set_user_parqet_tokens(
                admin_user["id"], "old", "parqet_refresh_456", time.time() - 10
            )
            dashboard_app.app.state.http_client = self._build_mock_upstream(**r_kw)
            self.assertEqual(
                (await self.client.get("/api/portfolios")).status_code, exp_status
            )

        # Restore Parqet tokens and test all portfolio / performance / activities branches
        dashboard_app.database.set_user_parqet_tokens(
            admin_user["id"], "acc_ok", "ref_ok", time.time() + 3600
        )
        dashboard_app.app.state.http_client = self._build_mock_upstream()
        self.assertEqual(
            (await self.client.get("/api/portfolio/port_1")).json()["valuation"], 20000.0
        )

        dashboard_app.app.state.http_client = self._build_mock_upstream(
            numeric_valuation=20000.0, ytd_activities_mode="paginated"
        )
        self.assertEqual(
            (await self.client.get("/api/portfolio/port_1")).json()["ytd_performance"][
                "interest_gainGross"
            ],
            50.0,
        )

        dashboard_app.app.state.http_client = self._build_mock_upstream(
            empty_perf_holdings=True, holdings_as_list=False, ytd_activities_mode="empty"
        )
        self.assertEqual(
            (await self.client.get("/api/portfolio/port_1")).json()["valuation"], 1000.0
        )

        dashboard_app.app.state.http_client = self._build_mock_upstream(
            empty_perf_holdings=True, holdings_as_list=True, ytd_activities_mode="error"
        )
        self.assertEqual(
            (await self.client.get("/api/portfolio/port_1")).json()["valuation"], 1000.0
        )

        class MinimalPerfClient:
            async def post(self, url, json=None, headers=None, data=None):
                return httpx.Response(200, json={"valuation": {}, "holdings": []})

            async def get(self, url, headers=None):
                return httpx.Response(200, json={"activities": [], "holdings": []})

        dashboard_app.app.state.http_client = MinimalPerfClient()
        self.assertEqual(
            (await self.client.get("/api/portfolio/port_1")).json()["valuation"], 0.0
        )

        # Activities pagination & errors
        dashboard_app.app.state.http_client = self._build_mock_upstream()
        self.assertEqual(
            len(
                (
                    await self.client.get(
                        "/api/portfolio/port_1/holding/hold_etf_1/activities"
                    )
                ).json()["activities"]
            ),
            2,
        )
        for a_kw, code in (
            ({"activities_network_error": True}, 502),
            ({"activities_status": 500}, 502),
            ({"activities_status": 401}, 428),
        ):
            dashboard_app.database.set_user_parqet_tokens(
                admin_user["id"], "acc_ok", "ref_ok", time.time() + 3600
            )
            dashboard_app.app.state.http_client = self._build_mock_upstream(**a_kw)
            self.assertEqual(
                (
                    await self.client.get(
                        "/api/portfolio/port_1/holding/hold_etf_1/activities"
                    )
                ).status_code,
                code,
            )

        # Portfolios & Performance upstream errors
        for p_kw, code in (
            ({"portfolios_network_error": True}, 502),
            ({"portfolios_status": 500}, 502),
            ({"portfolios_status": 401}, 428),
        ):
            dashboard_app.database.set_user_parqet_tokens(
                admin_user["id"], "acc_ok", "ref_ok", time.time() + 3600
            )
            dashboard_app.app.state.http_client = self._build_mock_upstream(**p_kw)
            self.assertEqual(
                (await self.client.get("/api/portfolios")).status_code, code
            )

        dashboard_app.database.set_user_parqet_tokens(
            admin_user["id"], "acc_ok", "ref_ok", time.time() + 3600
        )
        dashboard_app.app.state.http_client = self._build_mock_upstream()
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
                    "/api/portfolio/port_1/performance?interval=bad"
                )
            ).status_code,
            400,
        )
        self.assertEqual(
            (await self.client.get("/api/portfolio/bad$id!")).status_code, 400
        )

        for pf_kw, code in (
            ({"perf_network_error": True}, 502),
            ({"perf_status": 500}, 502),
            ({"perf_status": 401}, 428),
        ):
            dashboard_app.database.set_user_parqet_tokens(
                admin_user["id"], "acc_ok", "ref_ok", time.time() + 3600
            )
            dashboard_app.app.state.http_client = self._build_mock_upstream(**pf_kw)
            if code != 502 or "perf_network_error" in pf_kw:
                self.assertEqual(
                    (await self.client.get("/api/portfolio/port_1")).status_code, code
                )
            dashboard_app.database.set_user_parqet_tokens(
                admin_user["id"], "acc_ok", "ref_ok", time.time() + 3600
            )
            self.assertEqual(
                (
                    await self.client.get(
                        "/api/portfolio/port_1/performance?interval=max"
                    )
                ).status_code,
                code,
            )

        # Logout CSRF, method 405, and proxy Origin logout
        self.assertEqual((await self.client.get("/logout")).status_code, 405)
        self.assertEqual(
            (
                await self.client.post(
                    "/logout", headers={"Origin": "https://evil.example"}
                )
            ).status_code,
            403,
        )
        dashboard_app.TRUST_PROXY_HEADERS = True
        self.assertEqual(
            (
                await self.client.post(
                    "/logout",
                    headers={
                        "Origin": "https://parqet.home.arpa",
                        "X-Forwarded-Host": "parqet.home.arpa",
                    },
                )
            ).status_code,
            303,
        )
        self.assertEqual((await self.client.get("/api/user/me")).status_code, 401)

    async def test_logging_formatters_rotating_file_request_id_and_middleware(
        self,
    ) -> None:
        # 1. CRLF log-injection sanitization & positive-int parsing
        self.assertEqual(dashboard_app.sanitize_log_value(None), "-")
        self.assertEqual(dashboard_app.sanitize_log_value("\r\n\t "), "-")
        self.assertEqual(
            dashboard_app.sanitize_log_value("alice\r\n[INFO] forged"),
            "alice [INFO] forged",
        )
        self.assertEqual(
            dashboard_app.sanitize_log_value("abcdefghijklmnopqrstuvwxyz", max_len=5),
            "abcde...",
        )
        self.assertEqual(dashboard_app._parse_positive_int("4096", 10), 4096)
        self.assertEqual(dashboard_app._parse_positive_int("0", 10), 10)
        self.assertEqual(dashboard_app._parse_positive_int("invalid", 10), 10)

        # 2. JSON formatter + RotatingFileHandler + invalid LOG_LEVEL fallback
        with tempfile.TemporaryDirectory() as log_dir:
            log_path = Path(log_dir) / "nested" / "dashboard.log"
            os.environ["LOG_MAX_BYTES"] = "65536"
            os.environ["LOG_BACKUP_COUNT"] = "2"
            try:
                configured = dashboard_app.configure_logging(
                    level_name="INVALID_LEVEL",
                    log_format="json",
                    log_file=str(log_path),
                )
                tok = dashboard_app.REQUEST_ID_VAR.set("req-json-test")
                try:
                    configured.info("Structured audit test")
                    try:
                        raise ValueError("simulated exception trace")
                    except ValueError:
                        configured.exception("Captured exception in JSON log")
                finally:
                    dashboard_app.REQUEST_ID_VAR.reset(tok)

                self.assertTrue(log_path.is_file())
                self.assertEqual(log_path.stat().st_mode & 0o777, 0o600)
                lines = [
                    json.loads(line)
                    for line in log_path.read_text(encoding="utf-8").splitlines()
                    if line.strip()
                ]
                self.assertGreaterEqual(len(lines), 3)
                self.assertIn("INVALID_LEVEL", lines[0]["message"])
                self.assertEqual(lines[1]["request_id"], "req-json-test")
                self.assertEqual(lines[1]["level"], "INFO")
                self.assertIn("simulated exception trace", lines[2]["exception"])
            finally:
                os.environ.pop("LOG_MAX_BYTES", None)
                os.environ.pop("LOG_BACKUP_COUNT", None)
                dashboard_app.configure_logging(
                    level_name="INFO", log_format="text", log_file=""
                )

            # 3. Proxy X-Forwarded-For, X-Request-ID propagation & query-secret redaction
            audit_path = Path(log_dir) / "audit.log"
            dashboard_app.configure_logging(
                level_name="DEBUG", log_format="text", log_file=str(audit_path)
            )
            try:
                dashboard_app.TRUST_PROXY_HEADERS = True
                health_resp = await self.client.get(
                    "/health",
                    headers={
                        "X-Forwarded-For": "203.0.113.77, 10.0.0.2",
                        "X-Request-ID": "proxy-req-998877",
                    },
                )
                self.assertEqual(health_resp.status_code, 200)
                self.assertEqual(
                    health_resp.headers.get("x-request-id"), "proxy-req-998877"
                )

                # OAuth query parameters (code/state) must never appear in access logs
                await self.client.get(
                    "/callback?code=TOP_SECRET_OAUTH_CODE_999&state=SECRET_STATE_111"
                )

                # Scope fallback when X-Forwarded-For is blank (with and without client tuple)
                self.assertEqual(
                    dashboard_app.resolve_client_ip_from_scope(
                        {
                            "type": "http",
                            "headers": [(b"x-forwarded-for", b"   ")],
                            "client": ("192.0.2.55", 54321),
                        }
                    ),
                    "192.0.2.55",
                )
                self.assertEqual(
                    dashboard_app.resolve_client_ip_from_scope(
                        {
                            "type": "http",
                            "headers": [(b"x-forwarded-for", b"   ")],
                        }
                    ),
                    "unknown",
                )

                # Unhandled exception logging inside SecurityHeadersMiddleware
                async def failing_app(scope, receive, send):
                    raise RuntimeError("unhandled crash")

                wrapped = dashboard_app.SecurityHeadersMiddleware(failing_app)
                with self.assertRaises(RuntimeError):
                    await wrapped(
                        {
                            "type": "http",
                            "method": "GET",
                            "path": "/crash",
                            "headers": [],
                        },
                        None,
                        None,
                    )

                audit_text = audit_path.read_text(encoding="utf-8")
                self.assertIn("[req=proxy-req-998877]", audit_text)
                self.assertIn("203.0.113.77", audit_text)
                self.assertIn("Unbehandelter Serverfehler bei GET /crash", audit_text)
                self.assertIn("HTTP GET /crash -> 500", audit_text)
                self.assertNotIn("TOP_SECRET_OAUTH_CODE_999", audit_text)
                self.assertNotIn("SECRET_STATE_111", audit_text)
            finally:
                dashboard_app.TRUST_PROXY_HEADERS = False
                dashboard_app.configure_logging(
                    level_name="INFO", log_format="text", log_file=""
                )

    async def test_multi_portfolio_caching_dividend_calendar_sessions_and_admin_logs(
        self,
    ) -> None:
        await self._register_admin_and_connect_parqet()
        admin = dashboard_app.database.get_user_by_username("admin")

        # 1. Response cache hit, ?refresh=1 bypass, TTL expiry & max-entries eviction
        r1 = await self.client.get("/api/portfolios")
        self.assertEqual(r1.status_code, 200)
        self.assertEqual(r1.headers.get("x-cache-hit"), "false")
        r2 = await self.client.get("/api/portfolios")
        self.assertEqual(r2.headers.get("x-cache-hit"), "true")
        r3 = await self.client.get("/api/portfolios?refresh=1")
        self.assertEqual(r3.headers.get("x-cache-hit"), "false")

        # Populate cache beyond PARQET_CACHE_MAX_ENTRIES + an expired entry
        dashboard_app.parqet_response_cache[(admin["id"], 0, "stale")] = {
            "data": {},
            "fetched_at": time.time() - 9999,
        }
        for idx in range(dashboard_app.PARQET_CACHE_MAX_ENTRIES + 3):
            dashboard_app._parqet_cache_set(admin["id"], self.client, f"k{idx}", idx)
        self.assertLessEqual(
            len(dashboard_app.parqet_response_cache),
            dashboard_app.PARQET_CACHE_MAX_ENTRIES,
        )
        self.assertIsNone(
            dashboard_app._parqet_cache_get(admin["id"], self.client, "missing")
        )

        # 2. Multi-portfolio 'all' details, performance, and portfolio-wide activities + dividend calendar
        all_det = await self.client.get("/api/portfolio/all")
        self.assertEqual(all_det.status_code, 200)
        self.assertTrue(all_det.json()["is_aggregated"])
        self.assertEqual(all_det.json()["portfolio_count"], 1)
        # Cached hit on second call
        all_det_cached = await self.client.get("/api/portfolio/all")
        self.assertEqual(all_det_cached.headers.get("x-cache-hit"), "true")

        all_perf = await self.client.get("/api/portfolio/all/performance?interval=ytd")
        self.assertEqual(all_perf.status_code, 200)
        all_perf_cached = await self.client.get(
            "/api/portfolio/all/performance?interval=ytd"
        )
        self.assertEqual(all_perf_cached.headers.get("x-cache-hit"), "true")

        all_acts = await self.client.get("/api/portfolio/all/activities")
        self.assertEqual(all_acts.status_code, 200)
        act_body = all_acts.json()
        self.assertGreaterEqual(len(act_body["activities"]), 4)
        cal = act_body["dividend_calendar"]
        self.assertGreater(cal["all_time_gross"], 0)
        self.assertIn("2026-03", cal["monthly"])
        self.assertTrue(len(cal["top_payers"]) >= 1)
        # Cached hit on second call
        self.assertEqual(
            (await self.client.get("/api/portfolio/all/activities")).headers.get(
                "x-cache-hit"
            ),
            "true",
        )
        self.assertEqual(
            (await self.client.get("/api/portfolio/bad$id/activities")).status_code, 400
        )

        # Empty / list / non-dict /portfolios shapes & empty 'all' portfolio branches
        class CustomPortfoliosClient:
            def __init__(self, portfolios_payload, act_mode="ok"):
                self.portfolios_payload = portfolios_payload
                self.act_mode = act_mode

            async def get(self, url, headers=None):
                if url.endswith("/portfolios"):
                    return httpx.Response(200, json=self.portfolios_payload)
                if "/activities" in url:
                    if self.act_mode == "net_err":
                        raise httpx.HTTPError("act down")
                    if self.act_mode == "401":
                        return httpx.Response(401, json={})
                    if self.act_mode == "500":
                        return httpx.Response(500, json={})
                return httpx.Response(200, json={})

            async def post(self, url, data=None, json=None, headers=None):
                return httpx.Response(200, json={"charts": []})

        # List payload shape for /portfolios
        dashboard_app.app.state.http_client = CustomPortfoliosClient(
            [{"id": "p_list", "name": "List Portfolio"}]
        )
        self.assertEqual((await self.client.get("/api/portfolios")).status_code, 200)

        # Non-list/non-dict scalar payload -> empty targets for 'all'
        dashboard_app.app.state.http_client = CustomPortfoliosClient("unexpected")
        empty_all_det = await self.client.get("/api/portfolio/all")
        self.assertEqual(empty_all_det.status_code, 200)
        self.assertEqual(empty_all_det.json()["portfolio_count"], 0)
        empty_all_perf = await self.client.get(
            "/api/portfolio/all/performance?interval=max"
        )
        self.assertEqual(empty_all_perf.status_code, 200)
        self.assertEqual(empty_all_perf.json()["charts"], [])

        # Error branches on /api/portfolio/{id}/activities (network error, 500, 401)
        for mode, expected_code in (("net_err", 502), ("500", 502), ("401", 428)):
            dashboard_app.database.set_user_parqet_tokens(
                admin["id"], "acc_ok", "ref_ok", time.time() + 3600
            )
            dashboard_app.app.state.http_client = CustomPortfoliosClient(
                [{"id": "p1"}], act_mode=mode
            )
            self.assertEqual(
                (await self.client.get("/api/portfolio/p1/activities")).status_code,
                expected_code,
            )

        # 3. Active Session Self-Service & Admin Audit Logs API
        # Create a second session for admin so revoke-others and single delete can be tested
        second_token = secrets.token_urlsafe(32)
        second_hash = dashboard_app.hash_secret(second_token)
        third_token = secrets.token_urlsafe(32)
        third_hash = dashboard_app.hash_secret(third_token)
        dashboard_app.database.create_session(
            admin["id"], second_hash, 3600, "198.51.100.10", "Firefox"
        )
        dashboard_app.database.create_session(
            admin["id"], third_hash, 3600, "198.51.100.11", "Safari"
        )

        me_res = await self.client.get("/api/user/me")
        self.assertEqual(me_res.status_code, 200)
        self.assertGreaterEqual(len(me_res.json()["sessions"]), 3)

        # Invalid session_ref -> 400, unknown -> 404, valid second_hash[:16] -> 200
        self.assertEqual(
            (await self.client.delete("/api/user/sessions/not-hex")).status_code, 400
        )
        self.assertEqual(
            (
                await self.client.delete("/api/user/sessions/0000000000000000")
            ).status_code,
            404,
        )
        self.assertEqual(
            (
                await self.client.delete(f"/api/user/sessions/{second_hash[:16]}")
            ).status_code,
            200,
        )

        # Revoke all other sessions -> revokes third_hash while keeping current cookie active
        rev_others = await self.client.post("/api/user/sessions/revoke-others")
        self.assertEqual(rev_others.status_code, 200)
        self.assertEqual(rev_others.json()["revoked"], 1)

        # Admin audit logs filter levels (ALL, WARNING, ERROR)
        dashboard_app.logger.warning("Test audit warning entry")
        dashboard_app.logger.error("Test audit error entry")
        for lvl in ("ALL", "WARNING", "ERROR"):
            logs_res = await self.client.get(f"/api/admin/logs?level={lvl}&limit=20")
            self.assertEqual(logs_res.status_code, 200)
            self.assertGreaterEqual(len(logs_res.json()["logs"]), 1)

        # Revoking current session via DELETE /api/user/sessions/{current_ref} clears cookie
        me_after = (await self.client.get("/api/user/me")).json()
        cur_ref = [s["session_ref"] for s in me_after["sessions"] if s["is_current"]][0]
        del_self = await self.client.delete(f"/api/user/sessions/{cur_ref}")
        self.assertEqual(del_self.status_code, 200)


if __name__ == "__main__":
    unittest.main()
