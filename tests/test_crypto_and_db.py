import hashlib
import json
from pathlib import Path
import secrets
import sqlite3
import struct
import tempfile
import time
import unittest
from unittest.mock import patch

import auth_crypto as ac
from db import Database


def _cbor_enc_uint(major: int, val: int) -> bytes:
    prefix = major << 5
    if val < 24:
        return bytes([prefix | val])
    if val < 256:
        return bytes([prefix | 24, val])
    if val < 65536:
        return bytes([prefix | 25]) + struct.pack(">H", val)
    if val < 2**32:
        return bytes([prefix | 26]) + struct.pack(">I", val)
    return bytes([prefix | 27]) + struct.pack(">Q", val)


def cbor_encode(obj) -> bytes:
    if obj is False:
        return b"\xf4"
    if obj is True:
        return b"\xf5"
    if obj is None:
        return b"\xf6"
    if isinstance(obj, int):
        if obj >= 0:
            return _cbor_enc_uint(0, obj)
        return _cbor_enc_uint(1, -1 - obj)
    if isinstance(obj, bytes):
        return _cbor_enc_uint(2, len(obj)) + obj
    if isinstance(obj, str):
        raw = obj.encode("utf-8")
        return _cbor_enc_uint(3, len(raw)) + raw
    if isinstance(obj, list):
        return _cbor_enc_uint(4, len(obj)) + b"".join(cbor_encode(x) for x in obj)
    if isinstance(obj, dict):
        out = [_cbor_enc_uint(5, len(obj))]
        for k, v in obj.items():
            out.append(cbor_encode(k))
            out.append(cbor_encode(v))
        return b"".join(out)
    raise TypeError(f"Cannot CBOR-encode {type(obj)}")


def p256_sign_raw(priv_d: int, message: bytes) -> tuple[int, int]:
    z = int.from_bytes(hashlib.sha256(message).digest(), "big")
    while True:
        k = secrets.randbelow(ac.P256_N - 1) + 1
        pt = ac._p256_mul(k, (ac.P256_GX, ac.P256_GY))
        assert pt is not None
        r = pt[0] % ac.P256_N
        if r == 0:
            continue
        s = (pow(k, ac.P256_N - 2, ac.P256_N) * (z + r * priv_d)) % ac.P256_N
        if s != 0:
            return r, s


def encode_der_ecdsa(r: int, s: int) -> bytes:
    def _der_int(v: int) -> bytes:
        length = (v.bit_length() + 8) // 8
        b = v.to_bytes(length, "big")
        return b"\x02" + bytes([len(b)]) + b

    body = _der_int(r) + _der_int(s)
    if len(body) >= 128:
        return b"\x30\x81" + bytes([len(body)]) + body
    return b"\x30" + bytes([len(body)]) + body


def _generate_rsa_2048() -> tuple[int, int, int]:
    def is_prime(n: int) -> bool:
        if n < 2 or n % 2 == 0:
            return n == 2
        d, r = n - 1, 0
        while d % 2 == 0:
            d //= 2
            r += 1
        for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29):
            x = pow(a, d, n)
            if x in (1, n - 1):
                continue
            for _ in range(r - 1):
                x = pow(x, 2, n)
                if x == n - 1:
                    break
            else:
                return False
        return True

    def gen_prime(bits: int) -> int:
        while True:
            cand = secrets.randbits(bits) | (3 << (bits - 2)) | 1
            if is_prime(cand):
                return cand

    p = gen_prime(1024)
    q = gen_prime(1024)
    n = p * q
    e = 65537
    d = pow(e, -1, (p - 1) * (q - 1))
    return n, e, d


RSA_N, RSA_E, RSA_D = _generate_rsa_2048()


def rsa_sign_rs256(message: bytes) -> bytes:
    k = 256
    digest = hashlib.sha256(message).digest()
    t = ac.RSA_SHA256_DIGEST_INFO_PREFIX + digest
    em = b"\x00\x01" + (b"\xff" * (k - len(t) - 3)) + b"\x00" + t
    m_int = int.from_bytes(em, "big")
    sig_int = pow(m_int, RSA_D, RSA_N)
    return sig_int.to_bytes(k, "big")


class CryptoAndWebAuthnTests(unittest.TestCase):
    def test_password_hashing_and_edge_cases(self) -> None:
        h = ac.hash_password("CorrectHorseBatteryStaple!", iterations=20_000)
        self.assertTrue(ac.verify_password("CorrectHorseBatteryStaple!", h))
        self.assertFalse(ac.verify_password("WrongPassword", h))
        self.assertFalse(ac.verify_password("pw", "invalid$hash"))
        self.assertFalse(ac.verify_password("pw", "pbkdf2_sha256$notint$aa$bb"))
        self.assertFalse(ac.verify_password("pw", "pbkdf2_sha256$500$aa$bb"))

    def test_master_key_and_aead_encryption(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            kf = Path(tmp) / ".master.key"
            k_env = ac.load_or_create_master_key(kf, "explicit-secret")
            self.assertEqual(len(k_env), 32)
            self.assertFalse(kf.exists())

            k1 = ac.load_or_create_master_key(kf)
            k2 = ac.load_or_create_master_key(kf)
            self.assertEqual(k1, k2)

            with patch("os.open", side_effect=OSError("ro")):
                k_ro = ac.load_or_create_master_key(Path(tmp) / "ro" / "key")
                self.assertEqual(len(k_ro), 32)

            self.assertEqual(ac.encrypt_secret("", k1), "")
            self.assertEqual(ac.decrypt_secret("", k1), "")

            long_secret = "secret-payload-" * 10
            ct = ac.encrypt_secret(long_secret, k1)
            self.assertEqual(ac.decrypt_secret(ct, k1), long_secret)

            with self.assertRaises(ValueError):
                ac.decrypt_secret("plain$abc", k1)
            with self.assertRaises(ValueError):
                ac.decrypt_secret("enc1$" + ac.b64url_encode(b"short"), k1)
            with self.assertRaises(ValueError):
                ac.decrypt_secret(ct, k_env)  # wrong key -> MAC mismatch

    def test_cbor_decoder_all_types_and_errors(self) -> None:
        sample = {
            1: 10,
            2: 200,
            3: 50000,
            4: 2**33,
            -1: -500,
            "bytes": b"hello",
            "list": [False, True, None, "txt"],
        }
        encoded = cbor_encode(sample) + cbor_encode(2**20)
        decoded, off = ac.cbor_decode_from(encoded, 0)
        self.assertEqual(decoded, sample)
        val2, _ = ac.cbor_decode_from(encoded, off)
        self.assertEqual(val2, 2**20)

        for bad in (
            b"",
            b"\x18",  # truncated uint8
            b"\x19\x01",  # truncated uint16
            b"\x1a\x00\x01",  # truncated uint32
            b"\x1b\x00\x01",  # truncated uint64
            b"\x1f",  # indefinite
            b"\x45abc",  # truncated bytes
            b"\x65abc",  # truncated text string
            b"\xc0\x01",  # unsupported tag major type 6
            b"\xf8\x01",  # unsupported simple
        ):
            with self.assertRaises(ValueError):
                ac.cbor_decode(bad)

        # Max depth exceeded
        nested = b"\x81" * 20 + b"\x01"
        with self.assertRaises(ValueError):
            ac.cbor_decode(nested)

    def test_p256_and_rs256_primitives_and_der_errors(self) -> None:
        self.assertFalse(ac.p256_is_on_curve(None))
        self.assertFalse(ac.p256_is_on_curve((-1, 5)))
        self.assertIsNone(
            ac._p256_add((ac.P256_GX, ac.P256_GY), (ac.P256_GX, ac.P256_P - ac.P256_GY))
        )
        self.assertEqual(ac._p256_add(None, (ac.P256_GX, ac.P256_GY)), (ac.P256_GX, ac.P256_GY))
        self.assertEqual(ac._p256_add((ac.P256_GX, ac.P256_GY), None), (ac.P256_GX, ac.P256_GY))

        priv = secrets.randbelow(ac.P256_N - 1) + 1
        pub = ac._p256_mul(priv, (ac.P256_GX, ac.P256_GY))
        assert pub is not None
        r, s = p256_sign_raw(priv, b"msg")
        self.assertTrue(ac.verify_p256_sha256(pub[0], pub[1], b"msg", r, s))
        self.assertFalse(ac.verify_p256_sha256(pub[0], pub[1], b"other", r, s))
        self.assertFalse(ac.verify_p256_sha256(pub[0], pub[1], b"msg", 0, s))
        self.assertFalse(ac.verify_p256_sha256(1, 2, b"msg", r, s))

        # Point-at-infinity edge case in verify_p256_sha256: Q = (-u1 * u2^-1 mod n) * G
        z_inf = int.from_bytes(hashlib.sha256(b"inf").digest(), "big")
        r_inf, s_inf = 1, 1
        u1_inf = z_inf % ac.P256_N
        u2_inf = r_inf % ac.P256_N
        q_scalar = (-u1_inf * pow(u2_inf, ac.P256_N - 2, ac.P256_N)) % ac.P256_N
        q_inf = ac._p256_mul(q_scalar, (ac.P256_GX, ac.P256_GY))
        assert q_inf is not None
        self.assertFalse(ac.verify_p256_sha256(q_inf[0], q_inf[1], b"inf", r_inf, s_inf))

        # Long-form DER length (>=128 bytes padded integer test) & malformed DER cases
        der_long = b"\x30\x81\x06\x02\x01\x05\x02\x01\x07"
        self.assertEqual(ac.parse_der_ecdsa_signature(der_long), (5, 7))
        for bad_der in (
            b"short",
            b"\x30\x82\x01\x00abcdef",
            b"\x30\x05\x02\x01\x01\x02\x01\x01",
            b"\x30\x06\x03\x01\x01\x02\x01\x01",
            b"\x30\x06\x02\x00\x02\x02\x01\x01",
            b"\x30\x06\x02\x01\x01\x03\x01\x01",
            b"\x30\x06\x02\x02\x01\x01\x02\x00",
        ):
            with self.assertRaises(ValueError):
                ac.parse_der_ecdsa_signature(bad_der)

        # RS256 edge cases
        sig_rsa = rsa_sign_rs256(b"hello-rsa")
        self.assertTrue(ac.verify_rs256(RSA_N, RSA_E, b"hello-rsa", sig_rsa))
        self.assertFalse(ac.verify_rs256(RSA_N, RSA_E, b"tampered", sig_rsa))
        self.assertFalse(ac.verify_rs256(12345, 65537, b"x", b"y"))
        self.assertFalse(ac.verify_rs256(RSA_N, RSA_E, b"hello-rsa", b"\xff" * 256))

    def test_webauthn_es256_and_rs256_registration_assertion_and_errors(self) -> None:
        rp_id = "localhost"
        origin = "https://localhost:4444"
        rp_hash = hashlib.sha256(rp_id.encode()).digest()

        # 1. ES256 Registration & Assertion
        priv = secrets.randbelow(ac.P256_N - 1) + 1
        pub = ac._p256_mul(priv, (ac.P256_GX, ac.P256_GY))
        assert pub is not None
        cose_es256 = {
            1: 2,
            3: -7,
            -1: 1,
            -2: pub[0].to_bytes(32, "big"),
            -3: pub[1].to_bytes(32, "big"),
        }
        cred_id = b"cred-es256-123456"
        auth_data_reg = (
            rp_hash
            + bytes([0x45])
            + struct.pack(">I", 1)
            + (b"\x00" * 16)
            + struct.pack(">H", len(cred_id))
            + cred_id
            + cbor_encode(cose_es256)
        )
        att_b64 = ac.b64url_encode(cbor_encode({"fmt": "none", "authData": auth_data_reg}))
        cd_reg = ac.b64url_encode(
            json.dumps(
                {"type": "webauthn.create", "challenge": "chal1", "origin": origin}
            ).encode()
        )
        reg = ac.parse_and_verify_registration(
            attestation_object_b64=att_b64,
            client_data_json_b64=cd_reg,
            expected_challenge="chal1",
            expected_origin=origin,
            expected_rp_id=rp_id,
        )
        self.assertEqual(reg["public_key"]["alg"], "ES256")

        # Valid ES256 Assertion
        cd_get_bytes = json.dumps(
            {"type": "webauthn.get", "challenge": "chal2", "origin": origin}
        ).encode()
        auth_data_get = rp_hash + bytes([0x05]) + struct.pack(">I", 2)
        r, s = p256_sign_raw(priv, auth_data_get + hashlib.sha256(cd_get_bytes).digest())
        new_cnt = ac.verify_authentication_assertion(
            authenticator_data_b64=ac.b64url_encode(auth_data_get),
            client_data_json_b64=ac.b64url_encode(cd_get_bytes),
            signature_b64=ac.b64url_encode(encode_der_ecdsa(r, s)),
            expected_challenge="chal2",
            expected_origin=origin,
            expected_rp_id=rp_id,
            public_key_info=reg["public_key"],
            stored_sign_count=1,
        )
        self.assertEqual(new_cnt, 2)

        # Sign count replay/clone rejected
        with self.assertRaises(ValueError):
            ac.verify_authentication_assertion(
                authenticator_data_b64=ac.b64url_encode(auth_data_get),
                client_data_json_b64=ac.b64url_encode(cd_get_bytes),
                signature_b64=ac.b64url_encode(encode_der_ecdsa(r, s)),
                expected_challenge="chal2",
                expected_origin=origin,
                expected_rp_id=rp_id,
                public_key_info=reg["public_key"],
                stored_sign_count=2,
            )

        # 2. RS256 Registration & Assertion
        cose_rs256 = {
            1: 3,
            3: -257,
            -1: RSA_N.to_bytes(256, "big"),
            -2: RSA_E.to_bytes(3, "big"),
        }
        auth_data_rsa = (
            rp_hash
            + bytes([0x41])
            + struct.pack(">I", 0)
            + (b"\x00" * 16)
            + struct.pack(">H", 8)
            + b"rsacred1"
            + cbor_encode(cose_rs256)
        )
        reg_rsa = ac.parse_and_verify_registration(
            attestation_object_b64=ac.b64url_encode(
                cbor_encode({"fmt": "none", "authData": auth_data_rsa})
            ),
            client_data_json_b64=cd_reg,
            expected_challenge="chal1",
            expected_origin=origin,
            expected_rp_id=rp_id,
        )
        auth_get_rsa = rp_hash + bytes([0x01]) + struct.pack(">I", 0)
        sig_rsa = rsa_sign_rs256(auth_get_rsa + hashlib.sha256(cd_get_bytes).digest())
        self.assertEqual(
            ac.verify_authentication_assertion(
                authenticator_data_b64=ac.b64url_encode(auth_get_rsa),
                client_data_json_b64=ac.b64url_encode(cd_get_bytes),
                signature_b64=ac.b64url_encode(sig_rsa),
                expected_challenge="chal2",
                expected_origin=origin,
                expected_rp_id=rp_id,
                public_key_info=reg_rsa["public_key"],
                stored_sign_count=0,
            ),
            0,
        )

        # Registration & assertion failure branches
        for bad_cd in (
            {"type": "wrong", "challenge": "chal1", "origin": origin},
            {"type": "webauthn.create", "challenge": "wrong", "origin": origin},
            {"type": "webauthn.create", "challenge": "chal1", "origin": "https://evil"},
        ):
            with self.assertRaises(ValueError):
                ac.parse_and_verify_registration(
                    attestation_object_b64=att_b64,
                    client_data_json_b64=ac.b64url_encode(json.dumps(bad_cd).encode()),
                    expected_challenge="chal1",
                    expected_origin=origin,
                    expected_rp_id=rp_id,
                )

        for bad_att in (
            cbor_encode("not-dict"),
            cbor_encode({"authData": b"short"}),
            cbor_encode({"authData": b"\x00" * 60}),  # wrong rpIdHash
            cbor_encode({"authData": rp_hash + bytes([0x00]) + b"\x00" * 30}),  # missing UP
            cbor_encode({"authData": rp_hash + bytes([0x01]) + b"\x00" * 30}),  # missing AT
            cbor_encode(
                {"authData": rp_hash + bytes([0x41]) + struct.pack(">I", 0) + (b"\x00" * 16) + struct.pack(">H", 99) + b"short"}
            ),
            cbor_encode(
                {"authData": rp_hash + bytes([0x41]) + struct.pack(">I", 0) + (b"\x00" * 16) + struct.pack(">H", 2) + b"id" + cbor_encode("not-map")}
            ),
            cbor_encode(
                {"authData": rp_hash + bytes([0x41]) + struct.pack(">I", 0) + (b"\x00" * 16) + struct.pack(">H", 2) + b"id" + cbor_encode({1: 2, 3: -7, -1: 99})}
            ),
            cbor_encode(
                {"authData": rp_hash + bytes([0x41]) + struct.pack(">I", 0) + (b"\x00" * 16) + struct.pack(">H", 2) + b"id" + cbor_encode({1: 2, 3: -7, -1: 1, -2: b"\x00" * 32, -3: b"\x01" * 32})}
            ),
            cbor_encode(
                {"authData": rp_hash + bytes([0x41]) + struct.pack(">I", 0) + (b"\x00" * 16) + struct.pack(">H", 2) + b"id" + cbor_encode({1: 3, 3: -257, -1: b"short", -2: b"\x01"})}
            ),
            cbor_encode(
                {"authData": rp_hash + bytes([0x41]) + struct.pack(">I", 0) + (b"\x00" * 16) + struct.pack(">H", 2) + b"id" + cbor_encode({1: 1, 3: -8})}
            ),
        ):
            with self.assertRaises(ValueError):
                ac.parse_and_verify_registration(
                    attestation_object_b64=ac.b64url_encode(bad_att),
                    client_data_json_b64=cd_reg,
                    expected_challenge="chal1",
                    expected_origin=origin,
                    expected_rp_id=rp_id,
                )

        # Assertion error branches
        for bad_get_cd in (
            {"type": "wrong", "challenge": "chal2", "origin": origin},
            {"type": "webauthn.get", "challenge": "wrong", "origin": origin},
            {"type": "webauthn.get", "challenge": "chal2", "origin": "https://evil"},
        ):
            with self.assertRaises(ValueError):
                ac.verify_authentication_assertion(
                    authenticator_data_b64=ac.b64url_encode(auth_get_rsa),
                    client_data_json_b64=ac.b64url_encode(json.dumps(bad_get_cd).encode()),
                    signature_b64=ac.b64url_encode(sig_rsa),
                    expected_challenge="chal2",
                    expected_origin=origin,
                    expected_rp_id=rp_id,
                    public_key_info=reg_rsa["public_key"],
                    stored_sign_count=0,
                )

        for bad_ad in (
            b"short",
            b"\x00" * 37,
            rp_hash + bytes([0x00]) + struct.pack(">I", 0),
        ):
            with self.assertRaises(ValueError):
                ac.verify_authentication_assertion(
                    authenticator_data_b64=ac.b64url_encode(bad_ad),
                    client_data_json_b64=ac.b64url_encode(cd_get_bytes),
                    signature_b64=ac.b64url_encode(sig_rsa),
                    expected_challenge="chal2",
                    expected_origin=origin,
                    expected_rp_id=rp_id,
                    public_key_info=reg_rsa["public_key"],
                    stored_sign_count=0,
                )

        with self.assertRaises(ValueError):
            ac.verify_authentication_assertion(
                authenticator_data_b64=ac.b64url_encode(auth_get_rsa),
                client_data_json_b64=ac.b64url_encode(cd_get_bytes),
                signature_b64=ac.b64url_encode(b"\x00" * 256),
                expected_challenge="chal2",
                expected_origin=origin,
                expected_rp_id=rp_id,
                public_key_info=reg_rsa["public_key"],
                stored_sign_count=0,
            )
        with self.assertRaises(ValueError):
            ac.verify_authentication_assertion(
                authenticator_data_b64=ac.b64url_encode(auth_get_rsa),
                client_data_json_b64=ac.b64url_encode(cd_get_bytes),
                signature_b64=ac.b64url_encode(sig_rsa),
                expected_challenge="chal2",
                expected_origin=origin,
                expected_rp_id=rp_id,
                public_key_info={"alg": "UNKNOWN"},
                stored_sign_count=0,
            )

    def test_oidc_jwt_verification_rs256_es256_and_claim_errors(self) -> None:
        priv = secrets.randbelow(ac.P256_N - 1) + 1
        pub = ac._p256_mul(priv, (ac.P256_GX, ac.P256_GY))
        assert pub is not None

        jwks = {
            "keys": [
                {
                    "kty": "RSA",
                    "kid": "rsa1",
                    "n": ac.b64url_encode(RSA_N.to_bytes(256, "big")),
                    "e": ac.b64url_encode(RSA_E.to_bytes(3, "big")),
                },
                {
                    "kty": "EC",
                    "crv": "P-256",
                    "kid": "ec1",
                    "x": ac.b64url_encode(pub[0].to_bytes(32, "big")),
                    "y": ac.b64url_encode(pub[1].to_bytes(32, "big")),
                },
            ]
        }

        def make_jwt(header: dict, claims: dict, mode: str = "RS256") -> str:
            hb = ac.b64url_encode(json.dumps(header).encode())
            pb = ac.b64url_encode(json.dumps(claims).encode())
            inp = f"{hb}.{pb}".encode("ascii")
            if mode == "RS256":
                sig = rsa_sign_rs256(inp)
            elif mode == "ES256":
                r, s = p256_sign_raw(priv, inp)
                sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
            else:
                sig = b"short"
            return f"{hb}.{pb}.{ac.b64url_encode(sig)}"

        base_claims = {
            "iss": "https://idp.example.com/",
            "aud": ["my-client"],
            "exp": time.time() + 300,
            "nonce": "n123",
            "sub": "user-sub-1",
            "email": "user@example.com",
        }
        tok_rsa = make_jwt({"alg": "RS256", "kid": "rsa1"}, base_claims, "RS256")
        verified = ac.verify_oidc_id_token(
            id_token=tok_rsa,
            jwks=jwks,
            expected_issuer="https://idp.example.com",
            expected_client_id="my-client",
            expected_nonce="n123",
        )
        self.assertEqual(verified["sub"], "user-sub-1")

        tok_ec = make_jwt({"alg": "ES256", "kid": "ec1"}, base_claims, "ES256")
        self.assertEqual(
            ac.verify_oidc_id_token(
                id_token=tok_ec,
                jwks=jwks,
                expected_issuer="https://idp.example.com",
                expected_client_id="my-client",
                expected_nonce="n123",
            )["sub"],
            "user-sub-1",
        )

        # Error branches
        for bad_tok, bad_jwks in (
            ("not-a-jwt", jwks),
            (make_jwt({"alg": "HS256"}, base_claims), jwks),
            (tok_rsa, {"keys": []}),
            (make_jwt({"alg": "ES256", "kid": "ec1"}, base_claims, "SHORT"), jwks),
            (tok_rsa[:-4] + "AAAA", jwks),
            (make_jwt({"alg": "RS256"}, {**base_claims, "iss": "https://wrong"}), jwks),
            (make_jwt({"alg": "RS256"}, {**base_claims, "aud": "wrong"}), jwks),
            (make_jwt({"alg": "RS256"}, {**base_claims, "exp": 100}), jwks),
            (make_jwt({"alg": "RS256"}, {**base_claims, "nonce": "wrong"}), jwks),
            (make_jwt({"alg": "RS256"}, {**base_claims, "sub": ""}), jwks),
        ):
            with self.assertRaises(ValueError):
                ac.verify_oidc_id_token(
                    id_token=bad_tok,
                    jwks=bad_jwks,
                    expected_issuer="https://idp.example.com",
                    expected_client_id="my-client",
                    expected_nonce="n123",
                )


class DatabaseLayerTests(unittest.TestCase):
    def test_database_edge_cases_and_encryption_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "test.db"
            key = hashlib.sha256(b"test-master").digest()
            with patch("os.chmod", side_effect=OSError("chmod")):
                db = Database(db_path, key)
                # Trigger lazy _ensure_ready() initialization directly
                self.assertEqual(db.count_users(), 0)

            # First user -> Admin & disables open registration
            admin = db.create_user("admin", "AdminPass123!", email="admin@example.com")
            self.assertTrue(admin["is_admin"])
            self.assertFalse(db.get_system_settings()["allow_registration"])

            # Open registration blocked for 2nd user unless Admin enables or bypasses
            with self.assertRaises(PermissionError):
                db.create_user("bob", "BobPass123!")

            # Duplicate username rejected
            with self.assertRaises(ValueError):
                db.create_user("admin", "Pass12345!", require_open_registration=False)

            bob = db.create_user(
                "bob",
                "BobPass123!",
                email="bob@example.com",
                language="en",
                require_open_registration=False,
            )
            self.assertFalse(bob["is_admin"])
            self.assertEqual(bob["language"], "en")

            # Wrong password / unknown user authentication
            self.assertIsNone(db.authenticate_password("unknown", "pw"))
            self.assertIsNone(db.authenticate_password("bob", "wrong"))
            self.assertIsNotNone(db.authenticate_password("bob", "BobPass123!"))

            # Corrupted encrypted column safely falls back to ""
            conn = sqlite3.connect(str(db_path))
            conn.execute(
                "UPDATE users SET parqet_client_id_enc = 'enc1$corrupt' WHERE id = ?",
                (bob["id"],),
            )
            conn.commit()
            conn.close()
            self.assertEqual(db.get_user_by_id(bob["id"])["parqet_client_id"], "")

            # Update non-existent user raises KeyError
            with self.assertRaises(KeyError):
                db.update_user_preferences(9999, email="x@y.z")

            # Changing Parqet Client ID clears stale Parqet tokens
            db.set_user_parqet_tokens(bob["id"], "acc", "ref", time.time() + 3600)
            db.set_user_parqet_tokens(bob["id"], "acc2", None, time.time() + 3600)
            updated_bob = db.update_user_preferences(
                bob["id"],
                parqet_client_id="123e4567-e89b-12d3-a456-426614174000",
                oidc_enabled=True,
            )
            self.assertEqual(updated_bob["parqet_access_token"], "")

            # OIDC matching by email, then by bound subject, then by username after unlinking
            matched = db.match_and_bind_oidc_user("sub-bob", email="bob@example.com")
            self.assertEqual(matched["id"], bob["id"])
            matched_again = db.match_and_bind_oidc_user("sub-bob")
            self.assertEqual(matched_again["id"], bob["id"])

            db.update_user_preferences(bob["id"], email="", unlink_oidc=True)
            matched_by_uname = db.match_and_bind_oidc_user(
                "sub-bob-2", preferred_username="bob"
            )
            self.assertEqual(matched_by_uname["id"], bob["id"])
            self.assertIsNone(db.match_and_bind_oidc_user("unknown-sub", email="no@match.tld"))

            # System settings rollback safety & secret clear
            db.update_system_settings(oidc_client_secret="sec1")
            self.assertTrue(db.get_system_settings()["oidc_has_client_secret"])
            db.update_system_settings(oidc_client_secret="")
            self.assertFalse(db.get_system_settings()["oidc_has_client_secret"])

            # Session metadata, listing, single-ref revocation & revoke-others
            h1 = hashlib.sha256(b"sess-1").hexdigest()
            h2 = hashlib.sha256(b"sess-2").hexdigest()
            h3 = hashlib.sha256(b"sess-3").hexdigest()
            db.create_session(
                admin["id"], h1, 3600, ip_address="192.0.2.1", user_agent="Safari macOS"
            )
            db.create_session(
                admin["id"], h2, 3600, ip_address="192.0.2.2", user_agent="Firefox Linux"
            )
            db.create_session(
                admin["id"], h3, 3600, ip_address="192.0.2.3", user_agent="Chrome iOS"
            )
            sessions = db.list_user_sessions(admin["id"], current_token_hash=h1)
            self.assertEqual(len(sessions), 3)
            self.assertTrue(any(s["is_current"] for s in sessions))
            self.assertTrue(db.revoke_session_by_ref(admin["id"], h2[:16]))
            self.assertFalse(db.revoke_session_by_ref(admin["id"], h2[:16]))
            self.assertEqual(db.revoke_other_sessions(admin["id"], h1), 1)
            self.assertEqual(len(db.list_user_sessions(admin["id"], h1)), 1)

            # Legacy users (without language) & 4-column sessions table migration in init_db()
            updated_lang = db.update_user_preferences(bob["id"], language="fr")
            self.assertEqual(updated_lang["language"], "fr")

            legacy_path = Path(tmp) / "legacy.db"
            lconn = sqlite3.connect(str(legacy_path))
            lconn.execute(
                """
                CREATE TABLE users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    email TEXT NOT NULL DEFAULT '',
                    password_hash TEXT NOT NULL,
                    is_admin INTEGER NOT NULL DEFAULT 0,
                    passkey_enabled INTEGER NOT NULL DEFAULT 1,
                    oidc_enabled INTEGER NOT NULL DEFAULT 0,
                    oidc_subject TEXT NOT NULL DEFAULT '',
                    parqet_client_id_enc TEXT NOT NULL DEFAULT '',
                    parqet_redirect_uri TEXT NOT NULL DEFAULT '',
                    parqet_access_token_enc TEXT NOT NULL DEFAULT '',
                    parqet_refresh_token_enc TEXT NOT NULL DEFAULT '',
                    parqet_expires_at REAL NOT NULL DEFAULT 0.0,
                    created_at REAL NOT NULL
                )
                """
            )
            lconn.execute(
                "CREATE TABLE sessions (token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, expires_at REAL NOT NULL, created_at REAL NOT NULL)"
            )
            lconn.commit()
            lconn.close()
            legacy_db = Database(legacy_path, key)
            legacy_db.init_db()
            self.assertEqual(legacy_db.list_user_sessions(1), [])


if __name__ == "__main__":
    unittest.main()
