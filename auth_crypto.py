"""
Pure-Python standard-library cryptography utilities for Parqet Dashboard:
- Password hashing (PBKDF2-HMAC-SHA256, 600,000 iterations)
- Authenticated encryption at rest (Encrypt-then-MAC with SHA-256 CTR stream & HMAC-SHA256)
- Minimal RFC 8949 CBOR decoder for WebAuthn attestationObject & COSE_Key parsing
- NIST P-256 (secp256r1) ECDSA (ES256) & RSASSA-PKCS1-v1_5 (RS256) signature verification
  for W3C WebAuthn Passkeys / Touch ID and OIDC JWKS ID Tokens
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import struct
import time
from typing import Any

PBKDF2_ITERATIONS = 600_000

# NIST P-256 (secp256r1) curve parameters
P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_A = P256_P - 3
P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P256_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
P256_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5

# ASN.1 DigestInfo prefix for SHA-256 in RSASSA-PKCS1-v1_5 (RFC 8017 Section 9.2)
RSA_SHA256_DIGEST_INFO_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")


def b64url_encode(data: bytes) -> str:
    """Encodes raw bytes into unpadded RFC 4648 base64url ASCII."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(value: str) -> bytes:
    """Decodes an unpadded or padded base64url string into bytes."""
    cleaned = value.strip()
    padding = "=" * ((4 - len(cleaned) % 4) % 4)
    return base64.urlsafe_b64decode(cleaned + padding)


def hash_password(password: str, iterations: int = PBKDF2_ITERATIONS) -> str:
    """Hashes a plaintext password with PBKDF2-HMAC-SHA256 and a 16-byte salt."""
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"pbkdf2_sha256${iterations}${b64url_encode(salt)}${b64url_encode(dk)}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verifies a plaintext password against a stored PBKDF2-HMAC-SHA256 hash in constant time."""
    parts = stored_hash.split("$")
    if len(parts) != 4 or parts[0] != "pbkdf2_sha256":
        return False
    try:
        iterations = int(parts[1])
        salt = b64url_decode(parts[2])
        expected = b64url_decode(parts[3])
    except (ValueError, Exception):
        return False
    if iterations < 10_000 or iterations > 10_000_000:
        return False
    candidate = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return secrets.compare_digest(candidate, expected)


def load_or_create_master_key(key_file: Path, env_secret: str = "") -> bytes:
    """Derives a 32-byte master key from APP_SECRET_KEY or persists a 0600 key file."""
    if env_secret.strip():
        return hashlib.sha256(env_secret.strip().encode("utf-8")).digest()

    if key_file.is_file():
        raw = key_file.read_bytes().strip()
        if len(raw) >= 32:
            return hashlib.sha256(raw).digest()

    raw_secret = secrets.token_urlsafe(48).encode("ascii")
    try:
        key_file.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = key_file.with_suffix(".tmp")
        fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw_secret)
        tmp_path.replace(key_file)
    except OSError:
        return hashlib.sha256(raw_secret).digest()
    return hashlib.sha256(raw_secret).digest()


def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    blocks: list[bytes] = []
    counter = 0
    needed = (length + 31) // 32
    for _ in range(needed):
        blocks.append(
            hmac.new(
                enc_key,
                nonce + struct.pack(">Q", counter),
                hashlib.sha256,
            ).digest()
        )
        counter += 1
    return b"".join(blocks)[:length]


def encrypt_secret(plaintext: str, master_key: bytes) -> str:
    """Encrypts a secret string using Encrypt-then-MAC (HMAC-SHA256 stream + HMAC-SHA256 tag)."""
    if not plaintext:
        return ""
    enc_key = hmac.new(master_key, b"etf-dashboard-enc-v1", hashlib.sha256).digest()
    mac_key = hmac.new(master_key, b"etf-dashboard-mac-v1", hashlib.sha256).digest()
    nonce = secrets.token_bytes(16)
    pt_bytes = plaintext.encode("utf-8")
    stream = _keystream(enc_key, nonce, len(pt_bytes))
    ciphertext = bytes(a ^ b for a, b in zip(pt_bytes, stream))
    header = b"\x01" + nonce + ciphertext
    tag = hmac.new(mac_key, header, hashlib.sha256).digest()
    return "enc1$" + b64url_encode(header + tag)


def decrypt_secret(token: str, master_key: bytes) -> str:
    """Verifies MAC in constant time and decrypts an `enc1$` secret string."""
    if not token:
        return ""
    if not token.startswith("enc1$"):
        raise ValueError("Unsupported encrypted token format.")
    raw = b64url_decode(token[5:])
    if len(raw) < 1 + 16 + 32 or raw[0] != 1:
        raise ValueError("Malformed encrypted payload.")
    header, tag = raw[:-32], raw[-32:]
    mac_key = hmac.new(master_key, b"etf-dashboard-mac-v1", hashlib.sha256).digest()
    expected_tag = hmac.new(mac_key, header, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("Encrypted secret authentication tag mismatch.")
    nonce = header[1:17]
    ciphertext = header[17:]
    enc_key = hmac.new(master_key, b"etf-dashboard-enc-v1", hashlib.sha256).digest()
    stream = _keystream(enc_key, nonce, len(ciphertext))
    pt_bytes = bytes(a ^ b for a, b in zip(ciphertext, stream))
    return pt_bytes.decode("utf-8")


# --- Minimal RFC 8949 CBOR Decoder (for WebAuthn attestationObject & COSE_Key) ---


def cbor_decode_from(data: bytes, offset: int = 0, depth: int = 0) -> tuple[Any, int]:
    """Decodes a single CBOR item starting at `offset`, returning `(value, next_offset)`."""
    if depth > 16:
        raise ValueError("CBOR nesting depth exceeded.")
    if offset >= len(data):
        raise ValueError("Unexpected end of CBOR buffer.")

    initial = data[offset]
    offset += 1
    major = initial >> 5
    add_info = initial & 0x1F

    if add_info < 24:
        arg = add_info
    elif add_info == 24:
        if offset + 1 > len(data):
            raise ValueError("Truncated CBOR uint8.")
        arg = data[offset]
        offset += 1
    elif add_info == 25:
        if offset + 2 > len(data):
            raise ValueError("Truncated CBOR uint16.")
        (arg,) = struct.unpack(">H", data[offset : offset + 2])
        offset += 2
    elif add_info == 26:
        if offset + 4 > len(data):
            raise ValueError("Truncated CBOR uint32.")
        (arg,) = struct.unpack(">I", data[offset : offset + 4])
        offset += 4
    elif add_info == 27:
        if offset + 8 > len(data):
            raise ValueError("Truncated CBOR uint64.")
        (arg,) = struct.unpack(">Q", data[offset : offset + 8])
        offset += 8
    else:
        raise ValueError("Indefinite or reserved CBOR length not supported.")

    if major == 0:  # Unsigned integer
        return arg, offset
    if major == 1:  # Negative integer
        return -1 - arg, offset
    if major == 2:  # Byte string
        if offset + arg > len(data):
            raise ValueError("Truncated CBOR byte string.")
        return data[offset : offset + arg], offset + arg
    if major == 3:  # Text string
        if offset + arg > len(data):
            raise ValueError("Truncated CBOR text string.")
        return data[offset : offset + arg].decode("utf-8"), offset + arg
    if major == 4:  # Array
        items = []
        for _ in range(arg):
            item, offset = cbor_decode_from(data, offset, depth + 1)
            items.append(item)
        return items, offset
    if major == 5:  # Map
        mapping: dict[Any, Any] = {}
        for _ in range(arg):
            k, offset = cbor_decode_from(data, offset, depth + 1)
            v, offset = cbor_decode_from(data, offset, depth + 1)
            mapping[k] = v
        return mapping, offset
    if major == 7:  # Simple / booleans / null
        if add_info == 20:
            return False, offset
        if add_info == 21:
            return True, offset
        if add_info == 22:
            return None, offset
    raise ValueError(f"Unsupported CBOR major type {major}.")


def cbor_decode(data: bytes) -> Any:
    val, _ = cbor_decode_from(data, 0)
    return val


# --- NIST P-256 ECDSA (ES256) & RSA (RS256) Verification ---


def p256_is_on_curve(point: tuple[int, int] | None) -> bool:
    if point is None:
        return False
    x, y = point
    if not (0 <= x < P256_P and 0 <= y < P256_P):
        return False
    lhs = (y * y) % P256_P
    rhs = (pow(x, 3, P256_P) + P256_A * x + P256_B) % P256_P
    return lhs == rhs


def _p256_add(
    p1: tuple[int, int] | None, p2: tuple[int, int] | None
) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P256_P == 0:
            return None
        lam = ((3 * x1 * x1 + P256_A) * pow(2 * y1, P256_P - 2, P256_P)) % P256_P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, P256_P - 2, P256_P)) % P256_P
    x3 = (lam * lam - x1 - x2) % P256_P
    y3 = (lam * (x1 - x3) - y1) % P256_P
    return x3, y3


def _p256_mul(k: int, point: tuple[int, int]) -> tuple[int, int] | None:
    result: tuple[int, int] | None = None
    addend: tuple[int, int] | None = point
    while k > 0:
        if k & 1:
            result = _p256_add(result, addend)
        addend = _p256_add(addend, addend)
        k >>= 1
    return result


def parse_der_ecdsa_signature(der: bytes) -> tuple[int, int]:
    """Parses an ASN.1 DER SEQUENCE { r INTEGER, s INTEGER } ECDSA signature."""
    if len(der) < 8 or der[0] != 0x30:
        raise ValueError("Invalid DER ECDSA signature header.")
    seq_len = der[1]
    idx = 2
    if seq_len & 0x80:
        num_len_bytes = seq_len & 0x7F
        if num_len_bytes != 1 or idx + 1 > len(der):
            raise ValueError("Invalid DER length encoding.")
        seq_len = der[idx]
        idx += 1
    if idx + seq_len != len(der):
        raise ValueError("DER sequence length mismatch.")

    if der[idx] != 0x02:
        raise ValueError("Expected DER INTEGER for r.")
    r_len = der[idx + 1]
    idx += 2
    if idx + r_len > len(der) or r_len == 0:
        raise ValueError("Invalid DER r length.")
    r = int.from_bytes(der[idx : idx + r_len], "big")
    idx += r_len

    if idx + 2 > len(der) or der[idx] != 0x02:
        raise ValueError("Expected DER INTEGER for s.")
    s_len = der[idx + 1]
    idx += 2
    if idx + s_len != len(der) or s_len == 0:
        raise ValueError("Invalid DER s length.")
    s = int.from_bytes(der[idx : idx + s_len], "big")
    return r, s


def verify_p256_sha256(
    pub_x: int, pub_y: int, message: bytes, r: int, s: int
) -> bool:
    """Verifies an ES256 (ECDSA P-256 + SHA-256) signature."""
    if not (1 <= r < P256_N and 1 <= s < P256_N):
        return False
    pub_point = (pub_x, pub_y)
    if not p256_is_on_curve(pub_point):
        return False

    z = int.from_bytes(hashlib.sha256(message).digest(), "big")
    w = pow(s, P256_N - 2, P256_N)
    u1 = (z * w) % P256_N
    u2 = (r * w) % P256_N

    p1 = _p256_mul(u1, (P256_GX, P256_GY))
    p2 = _p256_mul(u2, pub_point)
    pt = _p256_add(p1, p2)
    if pt is None:
        return False
    return (pt[0] % P256_N) == r


def verify_rs256(modulus_n: int, exponent_e: int, message: bytes, signature: bytes) -> bool:
    """Verifies an RS256 (RSASSA-PKCS1-v1_5 + SHA-256) signature (RFC 8017)."""
    k = (modulus_n.bit_length() + 7) // 8
    if k < 256 or len(signature) != k or exponent_e < 3:
        return False
    sig_int = int.from_bytes(signature, "big")
    if sig_int >= modulus_n:
        return False
    em = pow(sig_int, exponent_e, modulus_n).to_bytes(k, "big")
    digest = hashlib.sha256(message).digest()
    t = RSA_SHA256_DIGEST_INFO_PREFIX + digest
    ps_len = k - len(t) - 3
    expected_em = b"\x00\x01" + (b"\xff" * ps_len) + b"\x00" + t
    return secrets.compare_digest(em, expected_em)


# --- WebAuthn Registration & Assertion Verification ---


def parse_and_verify_registration(
    *,
    attestation_object_b64: str,
    client_data_json_b64: str,
    expected_challenge: str,
    expected_origin: str,
    expected_rp_id: str,
) -> dict[str, Any]:
    """
    Verifies a W3C WebAuthn registration response (`navigator.credentials.create`)
    and returns normalized public key metadata for storage.
    """
    client_data_bytes = b64url_decode(client_data_json_b64)
    client_data = json.loads(client_data_bytes.decode("utf-8"))

    if client_data.get("type") != "webauthn.create":
        raise ValueError("Ungültiger WebAuthn clientData.type.")
    if not secrets.compare_digest(str(client_data.get("challenge") or ""), expected_challenge):
        raise ValueError("WebAuthn Challenge stimmt nicht überein.")
    if client_data.get("origin") != expected_origin:
        raise ValueError("WebAuthn Origin stimmt nicht überein.")

    att_obj = cbor_decode(b64url_decode(attestation_object_b64))
    if not isinstance(att_obj, dict) or not isinstance(att_obj.get("authData"), bytes):
        raise ValueError("Ungültiges WebAuthn attestationObject.")

    auth_data: bytes = att_obj["authData"]
    if len(auth_data) < 55:
        raise ValueError("WebAuthn authData ist zu kurz.")

    rp_id_hash = auth_data[:32]
    expected_rp_hash = hashlib.sha256(expected_rp_id.encode("utf-8")).digest()
    if not secrets.compare_digest(rp_id_hash, expected_rp_hash):
        raise ValueError("WebAuthn RP-ID-Hash stimmt nicht überein.")

    flags = auth_data[32]
    if not (flags & 0x01):  # UP: User Present
        raise ValueError("WebAuthn User-Presence-Flag fehlt.")
    if not (flags & 0x40):  # AT: Attested Credential Data included
        raise ValueError("WebAuthn Credential-Daten fehlen in authData.")

    (sign_count,) = struct.unpack(">I", auth_data[33:37])
    # bytes 37..53 = AAGUID (16 bytes)
    (cred_id_len,) = struct.unpack(">H", auth_data[53:55])
    if len(auth_data) < 55 + cred_id_len + 1:
        raise ValueError("Ungültige Credential-ID-Länge in authData.")

    cred_id = auth_data[55 : 55 + cred_id_len]
    cose_key, _ = cbor_decode_from(auth_data, 55 + cred_id_len)
    if not isinstance(cose_key, dict):
        raise ValueError("Ungültiger COSE Public Key.")

    kty = cose_key.get(1)
    alg = cose_key.get(3)

    if kty == 2 and alg == -7:  # EC2 / ES256 (P-256)
        crv = cose_key.get(-1)
        x_bytes = cose_key.get(-2)
        y_bytes = cose_key.get(-3)
        if (
            crv != 1
            or not isinstance(x_bytes, bytes)
            or not isinstance(y_bytes, bytes)
            or len(x_bytes) != 32
            or len(y_bytes) != 32
        ):
            raise ValueError("Ungültige P-256 Koordinaten im Passkey.")
        pub_x = int.from_bytes(x_bytes, "big")
        pub_y = int.from_bytes(y_bytes, "big")
        if not p256_is_on_curve((pub_x, pub_y)):
            raise ValueError("Passkey Public-Key liegt nicht auf der P-256 Kurve.")
        pub_key_info = {
            "alg": "ES256",
            "x": b64url_encode(x_bytes),
            "y": b64url_encode(y_bytes),
        }
    elif kty == 3 and alg == -257:  # RSA / RS256
        n_bytes = cose_key.get(-1)
        e_bytes = cose_key.get(-2)
        if (
            not isinstance(n_bytes, bytes)
            or not isinstance(e_bytes, bytes)
            or len(n_bytes) < 256
            or len(e_bytes) < 1
        ):
            raise ValueError("Ungültiger RSA-Schlüssel im Passkey.")
        pub_key_info = {
            "alg": "RS256",
            "n": b64url_encode(n_bytes),
            "e": b64url_encode(e_bytes),
        }
    else:
        raise ValueError(f"Nicht unterstützter Passkey-Algorithmus (alg={alg}).")

    return {
        "credential_id": b64url_encode(cred_id),
        "public_key": pub_key_info,
        "sign_count": sign_count,
    }


def verify_authentication_assertion(
    *,
    authenticator_data_b64: str,
    client_data_json_b64: str,
    signature_b64: str,
    expected_challenge: str,
    expected_origin: str,
    expected_rp_id: str,
    public_key_info: dict[str, Any],
    stored_sign_count: int,
) -> int:
    """
    Verifies a W3C WebAuthn authentication assertion (`navigator.credentials.get`)
    and returns the updated `sign_count`.
    """
    client_data_bytes = b64url_decode(client_data_json_b64)
    client_data = json.loads(client_data_bytes.decode("utf-8"))

    if client_data.get("type") != "webauthn.get":
        raise ValueError("Ungültiger WebAuthn clientData.type.")
    if not secrets.compare_digest(str(client_data.get("challenge") or ""), expected_challenge):
        raise ValueError("WebAuthn Challenge stimmt nicht überein.")
    if client_data.get("origin") != expected_origin:
        raise ValueError("WebAuthn Origin stimmt nicht überein.")

    auth_data = b64url_decode(authenticator_data_b64)
    if len(auth_data) < 37:
        raise ValueError("WebAuthn authenticatorData ist zu kurz.")

    rp_id_hash = auth_data[:32]
    expected_rp_hash = hashlib.sha256(expected_rp_id.encode("utf-8")).digest()
    if not secrets.compare_digest(rp_id_hash, expected_rp_hash):
        raise ValueError("WebAuthn RP-ID-Hash stimmt nicht überein.")

    flags = auth_data[32]
    if not (flags & 0x01):  # UP: User Present
        raise ValueError("WebAuthn User-Presence-Flag fehlt.")

    (new_sign_count,) = struct.unpack(">I", auth_data[33:37])
    if (stored_sign_count > 0 or new_sign_count > 0) and new_sign_count <= stored_sign_count:
        raise ValueError("Passkey Signaturzähler ungültig (möglicher Klon).")

    signed_payload = auth_data + hashlib.sha256(client_data_bytes).digest()
    sig_bytes = b64url_decode(signature_b64)

    alg = public_key_info.get("alg")
    if alg == "ES256":
        r, s = parse_der_ecdsa_signature(sig_bytes)
        pub_x = int.from_bytes(b64url_decode(public_key_info["x"]), "big")
        pub_y = int.from_bytes(b64url_decode(public_key_info["y"]), "big")
        valid = verify_p256_sha256(pub_x, pub_y, signed_payload, r, s)
    elif alg == "RS256":
        mod_n = int.from_bytes(b64url_decode(public_key_info["n"]), "big")
        exp_e = int.from_bytes(b64url_decode(public_key_info["e"]), "big")
        valid = verify_rs256(mod_n, exp_e, signed_payload, sig_bytes)
    else:
        raise ValueError(f"Unbekannter gespeicherter Passkey-Algorithmus: {alg}")

    if not valid:
        raise ValueError("Passkey-Signaturprüfung fehlgeschlagen.")

    return max(new_sign_count, stored_sign_count)


# --- OIDC ID Token (JWT) Verification (RS256 & ES256 via JWKS) ---


def verify_oidc_id_token(
    *,
    id_token: str,
    jwks: dict[str, Any],
    expected_issuer: str,
    expected_client_id: str,
    expected_nonce: str,
) -> dict[str, Any]:
    """Verifies an OIDC JWT ID token's RS256/ES256 signature and standard claims."""
    parts = id_token.split(".")
    if len(parts) != 3:
        raise ValueError("Ungültiges OIDC ID-Token-Format.")

    header_b64, payload_b64, sig_b64 = parts
    header = json.loads(b64url_decode(header_b64).decode("utf-8"))
    claims = json.loads(b64url_decode(payload_b64).decode("utf-8"))
    signature = b64url_decode(sig_b64)
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")

    alg = header.get("alg")
    if alg not in ("RS256", "ES256"):
        raise ValueError(f"Nicht unterstützter OIDC JWT-Algorithmus: {alg}")

    kid = header.get("kid")
    keys = jwks.get("keys") if isinstance(jwks, dict) else None
    if not isinstance(keys, list) or not keys:
        raise ValueError("Keine gültigen JWKS-Schlüssel vom OIDC-Provider erhalten.")

    candidates = [
        k for k in keys if isinstance(k, dict) and (not kid or k.get("kid") == kid)
    ] or [k for k in keys if isinstance(k, dict)]

    verified = False
    for jwk in candidates:
        kty = jwk.get("kty")
        if alg == "RS256" and kty == "RSA" and jwk.get("n") and jwk.get("e"):
            mod_n = int.from_bytes(b64url_decode(jwk["n"]), "big")
            exp_e = int.from_bytes(b64url_decode(jwk["e"]), "big")
            if verify_rs256(mod_n, exp_e, signing_input, signature):
                verified = True
                break
        elif alg == "ES256" and kty == "EC" and jwk.get("crv") == "P-256":
            if len(signature) != 64:
                continue
            r = int.from_bytes(signature[:32], "big")
            s = int.from_bytes(signature[32:], "big")
            pub_x = int.from_bytes(b64url_decode(jwk["x"]), "big")
            pub_y = int.from_bytes(b64url_decode(jwk["y"]), "big")
            if verify_p256_sha256(pub_x, pub_y, signing_input, r, s):
                verified = True
                break

    if not verified:
        raise ValueError("OIDC ID-Token Signaturprüfung fehlgeschlagen.")

    iss = str(claims.get("iss") or "").rstrip("/")
    if iss != expected_issuer.rstrip("/"):
        raise ValueError("OIDC Issuer (iss) stimmt nicht überein.")

    aud = claims.get("aud")
    aud_list = aud if isinstance(aud, list) else [aud]
    if expected_client_id not in aud_list:
        raise ValueError("OIDC Audience (aud) stimmt nicht überein.")

    now = time.time()
    exp = float(claims.get("exp") or 0)
    if now >= exp + 30:
        raise ValueError("OIDC ID-Token ist abgelaufen.")

    token_nonce = str(claims.get("nonce") or "")
    if not token_nonce or not secrets.compare_digest(token_nonce, expected_nonce):
        raise ValueError("OIDC Nonce stimmt nicht überein.")

    if not claims.get("sub"):
        raise ValueError("OIDC Subject (sub) fehlt im ID-Token.")

    return claims
