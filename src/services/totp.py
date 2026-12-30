"""TOTP (RFC 6238, 30 s / 6 digits / SHA-1) and its form-field names."""
from __future__ import annotations

import hmac
import math
import re
import struct
import time

BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
BASE32_RE = re.compile(r"^[A-Z2-7]+$")
TOTP_FIELD_SOURCE = (
    r"totp|otp|2fa|mfa|one[-_ ]?time|verification[-_ ]?code|"
    r"auth(?:entication)?[-_ ]?code|security[-_ ]?code|two[-_ ]?factor|"
    r"second[-_ ]?factor")
TOTP_FIELD_RE = re.compile(rf"(?i)({TOTP_FIELD_SOURCE})")


def normalize_secret(secret: str) -> str:
    """Uppercase base32 with spaces, hyphens and padding removed."""
    return re.sub(r"[\s=-]", "", str(secret or "")).upper()


def base32_decode(encoded: str) -> bytes:
    clean = re.sub(r"[^A-Z2-7]", "", encoded.upper())
    if not clean:
        raise ValueError("TOTP secret is empty after cleaning")
    output = []
    bits = 0
    value = 0
    for char in clean:
        idx = BASE32_ALPHABET.index(char)
        value = (value << 5) | idx
        bits += 5
        if bits >= 8:
            output.append((value >> (bits - 8)) & 0xFF)
            bits -= 8
    return bytes(output)


def is_valid_secret(secret: str) -> bool:
    """Whether ``secret`` is a usable base32 TOTP secret."""
    clean = normalize_secret(secret)
    if not clean or not BASE32_RE.fullmatch(clean):
        return False
    try:
        base32_decode(clean)
    except ValueError:
        return False
    return True


def generate_hotp(secret: str, counter: int, digits: int = 6) -> str:
    key = base32_decode(secret)
    digest = hmac.new(key, struct.pack(">Q", counter), "sha1").digest()
    offset = digest[-1] & 0x0F
    code = (
        ((digest[offset] & 0x7F) << 24)
        | ((digest[offset + 1] & 0xFF) << 16)
        | ((digest[offset + 2] & 0xFF) << 8)
        | (digest[offset + 3] & 0xFF)
    )
    return str(code % (10**digits)).zfill(digits)


def generate_totp(secret: str, time_step: int = 30, digits: int = 6,
                  timestamp: float | None = None) -> str:
    now = time.time() if timestamp is None else timestamp
    return generate_hotp(secret, math.floor(now / time_step), digits)
