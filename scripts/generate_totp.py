#!/usr/bin/env python3
"""generate-totp CLI

Generates 6-digit TOTP codes for MFA authentication testing.
Based on RFC 6238 (TOTP) and RFC 4226 (HOTP).

Usage:
    generate-totp --secret JBSWY3DPEHPK3PXP
"""

from __future__ import annotations

import json
import math
import sys
import time
from pathlib import Path

try:
    from src.services.totp import (
        base32_decode,
        generate_hotp,
        generate_totp,
        is_valid_secret,
        normalize_secret,
    )
except ModuleNotFoundError:  # run directly from a checkout without installation
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from src.services.totp import (
        base32_decode,
        generate_hotp,
        generate_totp,
        is_valid_secret,
        normalize_secret,
    )

__all__ = ["base32_decode", "generate_hotp", "generate_totp", "is_valid_secret",
           "normalize_secret"]


def parse_secret(argv: list[str]) -> str:
    for i, arg in enumerate(argv):
        if arg == "--secret" and i + 1 < len(argv):
            return argv[i + 1]
    return ""


def main() -> None:
    secret = parse_secret(sys.argv)

    if not secret:
        print(json.dumps({"status": "error", "message": "Missing required --secret argument", "retryable": False}))
        sys.exit(1)

    if not is_valid_secret(secret):
        print(json.dumps({"status": "error", "message": "Secret must be base32-encoded (A-Z and 2-7)", "retryable": False}))
        sys.exit(1)

    try:
        totp_code = generate_totp(secret)
        expires_in = 30 - (math.floor(time.time()) % 30)
        print(json.dumps({"status": "success", "totpCode": totp_code, "expiresIn": expires_in}))
    except Exception as e:
        print(json.dumps({"status": "error", "message": f"TOTP generation failed: {e}", "retryable": False}))
        sys.exit(1)


if __name__ == "__main__":
    main()
