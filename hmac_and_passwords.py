#!/usr/bin/env python3
"""
HMAC-SHA256 Message Authentication & bcrypt Password Hashing Utility (Module 05)

Implements:
  1. HMAC-SHA256 generation, constant-time verification (hmac.compare_digest),
     and signed API request helper (timestamp + method + path + body).
  2. Adaptive password hashing with bcrypt (per-password random 128-bit salt
     and configurable work factor / cost rounds).
"""

import argparse
import hashlib
import hmac
import os
import time
from typing import Tuple

import bcrypt


# ---------------------------------------------------------------------------
# 1. HMAC-SHA256 AUTHENTICATION & API REQUEST SIGNING
# ---------------------------------------------------------------------------

def generate_hmac_secret(num_bytes: int = 32) -> bytes:
    """Generate a random 256-bit HMAC signing secret."""
    return os.urandom(num_bytes)


def compute_hmac_sha256(secret: bytes, message: bytes) -> str:
    """Return lowercase hex HMAC-SHA256 tag."""
    return hmac.new(secret, message, hashlib.sha256).hexdigest()


def verify_hmac_sha256(secret: bytes, message: bytes, tag_hex: str) -> bool:
    """Verify HMAC-SHA256 in constant time to prevent timing side-channels."""
    expected = compute_hmac_sha256(secret, message)
    return hmac.compare_digest(expected, tag_hex.strip().lower())


def sign_api_request(secret: bytes, method: str, path: str, body: bytes, timestamp: int | None = None) -> Tuple[int, str]:
    """Build canonical API signature over '<timestamp>.<METHOD>.<path>.<sha256(body)>'."""
    ts = int(time.time()) if timestamp is None else int(timestamp)
    body_hash = hashlib.sha256(body).hexdigest()
    canonical = f"{ts}.{method.upper()}.{path}.{body_hash}".encode("utf-8")
    return ts, compute_hmac_sha256(secret, canonical)


def verify_api_request(
    secret: bytes,
    method: str,
    path: str,
    body: bytes,
    timestamp: int,
    signature_hex: str,
    max_skew_seconds: int = 300,
) -> bool:
    """Verify timestamp freshness (anti-replay) and constant-time HMAC signature."""
    if abs(int(time.time()) - int(timestamp)) > max_skew_seconds:
        return False
    body_hash = hashlib.sha256(body).hexdigest()
    canonical = f"{timestamp}.{method.upper()}.{path}.{body_hash}".encode("utf-8")
    return verify_hmac_sha256(secret, canonical, signature_hex)


# ---------------------------------------------------------------------------
# 2. BCRYPT PASSWORD HASHING (SALTING + ADAPTIVE WORK FACTOR)
# ---------------------------------------------------------------------------

def hash_password_bcrypt(password: str, rounds: int = 12) -> str:
    """
    Hash a password with bcrypt using a unique CSPRNG salt and work factor (cost=rounds).
    Minimum recommended production work factor: rounds >= 12.
    """
    if rounds < 4 or rounds > 31:
        raise ValueError("bcrypt rounds must be between 4 and 31")
    salt = bcrypt.gensalt(rounds=rounds)
    hashed = bcrypt.hashpw(password.encode("utf-8"), salt)
    return hashed.decode("ascii")


def verify_password_bcrypt(password: str, stored_hash: str) -> bool:
    """Verify plaintext password against stored bcrypt hash in constant time."""
    try:
        return bcrypt.checkpw(password.encode("utf-8"), stored_hash.encode("ascii"))
    except Exception:
        return False


def needs_rehash(stored_hash: str, target_rounds: int = 12) -> bool:
    """Check if an older bcrypt hash uses a lower cost factor than target_rounds."""
    try:
        parts = stored_hash.split("$")
        current_cost = int(parts[2])
        return current_cost < target_rounds
    except Exception:
        return True


def run_demo() -> None:
    secret = generate_hmac_secret()
    body = b'{"transfer_to":"acct_991","amount":250.00}'
    ts, sig = sign_api_request(secret, "POST", "/api/v1/transfers", body)
    ok_req = verify_api_request(secret, "POST", "/api/v1/transfers", body, ts, sig)
    tampered_req = verify_api_request(secret, "POST", "/api/v1/transfers", b'{"transfer_to":"acct_991","amount":9999.00}', ts, sig)

    print(f"[HMAC-SHA256] Signed timestamp={ts}, sig={sig[:32]}...")
    print(f"[HMAC-SHA256] Valid request verified: {ok_req}")
    print(f"[HMAC-SHA256] Tampered body rejected: {not tampered_req}")

    pw = "C0rrect-H0rse-B@ttery-2026"
    t0 = time.perf_counter()
    h1 = hash_password_bcrypt(pw, rounds=12)
    elapsed_ms = (time.perf_counter() - t0) * 1000
    h2 = hash_password_bcrypt(pw, rounds=12)

    print(f"[bcrypt] Hash #1 (cost=12, {elapsed_ms:.1f} ms): {h1}")
    print(f"[bcrypt] Hash #2 (unique salt): {h2}")
    print(f"[bcrypt] Salted hashes differ: {h1 != h2}")
    print(f"[bcrypt] Correct password verified: {verify_password_bcrypt(pw, h1)}")
    print(f"[bcrypt] Wrong password rejected: {not verify_password_bcrypt('wrongpass', h1)}")
    assert ok_req and not tampered_req and h1 != h2 and verify_password_bcrypt(pw, h1)


def main() -> None:
    parser = argparse.ArgumentParser(description="HMAC-SHA256 & bcrypt Auth Utility")
    sub = parser.add_subparsers(dest="cmd")

    sub.add_parser("demo", help="Run HMAC-SHA256 and bcrypt demo")

    hp = sub.add_parser("hash-pw", help="Hash a password with bcrypt")
    hp.add_argument("--password", required=True)
    hp.add_argument("--rounds", type=int, default=12)

    vp = sub.add_parser("verify-pw", help="Verify password against bcrypt hash")
    vp.add_argument("--password", required=True)
    vp.add_argument("--hash", required=True)

    args = parser.parse_args()
    if args.cmd == "hash-pw":
        print(hash_password_bcrypt(args.password, rounds=args.rounds))
    elif args.cmd == "verify-pw":
        print("VALID" if verify_password_bcrypt(args.password, args.hash) else "INVALID")
    else:
        run_demo()


if __name__ == "__main__":
    main()
