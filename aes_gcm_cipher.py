#!/usr/bin/env python3
"""
AES-256-GCM Authenticated Encryption & Decryption Utility (Module 05)

Implements AEAD (Authenticated Encryption with Associated Data) using AES-256-GCM:
  - 256-bit (32-byte) symmetric key generated via CSPRNG (os.urandom).
  - Fresh random 96-bit (12-byte) IV/nonce per encryption (NIST SP 800-38D).
  - Optional Associated Authenticated Data (AAD) bound to the integrity tag.
  - 128-bit authentication tag automatically verified on decryption (raises InvalidTag on tampering).
"""

import argparse
import base64
import json
import os
from typing import Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_BYTES = 32   # 256 bits
IV_BYTES = 12    # 96-bit standard GCM nonce


def generate_aes256_key() -> bytes:
    """Generate a cryptographically secure random 256-bit AES key."""
    return os.urandom(KEY_BYTES)


def encrypt_aes256_gcm(
    plaintext: bytes,
    key: bytes,
    aad: Optional[bytes] = None,
) -> dict:
    """
    Encrypt plaintext with AES-256-GCM using a fresh 96-bit random IV.
    Returns a JSON-serializable envelope containing base64url-encoded fields.
    """
    if len(key) != KEY_BYTES:
        raise ValueError(f"AES-256 requires a {KEY_BYTES}-byte key (got {len(key)} bytes)")

    iv = os.urandom(IV_BYTES)
    aesgcm = AESGCM(key)
    # cryptography's AESGCM.encrypt returns ciphertext || 16-byte auth tag
    ciphertext_with_tag = aesgcm.encrypt(iv, plaintext, aad)
    ciphertext = ciphertext_with_tag[:-16]
    tag = ciphertext_with_tag[-16:]

    return {
        "alg": "AES-256-GCM",
        "iv_b64": base64.b64encode(iv).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
        "tag_b64": base64.b64encode(tag).decode("ascii"),
        "aad_b64": base64.b64encode(aad).decode("ascii") if aad else None,
    }


def decrypt_aes256_gcm(envelope: dict, key: bytes) -> bytes:
    """
    Verify the 128-bit GCM authentication tag and decrypt the ciphertext.
    Raises cryptography.exceptions.InvalidTag if ciphertext, IV, tag, or AAD is tampered.
    """
    if len(key) != KEY_BYTES:
        raise ValueError(f"AES-256 requires a {KEY_BYTES}-byte key (got {len(key)} bytes)")

    iv = base64.b64decode(envelope["iv_b64"])
    ciphertext = base64.b64decode(envelope["ciphertext_b64"])
    tag = base64.b64decode(envelope["tag_b64"])
    aad = base64.b64decode(envelope["aad_b64"]) if envelope.get("aad_b64") else None

    aesgcm = AESGCM(key)
    return aesgcm.decrypt(iv, ciphertext + tag, aad)


def run_demo() -> None:
    key = generate_aes256_key()
    secret_msg = b"Account=4829-1033 | Balance=$12,450.00 | Auth=MFA_VERIFIED"
    aad = b"tenant=rabtech-lab;v=1"

    env1 = encrypt_aes256_gcm(secret_msg, key, aad=aad)
    env2 = encrypt_aes256_gcm(secret_msg, key, aad=aad)

    recovered = decrypt_aes256_gcm(env1, key)
    assert recovered == secret_msg
    assert env1["iv_b64"] != env2["iv_b64"], "IVs must be unique per encryption"

    print("[AES-256-GCM] Key (hex preview):", key[:8].hex() + "...")
    print("[AES-256-GCM] Envelope #1:", json.dumps(env1, indent=2))
    print("[AES-256-GCM] Envelope #2 IV (proves random IV):", env2["iv_b64"])
    print("[AES-256-GCM] Decrypted plaintext:", recovered.decode("utf-8"))

    # Tamper detection check
    tampered = dict(env1)
    ct_bytes = bytearray(base64.b64decode(tampered["ciphertext_b64"]))
    ct_bytes[0] ^= 0xFF
    tampered["ciphertext_b64"] = base64.b64encode(bytes(ct_bytes)).decode("ascii")
    try:
        decrypt_aes256_gcm(tampered, key)
        raise AssertionError("Tampered ciphertext should have failed verification!")
    except InvalidTag:
        print("[AES-256-GCM] Tamper check PASSED: modified ciphertext rejected with InvalidTag.")


def main() -> None:
    parser = argparse.ArgumentParser(description="AES-256-GCM AEAD Utility")
    sub = parser.add_subparsers(dest="cmd")

    sub.add_parser("demo", help="Run encryption, decryption, and tamper-detection demo")

    enc_p = sub.add_parser("encrypt", help="Encrypt a UTF-8 message with a base64 key")
    enc_p.add_argument("--key-b64", required=True, help="32-byte base64-encoded AES-256 key")
    enc_p.add_argument("--message", required=True, help="Plaintext string to encrypt")
    enc_p.add_argument("--aad", default="", help="Optional Associated Authenticated Data")

    dec_p = sub.add_parser("decrypt", help="Decrypt a JSON envelope with a base64 key")
    dec_p.add_argument("--key-b64", required=True, help="32-byte base64-encoded AES-256 key")
    dec_p.add_argument("--envelope-json", required=True, help="JSON string produced by encrypt")

    sub.add_parser("genkey", help="Generate a fresh 256-bit base64-encoded key")

    args = parser.parse_args()
    if args.cmd == "genkey":
        print(base64.b64encode(generate_aes256_key()).decode("ascii"))
    elif args.cmd == "encrypt":
        key = base64.b64decode(args.key_b64)
        aad = args.aad.encode("utf-8") if args.aad else None
        print(json.dumps(encrypt_aes256_gcm(args.message.encode("utf-8"), key, aad), indent=2))
    elif args.cmd == "decrypt":
        key = base64.b64decode(args.key_b64)
        env = json.loads(args.envelope_json)
        print(decrypt_aes256_gcm(env, key).decode("utf-8"))
    else:
        run_demo()


if __name__ == "__main__":
    main()
