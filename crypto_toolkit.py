#!/usr/bin/env python3
"""
Unified Cryptography, Key Management & Secure Auth Demonstration (Module 05)

Runs end-to-end verification across:
  1. AES-256-GCM authenticated encryption with random 96-bit IVs & AAD
  2. RSA-2048 key pair generation & PSS digital signature verification
  3. HMAC-SHA256 request signing & anti-replay verification
  4. bcrypt salted password hashing with configurable work factor
"""

import aes_gcm_cipher
import hmac_and_passwords
import rsa_signatures


def main() -> None:
    print("=" * 72)
    print("Module 05 — Cryptography, Key Management & Secure Auth Demo")
    print("=" * 72)

    print("\n--- 1. AES-256-GCM Authenticated Encryption ---")
    aes_gcm_cipher.run_demo()

    print("\n--- 2. RSA-2048 Key Generation & PSS Digital Signatures ---")
    rsa_signatures.run_demo()

    print("\n--- 3. HMAC-SHA256 & bcrypt Password Hashing ---")
    hmac_and_passwords.run_demo()

    print("\n[+] All cryptographic protocol demonstrations succeeded.")


if __name__ == "__main__":
    main()
