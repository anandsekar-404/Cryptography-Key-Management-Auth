# Module 05 — Cryptography, Key Management & Secure Auth

**Program:** RabTech Academy Online Internship (Cyber Security Track)  
**Author:** Anand Sekar P  
**Language / Runtime:** Python 3.14 (`cryptography`, `bcrypt`)

---

## Overview

This repository implements production-aligned cryptographic protocols and defensive key-management documentation:

| Protocol / Control | Implementation | Security Guarantees |
| :--- | :--- | :--- |
| **Symmetric AEAD** | [aes_gcm_cipher.py](./aes_gcm_cipher.py) | `AES-256-GCM`, 256-bit CSPRNG key, unique 96-bit random IV per message, AAD binding, 128-bit tag verification |
| **Asymmetric Signatures** | [rsa_signatures.py](./rsa_signatures.py) | `RSA-2048` (`e=65537`), encrypted PKCS#8 PEM private keys, `RSA-PSS` (`SHA-256`, `MGF1`, max salt) |
| **Message Auth & API Signing** | [hmac_and_passwords.py](./hmac_and_passwords.py) | `HMAC-SHA256`, constant-time `hmac.compare_digest`, timestamped anti-replay API request signing |
| **Password Storage** | [hmac_and_passwords.py](./hmac_and_passwords.py) | `bcrypt` with per-password CSPRNG salt, configurable work factor (`rounds=12`), transparent re-hash detection |
| **Key Management Policy** | [KEY_MANAGEMENT_AND_ROTATION.md](./KEY_MANAGEMENT_AND_ROTATION.md) | Envelope encryption (KEK/DEK), secret backend tiering, rotation cadences, zero-downtime rollover, incident playbook |

---

## Repository Contents

| File | Description |
| :--- | :--- |
| [aes_gcm_cipher.py](./aes_gcm_cipher.py) | AES-256-GCM encryption/decryption CLI & library with tamper-detection demo |
| [rsa_signatures.py](./rsa_signatures.py) | RSA-2048 keypair generator, encrypted PEM serialization, and PSS signature verification |
| [hmac_and_passwords.py](./hmac_and_passwords.py) | HMAC-SHA256 request signing and bcrypt password hashing/verification utility |
| [crypto_toolkit.py](./crypto_toolkit.py) | Unified end-to-end runner executing all cryptographic demonstrations |
| [test_crypto_suite.py](./test_crypto_suite.py) | `unittest` verification suite covering round-trips, IV uniqueness, and tamper rejection |
| [KEY_MANAGEMENT_AND_ROTATION.md](./KEY_MANAGEMENT_AND_ROTATION.md) | Best practices for secret storage, KMS envelope encryption, and key rotation |
| [requirements.txt](./requirements.txt) | Pinned Python dependencies (`cryptography`, `bcrypt`) |

---

## Quickstart

```powershell
# 1. Create virtual environment & install dependencies
python -m venv .venv
.\.venv\Scripts\pip install -r requirements.txt

# 2. Run the unified cryptographic protocol demonstration
.\.venv\Scripts\python crypto_toolkit.py

# 3. Run the automated verification test suite
.\.venv\Scripts\python test_crypto_suite.py
```
