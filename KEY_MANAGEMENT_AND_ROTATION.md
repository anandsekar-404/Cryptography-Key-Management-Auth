# Best Practices for Secure Secret, Key Storage, and Rotation

**Module:** 05 — Cryptography, Key Management & Secure Auth  
**Author:** Anand Sekar P  
**Program:** RabTech Academy Online Internship (Cyber Security Track)

---

## 1. Secure Secret & Key Storage Architecture

### 1.1 Never Hardcode or Commit Secrets
- **Zero Secrets in Source Control:** Never store API keys, AES/HMAC keys, private PEMs, or database passwords in source files, commit history, CI logs, or container images.
- **Pre-Commit & CI Scanning:** Enable secret scanners (e.g., `gitleaks`, `trufflehog`, GitHub Secret Scanning + Push Protection) and maintain strict `.gitignore` rules for `.env`, `*.pem`, `*.key`, and local keystores.

### 1.2 Environment Tiering & Secret Backends
| Environment | Recommended Storage | Access Control |
| :--- | :--- | :--- |
| **Local Dev / Sandbox** | Ephemeral in-memory CSPRNG keys or `.env` ignored by Git; OS keychain for developer tokens | Least privilege; never reuse production keys locally |
| **CI/CD Pipelines** | Short-lived OIDC federation tokens + encrypted repository/environment secrets | Scoped per workflow/branch; masked in runner output |
| **Production** | Dedicated Secrets Manager / KMS / HSM (AWS KMS + Secrets Manager, GCP Cloud KMS, Azure Key Vault, HashiCorp Vault) | IAM Workload Identity / mTLS, audit logging, no static long-lived credentials |

### 1.3 Envelope Encryption (KEK / DEK Separation)
1. **Data Encryption Key (DEK):** A random 256-bit AES-GCM key encrypts the application payload with a fresh 96-bit random IV.
2. **Key Encryption Key (KEK):** Managed inside an HSM/KMS and **never exported in plaintext**. The KMS wraps (encrypts) the DEK, and the application stores `wrapped_dek || iv || ciphertext || tag`.
3. **Benefit:** Rotating the root KEK or re-wrapping DEKs does not require re-encrypting terabytes of historical ciphertext at once.

### 1.4 Cryptographic File & Memory Hygiene
- Store private keys in encrypted **PKCS#8 PEM** format (`BestAvailableEncryption`) with restrictive filesystem permissions (`chmod 600` on POSIX / ACL owner-only on Windows).
- Pass secrets via environment variables or mounted memory-backed files (`tmpfs` / Kubernetes Secrets volume), never via CLI arguments (which leak in `ps` / process telemetry).

---

## 2. Key Lifecycle & Rotation Policy

| Key / Credential Type | Recommended Algorithm | Rotation Cadence | Rotation Strategy (Zero Downtime) |
| :--- | :--- | :--- | :--- |
| **Symmetric Data Keys (DEK)** | AES-256-GCM (random 96-bit IV) | Every **90 days** or before $2^{32}$ random-IV encryptions per key | Tag envelopes with `key_version` / `kid`; encrypt new data with `v(n+1)`, decrypt legacy data with `v(n)` until retired |
| **Master Wrapping Keys (KEK)** | KMS AES-256 / HSM | **Annually (365 days)** | Automated KMS annual rotation; KMS retains old key versions for decryption |
| **Asymmetric Signing Keys** | RSA-2048/3072 (PSS) or Ed25519 / ECDSA P-256 | Every **180 days** (or immediately on compromise) | Publish JWKS / public keys with `kid`; add new public key before switching signer; keep old public key during token TTL grace window |
| **HMAC Webhook / API Secrets** | HMAC-SHA256 (256-bit CSPRNG) | Every **90 days** | **Dual-key verification window:** accept signatures from both `current` and `previous` secret during rollout, then revoke `previous` |
| **User Passwords** | bcrypt (`rounds >= 12`) or Argon2id | User-driven / on breach exposure; cost-factor upgrade on login | Check `needs_rehash()` at successful login and transparently re-hash with higher cost factor |

---

## 3. Incident / Compromise Rotation Playbook
1. **Detect & Contain:** Identify leaked key/secret via secret scanning, CloudTrail/audit anomaly, or alert.
2. **Immediate Revocation & Emergency Rotation:** Issue a new key version (`v_new`), deploy to consumers, and **skip the standard grace period** if active abuse is suspected—immediately revoke `v_compromised`.
3. **Re-encrypt / Re-sign:** For exposed DEKs, decrypt affected records using `v_compromised` and re-encrypt with `v_new`. For compromised signing keys, invalidate active sessions/tokens (`iat < revocation_timestamp`).
4. **Post-Incident Review:** Audit access logs for unauthorized decryption/signing during the exposure window and add automated detection rules.

---

## 4. Common Cryptographic Pitfalls Avoided in This Repository
- **GCM IV/Nonce Reuse:** Reusing an IV with the same AES-GCM key catastrophically leaks XOR of plaintexts and breaks authentication tag forgery protection. `aes_gcm_cipher.py` generates a fresh `os.urandom(12)` per call.
- **Unauthenticated Encryption (CBC without MAC / ECB):** Vulnerable to padding oracle and bit-flipping attacks. AES-256-GCM enforces built-in 128-bit integrity verification (`InvalidTag`).
- **Legacy RSA PKCS#1 v1.5 Signing:** Replaced with **RSA-PSS + SHA-256 + MGF1**.
- **Timing Side-Channels:** HMAC verification uses `hmac.compare_digest` instead of `==`.
- **Fast Hashing for Passwords (MD5/SHA-256):** Replaced with **bcrypt** using unique random 128-bit salts and adaptive work factor (`rounds=12`).
