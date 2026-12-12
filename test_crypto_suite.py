#!/usr/bin/env python3
"""
Unit Test Suite for Module 05 Cryptographic Protocols
"""

import base64
import time
import unittest

from cryptography.exceptions import InvalidTag

from aes_gcm_cipher import decrypt_aes256_gcm, encrypt_aes256_gcm, generate_aes256_key
from hmac_and_passwords import (
    compute_hmac_sha256,
    generate_hmac_secret,
    hash_password_bcrypt,
    needs_rehash,
    sign_api_request,
    verify_api_request,
    verify_hmac_sha256,
    verify_password_bcrypt,
)
from rsa_signatures import (
    generate_rsa2048_keypair,
    load_private_key_pem,
    load_public_key_pem,
    serialize_keypair_pem,
    sign_message_pss,
    verify_signature_pss,
)


class TestModule05Crypto(unittest.TestCase):
    def test_aes256_gcm_roundtrip_and_unique_iv(self):
        key = generate_aes256_key()
        self.assertEqual(len(key), 32)
        msg = b"Confidential customer record #42"
        aad = b"record_id=42"

        env1 = encrypt_aes256_gcm(msg, key, aad=aad)
        env2 = encrypt_aes256_gcm(msg, key, aad=aad)

        self.assertNotEqual(env1["iv_b64"], env2["iv_b64"])
        self.assertEqual(decrypt_aes256_gcm(env1, key), msg)
        self.assertEqual(decrypt_aes256_gcm(env2, key), msg)

    def test_aes256_gcm_rejects_tampered_ciphertext_and_aad(self):
        key = generate_aes256_key()
        env = encrypt_aes256_gcm(b"integrity test", key, aad=b"scope=prod")

        tampered_ct = dict(env)
        raw = bytearray(base64.b64decode(tampered_ct["ciphertext_b64"]))
        raw[-1] ^= 0x01
        tampered_ct["ciphertext_b64"] = base64.b64encode(bytes(raw)).decode("ascii")
        with self.assertRaises(InvalidTag):
            decrypt_aes256_gcm(tampered_ct, key)

        tampered_aad = dict(env)
        tampered_aad["aad_b64"] = base64.b64encode(b"scope=admin").decode("ascii")
        with self.assertRaises(InvalidTag):
            decrypt_aes256_gcm(tampered_aad, key)

    def test_rsa2048_keygen_pem_and_pss_signatures(self):
        priv, pub = generate_rsa2048_keypair()
        self.assertEqual(priv.key_size, 2048)

        priv_pem, pub_pem = serialize_keypair_pem(priv, passphrase=b"StrongPass#2026")
        self.assertIn(b"BEGIN ENCRYPTED PRIVATE KEY", priv_pem)
        self.assertIn(b"BEGIN PUBLIC KEY", pub_pem)

        priv_loaded = load_private_key_pem(priv_pem, passphrase=b"StrongPass#2026")
        pub_loaded = load_public_key_pem(pub_pem)

        msg = b"Signed software manifest v1.0"
        sig = sign_message_pss(priv_loaded, msg)
        self.assertTrue(verify_signature_pss(pub_loaded, msg, sig))
        self.assertFalse(verify_signature_pss(pub_loaded, b"Signed software manifest v1.1", sig))

        bad_sig = bytearray(sig)
        bad_sig[0] ^= 0xFF
        self.assertFalse(verify_signature_pss(pub_loaded, msg, bytes(bad_sig)))

    def test_hmac_sha256_and_anti_replay_api_signing(self):
        secret = generate_hmac_secret()
        tag = compute_hmac_sha256(secret, b"webhook-event")
        self.assertTrue(verify_hmac_sha256(secret, b"webhook-event", tag))
        self.assertFalse(verify_hmac_sha256(secret, b"webhook-tampered", tag))

        now = int(time.time())
        ts, sig = sign_api_request(secret, "POST", "/v1/keys/rotate", b"{}", timestamp=now)
        self.assertTrue(verify_api_request(secret, "POST", "/v1/keys/rotate", b"{}", ts, sig))
        self.assertFalse(verify_api_request(secret, "POST", "/v1/keys/rotate", b"{}", ts - 900, sig))

    def test_bcrypt_salting_work_factor_and_rehash(self):
        pw = "Sup3r-Secur3-P@ssphrase!"
        h1 = hash_password_bcrypt(pw, rounds=10)
        h2 = hash_password_bcrypt(pw, rounds=10)

        self.assertNotEqual(h1, h2)
        self.assertTrue(h1.startswith("$2b$10$"))
        self.assertTrue(verify_password_bcrypt(pw, h1))
        self.assertFalse(verify_password_bcrypt("wrong", h1))
        self.assertTrue(needs_rehash(h1, target_rounds=12))
        self.assertFalse(needs_rehash(h1, target_rounds=10))


if __name__ == "__main__":
    unittest.main(verbosity=2)
