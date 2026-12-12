#!/usr/bin/env python3
"""
RSA-2048 Key Generation & PSS Digital Signature Utility (Module 05)

Implements:
  - RSA-2048 public/private key pair generation (e = 65537).
  - Encrypted PKCS#8 PEM export (BestAvailableEncryption) & SubjectPublicKeyInfo PEM export.
  - RSA-PSS digital signing and signature verification using SHA-256 and MGF1
    (recommended over legacy PKCS#1 v1.5 for new protocols).
"""

import argparse
import base64
from pathlib import Path
from typing import Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def generate_rsa2048_keypair() -> Tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]:
    """Generate an RSA 2048-bit private/public key pair."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private_key, private_key.public_key()


def serialize_keypair_pem(
    private_key: rsa.RSAPrivateKey,
    passphrase: Optional[bytes] = None,
) -> Tuple[bytes, bytes]:
    """
    Serialize RSA keypair to PEM bytes.
    If passphrase is provided, encrypts private key using BestAvailableEncryption.
    """
    enc_algo = (
        serialization.BestAvailableEncryption(passphrase)
        if passphrase
        else serialization.NoEncryption()
    )
    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=enc_algo,
    )
    pub_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return priv_pem, pub_pem


def load_private_key_pem(priv_pem: bytes, passphrase: Optional[bytes] = None) -> rsa.RSAPrivateKey:
    return serialization.load_pem_private_key(priv_pem, password=passphrase)


def load_public_key_pem(pub_pem: bytes) -> rsa.RSAPublicKey:
    return serialization.load_pem_public_key(pub_pem)


def sign_message_pss(private_key: rsa.RSAPrivateKey, message: bytes) -> bytes:
    """Sign message bytes with RSA-PSS + SHA-256."""
    return private_key.sign(
        message,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )


def verify_signature_pss(public_key: rsa.RSAPublicKey, message: bytes, signature: bytes) -> bool:
    """Verify RSA-PSS + SHA-256 signature; returns True if authentic, False otherwise."""
    try:
        public_key.verify(
            signature,
            message,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        return True
    except InvalidSignature:
        return False


def run_demo() -> None:
    priv, pub = generate_rsa2048_keypair()
    priv_pem, pub_pem = serialize_keypair_pem(priv, passphrase=b"LabPassphrase!2026")
    loaded_priv = load_private_key_pem(priv_pem, passphrase=b"LabPassphrase!2026")
    loaded_pub = load_public_key_pem(pub_pem)

    payload = b'{"release":"v2.4.1","sha256":"9f86d081884c7d659a2feaa0c55ad015"}'
    signature = sign_message_pss(loaded_priv, payload)

    valid = verify_signature_pss(loaded_pub, payload, signature)
    tampered_valid = verify_signature_pss(loaded_pub, payload + b" ", signature)

    print(f"[RSA-2048] Key size: {loaded_priv.key_size} bits | Public header: {pub_pem.splitlines()[0].decode()}")
    print(f"[RSA-2048] Private PEM header: {priv_pem.splitlines()[0].decode()}")
    print(f"[RSA-2048] PSS Signature (base64 preview): {base64.b64encode(signature).decode()[:48]}...")
    print(f"[RSA-2048] Authentic payload verified: {valid}")
    print(f"[RSA-2048] Tampered payload rejected: {not tampered_valid}")
    assert valid and not tampered_valid


def main() -> None:
    parser = argparse.ArgumentParser(description="RSA-2048 Keygen & PSS Digital Signature Tool")
    sub = parser.add_subparsers(dest="cmd")

    sub.add_parser("demo", help="Run RSA-2048 keygen, signing, and tamper-rejection demo")

    gen_p = sub.add_parser("keygen", help="Generate RSA-2048 PEM keypair into a directory")
    gen_p.add_argument("--out-dir", required=True, help="Directory for private_key.pem and public_key.pem")
    gen_p.add_argument("--passphrase", default="", help="Optional passphrase to encrypt private key")

    args = parser.parse_args()
    if args.cmd == "keygen":
        out = Path(args.out_dir)
        out.mkdir(parents=True, exist_ok=True)
        priv, _ = generate_rsa2048_keypair()
        pw = args.passphrase.encode("utf-8") if args.passphrase else None
        priv_pem, pub_pem = serialize_keypair_pem(priv, pw)
        (out / "private_key.pem").write_bytes(priv_pem)
        (out / "public_key.pem").write_bytes(pub_pem)
        print(f"Saved RSA-2048 keypair to {out}")
    else:
        run_demo()


if __name__ == "__main__":
    main()
