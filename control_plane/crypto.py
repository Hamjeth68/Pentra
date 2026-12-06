"""Symmetric encryption for stored secrets (BYOK LLM keys, target creds).

Replaces the MVP's base64 "encryption". Secrets are sealed with AES-256-GCM
using a key supplied out of band via the SECRET_ENC_KEY env var (32 bytes,
base64url-encoded). In production that env var is populated from your KMS /
secrets manager at boot; the raw data key never lives in the database.

Token format (what we store in secrets.ciphertext):
    v1:<base64url(nonce[12] || ciphertext || tag)>

Backward compatibility: a stored value without a recognised "vN:" prefix is
treated as a legacy base64 blob and decoded as before, so keys saved by the
old code keep working until they are rotated. New writes always use v1.

SECURITY NOTES
  - SECRET_ENC_KEY MUST be set in any shared/production deployment. When it is
    absent we fall back to legacy base64 and emit a loud warning — acceptable
    only for a single-developer local box, never for a deployment that stores a
    real customer key.
  - Rotate by generating a new data key, decrypting with the old, re-encrypting
    with the new. Envelope encryption (per-secret DEK wrapped by a KMS KEK) is
    the next step up and slots in behind this same encrypt()/decrypt() API.
"""

from __future__ import annotations

import base64
import logging
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

logger = logging.getLogger(__name__)

_V1 = "v1:"
_NONCE_BYTES = 12
_warned_no_key = False


def _b64u_decode(data: str) -> bytes:
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + pad)


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _load_key() -> bytes | None:
    """Return the 32-byte AES key from SECRET_ENC_KEY, or None if unset/invalid."""
    raw = os.environ.get("SECRET_ENC_KEY", "").strip()
    if not raw:
        return None
    try:
        key = _b64u_decode(raw)
    except Exception:
        # Also accept a raw 32-char/64-hex secret for operator convenience.
        try:
            key = bytes.fromhex(raw)
        except ValueError:
            key = raw.encode()
    if len(key) != 32:
        raise ValueError(
            "SECRET_ENC_KEY must decode to exactly 32 bytes (AES-256). "
            "Generate one with: python -c \"import os,base64;"
            "print(base64.urlsafe_b64encode(os.urandom(32)).decode())\""
        )
    return key


def generate_key() -> str:
    """Mint a new base64url data key suitable for SECRET_ENC_KEY."""
    return _b64u_encode(os.urandom(32))


class SecretStorageNotConfigured(RuntimeError):
    """SECRET_ENC_KEY is missing and plaintext storage is not allowed."""


def _plaintext_allowed() -> bool:
    """Legacy base64 storage is a local-dev escape hatch only.

    Allowed when PENTRA_ALLOW_PLAINTEXT_SECRETS or PENTRA_DEV_AUTH is set;
    every other deployment must provide SECRET_ENC_KEY.
    """
    flags = (
        os.environ.get("PENTRA_ALLOW_PLAINTEXT_SECRETS", ""),
        os.environ.get("PENTRA_DEV_AUTH", ""),
    )
    return any(f.lower() in ("1", "true", "yes") for f in flags)


def encrypt(plaintext: str) -> str:
    """Seal a secret for storage with AES-256-GCM.

    Fails closed: without SECRET_ENC_KEY it raises SecretStorageNotConfigured,
    unless the local-dev plaintext escape hatch is explicitly enabled.
    """
    global _warned_no_key
    key = _load_key()
    if key is None:
        if not _plaintext_allowed():
            raise SecretStorageNotConfigured(
                "SECRET_ENC_KEY is not set, so secrets cannot be stored. "
                "Generate one with `make genkey`."
            )
        if not _warned_no_key:
            logger.warning(
                "SECRET_ENC_KEY is not set — storing secrets with legacy base64 "
                "encoding (NOT encryption). Set SECRET_ENC_KEY before storing any "
                "real customer key in a shared or production deployment."
            )
            _warned_no_key = True
        return base64.b64encode(plaintext.encode()).decode()

    nonce = os.urandom(_NONCE_BYTES)
    ct = AESGCM(key).encrypt(nonce, plaintext.encode(), None)
    return _V1 + _b64u_encode(nonce + ct)


def decrypt(token: str) -> str:
    """Open a sealed secret. Understands v1 (AES-GCM) and legacy base64 blobs."""
    if token.startswith(_V1):
        key = _load_key()
        if key is None:
            raise ValueError(
                "Secret was stored with AES-256-GCM but SECRET_ENC_KEY is not "
                "set; cannot decrypt. Restore the key used to seal it."
            )
        blob = _b64u_decode(token[len(_V1):])
        nonce, ct = blob[:_NONCE_BYTES], blob[_NONCE_BYTES:]
        return AESGCM(key).decrypt(nonce, ct, None).decode()

    # Legacy path: value stored by the pre-encryption MVP.
    return base64.b64decode(token.encode()).decode()
