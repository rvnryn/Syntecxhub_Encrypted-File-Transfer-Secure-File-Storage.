"""HMAC-SHA256 integrity verification layered on top of AES-GCM authentication."""

from __future__ import annotations

import hashlib
import hmac
from typing import Sequence

HMAC_DIGEST_BYTES = 32
_CHUNK_DOMAIN = b"sft-hmac-chunk:v1"
_FILE_DOMAIN = b"sft-hmac-file:v1"


def compute_chunk_hmac(
    hmac_key: bytes,
    file_id: str,
    chunk_index: int,
    nonce: bytes,
    ciphertext: bytes,
) -> bytes:
    """Compute a domain-separated HMAC-SHA256 over one encrypted chunk."""
    if len(hmac_key) != 32:
        raise ValueError("HMAC-SHA256 key must be 32 bytes")
    if chunk_index < 0 or chunk_index >= 2**64:
        raise ValueError("Chunk index out of range")
    message = (
        _CHUNK_DOMAIN
        + b"|"
        + file_id.encode("utf-8")
        + b"|"
        + chunk_index.to_bytes(8, "big")
        + b"|"
        + nonce
        + b"|"
        + ciphertext
    )
    return hmac.new(hmac_key, message, hashlib.sha256).digest()


def verify_chunk_hmac(
    hmac_key: bytes,
    file_id: str,
    chunk_index: int,
    nonce: bytes,
    ciphertext: bytes,
    expected_hmac: bytes,
) -> bool:
    """Verify a chunk HMAC in constant time."""
    if len(expected_hmac) != HMAC_DIGEST_BYTES:
        return False
    actual = compute_chunk_hmac(hmac_key, file_id, chunk_index, nonce, ciphertext)
    return hmac.compare_digest(actual, expected_hmac)


def compute_file_hmac(
    hmac_key: bytes,
    file_id: str,
    chunk_hmacs: Sequence[bytes],
) -> bytes:
    """Compute an order-sensitive whole-file HMAC over all chunk HMACs."""
    if len(hmac_key) != 32:
        raise ValueError("HMAC-SHA256 key must be 32 bytes")
    if any(len(digest) != HMAC_DIGEST_BYTES for digest in chunk_hmacs):
        raise ValueError("Each chunk HMAC must be 32 bytes")
    message = _FILE_DOMAIN + b"|" + file_id.encode("utf-8") + b"|" + b"".join(chunk_hmacs)
    return hmac.new(hmac_key, message, hashlib.sha256).digest()


def verify_file_hmac(
    hmac_key: bytes,
    file_id: str,
    chunk_hmacs: Sequence[bytes],
    expected_hmac: bytes,
) -> bool:
    """Verify the whole-file HMAC in constant time."""
    if len(expected_hmac) != HMAC_DIGEST_BYTES:
        return False
    actual = compute_file_hmac(hmac_key, file_id, chunk_hmacs)
    return hmac.compare_digest(actual, expected_hmac)
