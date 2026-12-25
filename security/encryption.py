"""AES-256-GCM authenticated chunk encryption with canonical AAD binding."""

from __future__ import annotations

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

GCM_TAG_BYTES = 16
NONCE_BYTES = 12


class AuthenticationError(Exception):
    """Raised when AES-GCM authentication fails (tampering or wrong key)."""


def build_chunk_aad(file_id: str, chunk_index: int, total_chunks: int) -> bytes:
    """Build canonical additional authenticated data for one chunk.

    Binding the file UUID, chunk index, and total chunk count prevents chunk
    swapping between files or positions without invalidating the GCM tag.
    """
    return (
        f"sft-chunk:v1|file_id={file_id}|index={chunk_index}|total={total_chunks}"
    ).encode("utf-8")


def encrypt_chunk(
    encryption_key: bytes,
    plaintext: bytes,
    nonce: bytes,
    aad: bytes,
) -> bytes:
    """Encrypt one chunk and return ciphertext including the 16-byte GCM tag."""
    if len(encryption_key) != 32:
        raise ValueError("AES-256 key must be 32 bytes")
    if len(nonce) != NONCE_BYTES:
        raise ValueError("AES-GCM nonce must be 12 bytes")
    return AESGCM(encryption_key).encrypt(nonce, plaintext, aad)


def decrypt_chunk(
    encryption_key: bytes,
    ciphertext: bytes,
    nonce: bytes,
    aad: bytes,
) -> bytes:
    """Verify the GCM tag and decrypt one chunk.

    Raises AuthenticationError on wrong keys, modified ciphertext, modified
    nonce, or mismatched AAD. Never returns unauthenticated plaintext.
    """
    if len(encryption_key) != 32:
        raise ValueError("AES-256 key must be 32 bytes")
    if len(nonce) != NONCE_BYTES:
        raise ValueError("AES-GCM nonce must be 12 bytes")
    if len(ciphertext) <= GCM_TAG_BYTES:
        raise AuthenticationError("Ciphertext is too short to contain a GCM tag")
    try:
        return AESGCM(encryption_key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise AuthenticationError("AES-GCM authentication tag verification failed") from exc
