"""Tests for HMAC-SHA256 chunk and whole-file integrity verification."""

from __future__ import annotations

from security.integrity import (
    HMAC_DIGEST_BYTES,
    compute_chunk_hmac,
    compute_file_hmac,
    verify_chunk_hmac,
    verify_file_hmac,
)
from security.key_manager import derive_keys, generate_master_key, generate_salt

FILE_ID = "12345678-1234-5678-1234-567812345678"
OTHER_ID = "87654321-4321-8765-4321-876543218765"


def test_chunk_hmac_verifies_valid_data():
    hmac_key = derive_keys(generate_master_key(), generate_salt()).hmac_key
    nonce = b"0123456789ab"
    ciphertext = b"encrypted-bytes-and-tag"
    digest = compute_chunk_hmac(hmac_key, FILE_ID, 0, nonce, ciphertext)
    assert len(digest) == HMAC_DIGEST_BYTES
    assert verify_chunk_hmac(hmac_key, FILE_ID, 0, nonce, ciphertext, digest)


def test_chunk_hmac_detects_modified_ciphertext_index_nonce_and_key():
    hmac_key = derive_keys(generate_master_key(), generate_salt()).hmac_key
    other_key = derive_keys(generate_master_key(), generate_salt()).hmac_key
    nonce = b"0123456789ab"
    ciphertext = b"encrypted-bytes-and-tag"
    digest = compute_chunk_hmac(hmac_key, FILE_ID, 0, nonce, ciphertext)

    assert not verify_chunk_hmac(hmac_key, FILE_ID, 0, nonce, ciphertext + b"x", digest)
    assert not verify_chunk_hmac(hmac_key, FILE_ID, 1, nonce, ciphertext, digest)
    assert not verify_chunk_hmac(hmac_key, OTHER_ID, 0, nonce, ciphertext, digest)
    assert not verify_chunk_hmac(hmac_key, FILE_ID, 0, b"abcdefghijkl", ciphertext, digest)
    assert not verify_chunk_hmac(other_key, FILE_ID, 0, nonce, ciphertext, digest)
    assert not verify_chunk_hmac(hmac_key, FILE_ID, 0, nonce, ciphertext, digest[:-1])


def test_file_hmac_detects_reordering_and_missing_chunks():
    hmac_key = derive_keys(generate_master_key(), generate_salt()).hmac_key
    chunk_hmacs = [bytes([i]) * 32 for i in range(4)]
    file_hmac = compute_file_hmac(hmac_key, FILE_ID, chunk_hmacs)
    assert verify_file_hmac(hmac_key, FILE_ID, chunk_hmacs, file_hmac)
    assert not verify_file_hmac(hmac_key, FILE_ID, list(reversed(chunk_hmacs)), file_hmac)
    assert not verify_file_hmac(hmac_key, FILE_ID, chunk_hmacs[:-1], file_hmac)
    assert not verify_file_hmac(hmac_key, OTHER_ID, chunk_hmacs, file_hmac)
    assert not verify_file_hmac(hmac_key, FILE_ID, chunk_hmacs, b"0" * 32)
