"""Tests for AES-256-GCM encryption, AAD binding, and nonce uniqueness."""

from __future__ import annotations

import pytest

from security.encryption import (
    GCM_TAG_BYTES,
    AuthenticationError,
    build_chunk_aad,
    decrypt_chunk,
    encrypt_chunk,
)
from security.key_manager import NonceRegistry, NonceReuseError, derive_keys, generate_master_key, generate_salt

FILE_ID = "12345678-1234-5678-1234-567812345678"
AAD = build_chunk_aad(FILE_ID, 2, 10)


def test_encrypt_decrypt_roundtrip():
    keys = derive_keys(generate_master_key(), generate_salt())
    nonce = NonceRegistry().next_nonce()
    plaintext = b"Top secret internship file \x00\xff"
    ciphertext = encrypt_chunk(keys.encryption_key, plaintext, nonce, AAD)
    assert len(ciphertext) == len(plaintext) + GCM_TAG_BYTES
    assert plaintext not in ciphertext
    assert decrypt_chunk(keys.encryption_key, ciphertext, nonce, AAD) == plaintext


def test_incorrect_encryption_key_fails():
    keys1 = derive_keys(generate_master_key(), generate_salt())
    keys2 = derive_keys(generate_master_key(), generate_salt())
    nonce = NonceRegistry().next_nonce()
    ciphertext = encrypt_chunk(keys1.encryption_key, b"confidential", nonce, AAD)
    with pytest.raises(AuthenticationError):
        decrypt_chunk(keys2.encryption_key, ciphertext, nonce, AAD)


def test_modified_ciphertext_and_tag_fail():
    keys = derive_keys(generate_master_key(), generate_salt())
    nonce = NonceRegistry().next_nonce()
    ciphertext = bytearray(encrypt_chunk(keys.encryption_key, b"sensitive data", nonce, AAD))
    for position in (0, len(ciphertext) - 1):
        modified = bytearray(ciphertext)
        modified[position] ^= 0x01
        with pytest.raises(AuthenticationError):
            decrypt_chunk(keys.encryption_key, bytes(modified), nonce, AAD)


def test_aad_binds_file_id_and_chunk_index():
    keys = derive_keys(generate_master_key(), generate_salt())
    nonce = NonceRegistry().next_nonce()
    ciphertext = encrypt_chunk(keys.encryption_key, b"chunk data", nonce, AAD)
    wrong_index = build_chunk_aad(FILE_ID, 3, 10)
    wrong_file = build_chunk_aad("87654321-4321-8765-4321-876543218765", 2, 10)
    for bad_aad in (wrong_index, wrong_file, build_chunk_aad(FILE_ID, 2, 11)):
        with pytest.raises(AuthenticationError):
            decrypt_chunk(keys.encryption_key, ciphertext, nonce, bad_aad)


def test_unique_nonces_and_reuse_refusal():
    registry = NonceRegistry()
    nonces = [registry.next_nonce() for _ in range(500)]
    assert len(nonces) == 500
    assert len(set(nonces)) == 500
    assert all(len(nonce) == 12 for nonce in nonces)
    with pytest.raises(NonceReuseError):
        registry.reserve(nonces[0])
    persisted = NonceRegistry.from_encoded(registry.encoded)
    assert persisted.contains(nonces[123])


def test_hkdf_derives_independent_keys():
    master_key = generate_master_key()
    salt = generate_salt()
    keys = derive_keys(master_key, salt)
    assert keys.encryption_key != keys.hmac_key
    assert len(keys.encryption_key) == len(keys.hmac_key) == 32
    assert derive_keys(master_key, salt) == keys
    assert derive_keys(master_key, generate_salt()) != keys
