"""Tests for server-side encrypted storage, validation, and path safety."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from security.encryption import build_chunk_aad, encrypt_chunk
from security.integrity import compute_chunk_hmac, compute_file_hmac
from security.key_manager import b64encode, derive_keys, generate_master_key, generate_salt
from server.config import ServerConfig
from server.storage import (
    EncryptedStorage,
    FileConflictError,
    StorageValidationError,
    UnknownFileError,
)
from tests.conftest import CHUNK_SIZE

MARKER = b"SECRET_PLAINTEXT_MARKER"
FILE_ID = str(uuid.uuid4())
OWNER = "alice"


def _make_chunk(file_id, index, total, plaintext, keys, nonce):
    ciphertext = encrypt_chunk(
        keys.encryption_key, plaintext, nonce, build_chunk_aad(file_id, index, total)
    )
    digest = compute_chunk_hmac(keys.hmac_key, file_id, index, nonce, ciphertext)
    return nonce, ciphertext, digest


def _init(storage: EncryptedStorage, file_id=FILE_ID, size=CHUNK_SIZE + 10, filename="report.txt"):
    return storage.init_upload(
        file_id=file_id,
        owner=OWNER,
        original_filename=filename,
        plaintext_size=size,
        chunk_size=CHUNK_SIZE,
        total_chunks=(size + CHUNK_SIZE - 1) // CHUNK_SIZE,
        resume_token_hash=hashlib.sha256(b"r" * 32).hexdigest(),
    )


def test_init_save_finalize_and_no_plaintext_on_server(server_config: ServerConfig):
    storage = EncryptedStorage(server_config)
    keys = derive_keys(generate_master_key(), generate_salt())
    plaintext = MARKER + b"A" * (CHUNK_SIZE - len(MARKER))
    last_plaintext = b"LAST_CHUNK_SECRET"

    _init(storage, size=CHUNK_SIZE + len(last_plaintext))
    n0, c0, h0 = _make_chunk(FILE_ID, 0, 2, plaintext, keys, b"n" * 12)
    n1, c1, h1 = _make_chunk(FILE_ID, 1, 2, last_plaintext, keys, b"m" * 12)
    storage.save_chunk(FILE_ID, OWNER, 0, n0, c0, h0)
    storage.save_chunk(FILE_ID, OWNER, 1, n1, c1, h1)
    file_hmac = compute_file_hmac(keys.hmac_key, FILE_ID, [h0, h1])

    manifest = storage.finalize_upload(
        FILE_ID, OWNER, [b64encode(h0), b64encode(h1)], b64encode(file_hmac)
    )
    assert manifest["status"] == "complete"
    assert manifest["uploaded_chunks"] == [0, 1]
    chunk = storage.get_chunk(FILE_ID, OWNER, 0)
    assert chunk["ciphertext"] == b64encode(c0)

    stored_files = list(server_config.encrypted_dir.rglob("*.bin"))
    assert len(stored_files) == 2
    for path in stored_files:
        assert b"SECRET_PLAINTEXT_MARKER" not in path.read_bytes()
    metadata = json.loads((server_config.metadata_dir / f"{FILE_ID}.json").read_text())
    assert metadata["original_filename"] == "report.txt"
    assert "master_key" not in metadata and "resume_token" not in metadata


def test_duplicate_uuid_and_traversal_rejected(server_config: ServerConfig):
    storage = EncryptedStorage(server_config)
    _init(storage)
    with pytest.raises(FileConflictError):
        _init(storage)
    for bad_id in ("../outside", "../../etc/passwd", "not-a-uuid", FILE_ID.upper()):
        with pytest.raises(StorageValidationError):
            _init(storage, file_id=bad_id)
    with pytest.raises(StorageValidationError):
        _init(storage, file_id=str(uuid.uuid4()), filename="../../../evil.txt")
    assert not (server_config.storage_dir.parent / "evil.txt").exists()


def test_chunk_validation_ordering_nonce_reuse_and_idempotency(server_config: ServerConfig):
    storage = EncryptedStorage(server_config)
    keys = derive_keys(generate_master_key(), generate_salt())
    _init(storage, size=2 * CHUNK_SIZE)
    n0, c0, h0 = _make_chunk(FILE_ID, 0, 2, b"X" * CHUNK_SIZE, keys, b"n" * 12)

    with pytest.raises(StorageValidationError):
        storage.save_chunk(FILE_ID, OWNER, 2, n0, c0, h0)
    with pytest.raises(StorageValidationError):
        storage.save_chunk(FILE_ID, OWNER, 0, n0, b"short", h0)
    storage.save_chunk(FILE_ID, OWNER, 0, n0, c0, h0)
    # Re-sending the identical chunk is idempotent.
    storage.save_chunk(FILE_ID, OWNER, 0, n0, c0, h0)
    # Reusing the nonce with modified content is rejected.
    with pytest.raises(FileConflictError):
        storage.save_chunk(FILE_ID, OWNER, 0, n0, c0[:-1] + b"Z", h0)
    other_c, other_h = (
        encrypt_chunk(keys.encryption_key, b"Y" * CHUNK_SIZE, n0, build_chunk_aad(FILE_ID, 1, 2)),
        b"h" * 32,
    )
    with pytest.raises(FileConflictError):
        storage.save_chunk(FILE_ID, OWNER, 1, n0, other_c, other_h)


def test_finalize_requires_all_chunks_and_matching_hmacs(server_config: ServerConfig):
    storage = EncryptedStorage(server_config)
    keys = derive_keys(generate_master_key(), generate_salt())
    _init(storage, size=2 * CHUNK_SIZE)
    n0, c0, h0 = _make_chunk(FILE_ID, 0, 2, b"X" * CHUNK_SIZE, keys, b"n" * 12)
    storage.save_chunk(FILE_ID, OWNER, 0, n0, c0, h0)
    bogus = b64encode(b"z" * 32)
    with pytest.raises(StorageValidationError):
        storage.finalize_upload(FILE_ID, OWNER, [b64encode(h0), bogus], bogus)
    with pytest.raises(StorageValidationError):
        storage.finalize_upload(FILE_ID, OWNER, [bogus], bogus)
    with pytest.raises(UnknownFileError):
        storage.get_manifest(FILE_ID, OWNER)


def test_cleanup_incomplete_only_removes_expired(server_config: ServerConfig):
    storage = EncryptedStorage(server_config)
    _init(storage)
    metadata_path = server_config.metadata_dir / f"{FILE_ID}.json"
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    metadata["updated_at"] = (datetime.now(timezone.utc) - timedelta(hours=48)).isoformat()
    metadata_path.write_text(json.dumps(metadata), encoding="utf-8")
    assert storage.cleanup_incomplete() == 1
    assert not metadata_path.exists()
    assert not (server_config.encrypted_dir / FILE_ID).exists()
