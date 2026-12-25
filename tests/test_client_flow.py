"""End-to-end client API tests: upload, resume, verify, decrypt, and tamper detection."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from client.api import ApiClient, ApiError
from client.downloader import IntegrityError, download_file, verify_all_authentication
from client.uploader import (
    bundle_path,
    create_key_bundle,
    find_resumable_bundle,
    upload_file,
)
from security.encryption import build_chunk_aad, encrypt_chunk
from security.integrity import compute_chunk_hmac
from security.key_manager import b64encode, load_key_bundle
from tests.conftest import CHUNK_SIZE, PASSPHRASE

MARKER = b"INTERNAL_PLAINTEXT_MARKER_DO_NOT_STORE"


def _write_test_file(path: Path, size: int) -> bytes:
    content = MARKER + bytes((i * 31 + 7) % 251 for i in range(size - len(MARKER)))
    path.write_bytes(content)
    return content


def _progress_collector():
    updates: list[int] = []
    return updates, lambda done, total: updates.append(done)


def test_full_upload_download_and_encrypted_storage(
    api_client: ApiClient, server_config, tmp_path: Path
):
    source = tmp_path / "secret_report.bin"
    content = _write_test_file(source, 15_000)
    key_dir = tmp_path / "keys"
    download_dir = tmp_path / "downloads"

    updates, progress = _progress_collector()
    bundle = create_key_bundle(source, chunk_size=CHUNK_SIZE)
    result = upload_file(
        api_client, source, key_dir, PASSPHRASE, bundle=bundle, progress_callback=progress, chunk_size=CHUNK_SIZE
    )
    assert result["status"] == "complete"
    assert result["total_chunks"] == 4
    assert updates[-1] == len(content)
    assert updates == sorted(updates)

    stored_chunks = list(server_config.encrypted_dir.rglob("*.bin"))
    assert len(stored_chunks) == 4
    assert all(MARKER not in chunk.read_bytes() for chunk in stored_chunks)

    saved_bundle = load_key_bundle(bundle_path(key_dir, result["file_id"]), PASSPHRASE)
    verification = verify_all_authentication(api_client, saved_bundle)
    assert verification["hmac_verified"] is True
    assert verification["gcm_verified"] is True

    download_updates, download_progress = _progress_collector()
    download = download_file(
        api_client, download_dir, saved_bundle, progress_callback=download_progress
    )
    assert download["gcm_verified"] is True
    assert Path(download["output_path"]).read_bytes() == content
    assert download_updates[-1] == 2 * saved_bundle.total_chunks
    assert list(download_dir.iterdir()) == [Path(download["output_path"])]


def test_tampered_ciphertext_detected_and_existing_file_preserved(
    api_client: ApiClient, server_config, tmp_path: Path
):
    source = tmp_path / "doc.txt"
    content = _write_test_file(source, 6000)
    key_dir = tmp_path / "keys"
    download_dir = tmp_path / "downloads"
    download_dir.mkdir()
    existing = download_dir / "doc.txt"
    existing.write_bytes(b"PREVIOUS SAFE VERSION")

    result = upload_file(api_client, source, key_dir, PASSPHRASE, chunk_size=CHUNK_SIZE)
    bundle = load_key_bundle(bundle_path(key_dir, result["file_id"]), PASSPHRASE)

    chunk_file = server_config.encrypted_dir / bundle.file_id / "00000000.bin"
    original_chunk = chunk_file.read_bytes()
    data = bytearray(original_chunk)
    data[10] ^= 0x01
    chunk_file.write_bytes(bytes(data))

    with pytest.raises(IntegrityError, match="HMAC-SHA256 verification failed for chunk 0"):
        download_file(api_client, download_dir, bundle)
    assert existing.read_bytes() == b"PREVIOUS SAFE VERSION"
    assert not list(download_dir.glob("*.part"))

    # Restore the ciphertext and tamper only the whole-file HMAC in metadata.
    chunk_file.write_bytes(original_chunk)
    metadata_path = server_config.metadata_dir / f"{bundle.file_id}.json"
    import json

    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    metadata["file_hmac"] = b64encode(b"0" * 32)
    metadata_path.write_text(json.dumps(metadata), encoding="utf-8")
    # Without a cached file HMAC, the client must still reject via keyed verification.
    bundle.file_hmac = None
    with pytest.raises(IntegrityError, match="Whole-file HMAC"):
        verify_all_authentication(api_client, bundle)
    assert content != existing.read_bytes()


def test_large_file_upload_with_many_chunks(api_client: ApiClient, tmp_path: Path):
    source = tmp_path / "large.bin"
    content = _write_test_file(source, 150 * 1024)
    key_dir = tmp_path / "keys"
    download_dir = tmp_path / "downloads"

    updates, progress = _progress_collector()
    result = upload_file(
        api_client, source, key_dir, PASSPHRASE, progress_callback=progress, chunk_size=CHUNK_SIZE
    )
    assert result["total_chunks"] == 38
    assert updates[-1] == len(content)

    bundle = load_key_bundle(bundle_path(key_dir, result["file_id"]), PASSPHRASE)
    assert verify_all_authentication(api_client, bundle)["gcm_verified"] is True
    downloaded = download_file(api_client, download_dir, bundle)
    assert Path(downloaded["output_path"]).read_bytes() == content


def test_interrupted_upload_resumes_without_nonce_reuse(
    api_client: ApiClient, tmp_path: Path
):
    source = tmp_path / "resume.txt"
    content = _write_test_file(source, 10_000)
    keys_dir = tmp_path / "keys"
    download_dir = tmp_path / "downloads"

    bundle = create_key_bundle(source, chunk_size=CHUNK_SIZE)
    keys = bundle.derived_keys
    api_client.init_upload(
        file_id=bundle.file_id,
        original_filename=bundle.original_filename,
        plaintext_size=bundle.plaintext_size,
        chunk_size=bundle.chunk_size,
        total_chunks=bundle.total_chunks,
        resume_token_hash=hashlib.sha256(bundle.resume_token).hexdigest(),
    )

    # Simulate an interruption after 2 of 3 chunks were uploaded successfully.
    with source.open("rb") as handle:
        for index in (0, 1):
            plaintext = handle.read(CHUNK_SIZE)
            nonce = bundle.nonces.next_nonce()
            ciphertext = encrypt_chunk(
                keys.encryption_key, plaintext, nonce, build_chunk_aad(bundle.file_id, index, 3)
            )
            digest = compute_chunk_hmac(keys.hmac_key, bundle.file_id, index, nonce, ciphertext)
            api_client.upload_chunk(
                bundle.file_id, index, b64encode(nonce), b64encode(ciphertext), b64encode(digest)
            )
            bundle.chunk_hmacs[index] = b64encode(digest)

    from security.key_manager import save_key_bundle

    key_file = bundle_path(keys_dir, bundle.file_id)
    save_key_bundle(key_file, bundle, PASSPHRASE)
    assert find_resumable_bundle(source, keys_dir, PASSPHRASE).file_id == bundle.file_id

    saved_bundle = load_key_bundle(key_file, PASSPHRASE)
    result = upload_file(
        api_client, source, keys_dir, PASSPHRASE, bundle=saved_bundle, chunk_size=CHUNK_SIZE
    )
    assert result["status"] == "complete"
    assert result["total_chunks"] == 3

    resumed = load_key_bundle(bundle_path(keys_dir, bundle.file_id), PASSPHRASE)
    assert len(resumed.nonces.encoded) == 3
    assert len(set(resumed.nonces.encoded)) == 3

    downloaded = download_file(api_client, download_dir, resumed)
    assert Path(downloaded["output_path"]).read_bytes() == content


def test_download_overwrite_protection(api_client: ApiClient, tmp_path: Path):
    source = tmp_path / "a.txt"
    _write_test_file(source, 5000)
    keys_dir = tmp_path / "keys"
    download_dir = tmp_path / "downloads"
    result = upload_file(api_client, source, keys_dir, PASSPHRASE, chunk_size=CHUNK_SIZE)
    bundle = load_key_bundle(bundle_path(keys_dir, result["file_id"]), PASSPHRASE)

    target = download_dir / "a.txt"
    target.parent.mkdir()
    target.write_bytes(b"KEEP ME")
    with pytest.raises(Exception, match="already exists"):
        download_file(api_client, download_dir, bundle)
    assert target.read_bytes() == b"KEEP ME"

    downloaded = download_file(api_client, download_dir, bundle, overwrite=True)
    assert Path(downloaded["output_path"]).read_bytes() == source.read_bytes()
