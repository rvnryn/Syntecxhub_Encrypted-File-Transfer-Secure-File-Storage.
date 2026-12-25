"""Client-side integrity verification, AES-GCM decryption, and atomic download."""

from __future__ import annotations

import os
import secrets
from pathlib import Path
from typing import Any, Callable, Iterator

from client.api import ApiClient
from security.encryption import (
    GCM_TAG_BYTES,
    NONCE_BYTES,
    AuthenticationError,
    build_chunk_aad,
    decrypt_chunk,
)
from security.fileops import ensure_within, sanitize_filename
from security.integrity import HMAC_DIGEST_BYTES, verify_chunk_hmac, verify_file_hmac
from security.key_manager import KeyBundle, b64decode

ProgressCallback = Callable[[int, int], None]


class IntegrityError(Exception):
    """Raised when HMAC or AES-GCM verification fails."""


class DownloadError(Exception):
    """Raised when a download cannot be completed safely."""


def _expected_plaintext_len(index: int, manifest: dict[str, Any]) -> int:
    chunk_size = int(manifest["chunk_size"])
    total_chunks = int(manifest["total_chunks"])
    plaintext_size = int(manifest["plaintext_size"])
    if index < total_chunks - 1:
        return chunk_size
    return plaintext_size - (total_chunks - 1) * chunk_size


def _validate_manifest(bundle: KeyBundle, manifest: dict[str, Any]) -> None:
    if manifest.get("file_id") != bundle.file_id:
        raise IntegrityError("Manifest file identifier mismatch")
    if manifest.get("status") != "complete":
        raise IntegrityError("File is not complete")
    for field in ("plaintext_size", "chunk_size", "total_chunks"):
        if manifest.get(field) != getattr(bundle, field):
            raise IntegrityError(f"Manifest {field} does not match local key bundle")
    if bundle.file_hmac and manifest.get("file_hmac") != bundle.file_hmac:
        raise IntegrityError("Manifest file HMAC does not match local key bundle")
    try:
        file_hmac = b64decode(manifest["file_hmac"])
    except (KeyError, ValueError) as exc:
        raise IntegrityError("Invalid file HMAC in manifest") from exc
    if len(file_hmac) != HMAC_DIGEST_BYTES:
        raise IntegrityError("Invalid file HMAC length")


def _iter_hmac_verified_chunks(
    api: ApiClient,
    bundle: KeyBundle,
    manifest: dict[str, Any],
    progress_callback: ProgressCallback | None = None,
) -> Iterator[tuple[int, bytes, bytes, bytes]]:
    """Yield chunks only after per-chunk HMAC-SHA256 verification succeeds."""
    hmac_key = bundle.derived_keys.hmac_key
    total_chunks = int(manifest["total_chunks"])
    seen_nonces: set[bytes] = set()

    for index in range(total_chunks):
        chunk = api.get_chunk(bundle.file_id, index)
        if chunk.get("index") != index:
            raise IntegrityError(f"Chunk ordering mismatch at index {index}")
        try:
            nonce = b64decode(chunk["nonce"])
            ciphertext = b64decode(chunk["ciphertext"])
            digest = b64decode(chunk["chunk_hmac"])
        except (KeyError, ValueError) as exc:
            raise IntegrityError(f"Malformed chunk data at index {index}") from exc
        if len(nonce) != NONCE_BYTES or nonce in seen_nonces:
            raise IntegrityError(f"Invalid or repeated nonce at index {index}")
        seen_nonces.add(nonce)
        expected_len = _expected_plaintext_len(index, manifest) + GCM_TAG_BYTES
        if len(ciphertext) != expected_len or len(digest) != HMAC_DIGEST_BYTES:
            raise IntegrityError(f"Unexpected chunk size or HMAC length at index {index}")
        if not verify_chunk_hmac(hmac_key, bundle.file_id, index, nonce, ciphertext, digest):
            raise IntegrityError(f"HMAC-SHA256 verification failed for chunk {index}")
        yield index, nonce, ciphertext, digest
        if progress_callback:
            progress_callback(index + 1, total_chunks)


def verify_remote_file(
    api: ApiClient,
    bundle: KeyBundle,
    progress_callback: ProgressCallback | None = None,
) -> dict[str, Any]:
    """Verify chunk ordering, nonces, per-chunk HMACs, and the whole-file HMAC.

    This runs before any decryption and before any plaintext is written.
    """
    manifest = api.get_manifest(bundle.file_id)
    _validate_manifest(bundle, manifest)
    chunk_hmacs = [
        digest
        for _index, _nonce, _ciphertext, digest in _iter_hmac_verified_chunks(
            api, bundle, manifest, progress_callback
        )
    ]
    expected_file_hmac = b64decode(manifest["file_hmac"])
    if not verify_file_hmac(bundle.derived_keys.hmac_key, bundle.file_id, chunk_hmacs, expected_file_hmac):
        raise IntegrityError("Whole-file HMAC-SHA256 verification failed")
    return {
        "file_id": bundle.file_id,
        "original_filename": bundle.original_filename,
        "plaintext_size": bundle.plaintext_size,
        "total_chunks": bundle.total_chunks,
        "file_hmac": manifest["file_hmac"],
        "hmac_verified": True,
    }


def verify_all_authentication(
    api: ApiClient,
    bundle: KeyBundle,
    progress_callback: ProgressCallback | None = None,
) -> dict[str, Any]:
    """Verify HMACs and all AES-GCM authentication tags without writing plaintext."""
    result = verify_remote_file(api, bundle, progress_callback)
    manifest = api.get_manifest(bundle.file_id)
    encryption_key = bundle.derived_keys.encryption_key
    for index, nonce, ciphertext, _digest in _iter_hmac_verified_chunks(api, bundle, manifest):
        aad = build_chunk_aad(bundle.file_id, index, bundle.total_chunks)
        try:
            decrypt_chunk(encryption_key, ciphertext, nonce, aad)
        except AuthenticationError as exc:
            raise IntegrityError(f"AES-GCM verification failed for chunk {index}") from exc
    result["gcm_verified"] = True
    return result


def decrypt_and_write(
    api: ApiClient,
    bundle: KeyBundle,
    manifest: dict[str, Any],
    destination: Path,
    overwrite: bool = False,
    progress_callback: ProgressCallback | None = None,
) -> None:
    """Decrypt verified chunks into a temporary file, then atomically replace target."""
    if destination.exists() and not overwrite:
        raise DownloadError("Destination file already exists; pass overwrite=True to replace it")

    encryption_key = bundle.derived_keys.encryption_key
    destination.parent.mkdir(parents=True, exist_ok=True)
    part_path = destination.with_name(f".{destination.name}.{secrets.token_hex(6)}.part")
    fd = os.open(part_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        written = 0
        with os.fdopen(fd, "wb") as handle:
            for index, nonce, ciphertext, _digest in _iter_hmac_verified_chunks(
                api, bundle, manifest, progress_callback
            ):
                aad = build_chunk_aad(bundle.file_id, index, bundle.total_chunks)
                try:
                    plaintext = decrypt_chunk(encryption_key, ciphertext, nonce, aad)
                except AuthenticationError as exc:
                    raise IntegrityError(f"AES-GCM verification failed for chunk {index}") from exc
                handle.write(plaintext)
                written += len(plaintext)
            if written != bundle.plaintext_size:
                raise IntegrityError("Decrypted size does not match expected plaintext size")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(part_path, destination)
    except BaseException:
        part_path.unlink(missing_ok=True)
        raise


def download_file(
    api: ApiClient,
    download_dir: Path,
    bundle: KeyBundle,
    overwrite: bool = False,
    progress_callback: ProgressCallback | None = None,
    filename: str | None = None,
) -> dict[str, Any]:
    """Verify HMACs, decrypt with AES-GCM, and atomically save the original file."""
    safe_name = sanitize_filename(filename or bundle.original_filename)
    destination = ensure_within(download_dir, download_dir / safe_name)

    def _phase_progress(offset: int) -> ProgressCallback | None:
        if progress_callback is None:
            return None
        return lambda done, total: progress_callback(offset + done, total * 2)

    result = verify_remote_file(api, bundle, _phase_progress(0))
    manifest = api.get_manifest(bundle.file_id)
    decrypt_and_write(
        api,
        bundle,
        manifest,
        destination,
        overwrite=overwrite,
        progress_callback=_phase_progress(bundle.total_chunks),
    )
    result.update({"gcm_verified": True, "output_path": str(destination)})
    return result
