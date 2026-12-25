"""Client-side chunked encryption and resumable upload."""

from __future__ import annotations

import hashlib
import math
import secrets
import uuid
from pathlib import Path
from typing import Callable

from client.api import ApiClient
from security.encryption import build_chunk_aad, encrypt_chunk
from security.fileops import sanitize_filename
from security.integrity import compute_chunk_hmac, compute_file_hmac
from security.key_manager import (
    KeyBundle,
    KeyManagerError,
    NonceRegistry,
    b64decode,
    b64encode,
    generate_master_key,
    generate_salt,
    load_key_bundle,
    save_key_bundle,
)

CHUNK_SIZE = 1024 * 1024
BUNDLE_SAVE_INTERVAL = 10
ProgressCallback = Callable[[int, int], None]


class UploadError(Exception):
    """Raised when an upload cannot be completed safely."""


def _resume_token_hash(resume_token: bytes) -> str:
    return hashlib.sha256(resume_token).hexdigest()


def bundle_path(key_dir: Path, file_id: str) -> Path:
    """Return the local key-bundle path for a canonical UUID."""
    return key_dir / f"{uuid.UUID(file_id)}.json"


def find_resumable_bundle(
    source_path: Path,
    key_dir: Path,
    passphrase: str,
) -> KeyBundle | None:
    """Find an incomplete key bundle whose source file is unchanged."""
    if not key_dir.is_dir():
        return None
    resolved = source_path.resolve()
    size = source_path.stat().st_size
    candidates: list[tuple[float, KeyBundle]] = []
    for path in key_dir.glob("*.json"):
        try:
            bundle = load_key_bundle(path, passphrase)
        except (KeyManagerError, ValueError):
            continue
        if (
            bundle.upload_status == "incomplete"
            and Path(bundle.source_path).resolve() == resolved
            and bundle.plaintext_size == size
        ):
            candidates.append((path.stat().st_mtime, bundle))
    if not candidates:
        return None
    return max(candidates, key=lambda item: item[0])[1]


def create_key_bundle(source_path: Path, chunk_size: int = CHUNK_SIZE) -> KeyBundle:
    """Generate fresh per-file keys, UUID, and resume token for an upload."""
    resolved = source_path.resolve()
    size = resolved.stat().st_size
    if size < 1:
        raise UploadError("Empty files are not supported")
    return KeyBundle(
        file_id=str(uuid.uuid4()),
        original_filename=sanitize_filename(resolved.name),
        source_path=str(resolved),
        plaintext_size=size,
        chunk_size=chunk_size,
        total_chunks=math.ceil(size / chunk_size),
        master_key=generate_master_key(),
        salt=generate_salt(),
        resume_token=secrets.token_bytes(32),
        nonces=NonceRegistry(),
    )


def upload_file(
    api: ApiClient,
    source_path: Path,
    key_dir: Path,
    passphrase: str,
    bundle: KeyBundle | None = None,
    progress_callback: ProgressCallback | None = None,
    chunk_size: int = CHUNK_SIZE,
) -> dict[str, object]:
    """Encrypt and upload a file in chunks, resuming from server state if needed.

    Keys, nonces, HMACs, and plaintext never leave the client except as
    authenticated ciphertext and integrity tags. The local key bundle is
    updated during upload so an interrupted transfer can be resumed safely.
    """
    resolved = source_path.resolve()
    if not resolved.is_file():
        raise UploadError("Source path does not point to a readable file")
    size = resolved.stat().st_size
    if size < 1:
        raise UploadError("Empty files are not supported")

    if bundle is None:
        bundle = create_key_bundle(resolved, chunk_size=chunk_size)
    else:
        if Path(bundle.source_path).resolve() != resolved or bundle.plaintext_size != size:
            raise UploadError("Source file changed since the upload session started")
        if bundle.upload_status == "complete":
            raise UploadError("This upload session is already complete")

    keys = bundle.derived_keys
    file_id = bundle.file_id
    key_path = bundle_path(key_dir, file_id)

    api.init_upload(
        file_id=file_id,
        original_filename=bundle.original_filename,
        plaintext_size=bundle.plaintext_size,
        chunk_size=bundle.chunk_size,
        total_chunks=bundle.total_chunks,
        resume_token_hash=_resume_token_hash(bundle.resume_token),
        resume=bundle.upload_status == "incomplete" and bool(bundle.nonces.encoded),
    )
    save_key_bundle(key_path, bundle, passphrase)

    state = api.get_uploaded_chunks(file_id)
    uploaded = set(int(index) for index in state["uploaded_chunks"])
    for index_str, digest in state.get("chunk_hmacs", {}).items():
        index = int(index_str)
        if index in bundle.chunk_hmacs and bundle.chunk_hmacs[index] != digest:
            raise UploadError(f"Conflicting HMAC for already uploaded chunk {index}")
        bundle.chunk_hmacs[index] = digest

    total = bundle.plaintext_size
    chunk_size = bundle.chunk_size
    if progress_callback:
        progress_callback(0, total)

    try:
        with resolved.open("rb") as source_file:
            for index in range(bundle.total_chunks):
                if index in uploaded:
                    if index not in bundle.chunk_hmacs:
                        raise UploadError(f"Missing HMAC for uploaded chunk {index}")
                    if progress_callback:
                        progress_callback(min((index + 1) * chunk_size, total), total)
                    continue

                expected_plaintext = (
                    chunk_size
                    if index < bundle.total_chunks - 1
                    else total - (bundle.total_chunks - 1) * chunk_size
                )
                source_file.seek(index * chunk_size)
                plaintext = source_file.read(expected_plaintext)
                if len(plaintext) != expected_plaintext:
                    raise UploadError("Source file size changed during upload")

                nonce = bundle.nonces.next_nonce()
                aad = build_chunk_aad(file_id, index, bundle.total_chunks)
                ciphertext = encrypt_chunk(keys.encryption_key, plaintext, nonce, aad)
                chunk_hmac = compute_chunk_hmac(
                    keys.hmac_key, file_id, index, nonce, ciphertext
                )
                api.upload_chunk(
                    file_id=file_id,
                    index=index,
                    nonce=b64encode(nonce),
                    ciphertext=b64encode(ciphertext),
                    chunk_hmac=b64encode(chunk_hmac),
                )
                bundle.chunk_hmacs[index] = b64encode(chunk_hmac)
                uploaded.add(index)
                if len(uploaded) % BUNDLE_SAVE_INTERVAL == 0:
                    save_key_bundle(key_path, bundle, passphrase)
                if progress_callback:
                    progress_callback(min((index + 1) * chunk_size, total), total)

        ordered_hmacs = [bundle.chunk_hmacs[index] for index in range(bundle.total_chunks)]
        file_hmac = compute_file_hmac(
            keys.hmac_key, file_id, [b64decode(value) for value in ordered_hmacs]
        )
        file_hmac_b64 = b64encode(file_hmac)
        api.finalize_upload(file_id, ordered_hmacs, file_hmac_b64)
        bundle.file_hmac = file_hmac_b64
        bundle.upload_status = "complete"
        save_key_bundle(key_path, bundle, passphrase)
        return {
            "file_id": file_id,
            "original_filename": bundle.original_filename,
            "plaintext_size": total,
            "total_chunks": bundle.total_chunks,
            "status": "complete",
        }
    except (Exception, KeyboardInterrupt):
        try:
            save_key_bundle(key_path, bundle, passphrase)
        except KeyManagerError:
            pass
        raise
