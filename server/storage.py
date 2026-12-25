"""Encrypted chunk storage with JSON metadata, UUID-only paths, and atomic writes."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import os
import shutil
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from security.encryption import GCM_TAG_BYTES, NONCE_BYTES
from security.fileops import atomic_write_bytes, ensure_within, sanitize_filename
from security.integrity import HMAC_DIGEST_BYTES

from server.config import ServerConfig


class StorageError(Exception):
    """Base error for stored-file operations."""


class StorageValidationError(StorageError):
    """Raised when a client sends invalid upload data."""


class FileConflictError(StorageError):
    """Raised on duplicate or conflicting file identifiers."""


class UnknownFileError(StorageError):
    """Raised when a file does not exist or is not owned by the requester."""


def validate_uuid(value: str) -> str:
    """Accept only canonical lowercase UUID strings (also prevents traversal)."""
    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError, TypeError) as exc:
        raise StorageValidationError("Invalid file identifier") from exc
    canonical = str(parsed)
    if value != canonical:
        raise StorageValidationError("Invalid file identifier format")
    return canonical


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def decode_b64(value: str, field_name: str) -> bytes:
    try:
        return base64.b64decode(value, validate=True)
    except (ValueError, TypeError) as exc:
        raise StorageValidationError(f"Invalid base64 in {field_name}") from exc


def _encode_b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


class EncryptedStorage:
    """Manage encrypted chunk files and separate JSON metadata files.

    All file paths are derived from validated UUIDs and chunk indices, never
    from client-supplied filenames. Plaintext and keys never touch this class.
    """

    def __init__(self, config: ServerConfig) -> None:
        self._config = config
        self._config.encrypted_dir.mkdir(parents=True, exist_ok=True)
        self._config.metadata_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self._config.encrypted_dir, 0o700)
            os.chmod(self._config.metadata_dir, 0o700)
        except OSError:
            pass
        self._lock = threading.RLock()

    def _metadata_path(self, file_id: str) -> Path:
        canonical = validate_uuid(file_id)
        return ensure_within(self._config.metadata_dir, self._config.metadata_dir / f"{canonical}.json")

    def _file_dir(self, file_id: str) -> Path:
        canonical = validate_uuid(file_id)
        return ensure_within(self._config.encrypted_dir, self._config.encrypted_dir / canonical)

    def _chunk_path(self, file_id: str, index: int) -> Path:
        if not isinstance(index, int) or isinstance(index, bool) or index < 0:
            raise StorageValidationError("Invalid chunk index")
        return ensure_within(self._file_dir(file_id), self._file_dir(file_id) / f"{index:08d}.bin")

    def _load_metadata(self, file_id: str) -> dict[str, Any]:
        path = self._metadata_path(file_id)
        if not path.is_file():
            raise UnknownFileError("File not found")
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise StorageError("Stored metadata is unreadable") from exc
        if not isinstance(data, dict):
            raise StorageError("Stored metadata is invalid")
        return data

    def _save_metadata(self, file_id: str, metadata: dict[str, Any]) -> None:
        payload = json.dumps(metadata, separators=(",", ":")).encode("utf-8")
        atomic_write_bytes(self._metadata_path(file_id), payload)

    @staticmethod
    def _public_metadata(metadata: dict[str, Any]) -> dict[str, Any]:
        """Return a safe metadata view without secrets or internal hashes."""
        return {
            "file_id": metadata["file_id"],
            "owner": metadata["owner"],
            "original_filename": metadata["original_filename"],
            "plaintext_size": metadata["plaintext_size"],
            "chunk_size": metadata["chunk_size"],
            "total_chunks": metadata["total_chunks"],
            "status": metadata["status"],
            "created_at": metadata["created_at"],
            "updated_at": metadata["updated_at"],
            "uploaded_chunks": sorted(int(key) for key in metadata["chunks"]),
            "file_hmac": metadata.get("file_hmac"),
        }

    def _require_owner(self, metadata: dict[str, Any], owner: str) -> None:
        if not hmac.compare_digest(str(metadata["owner"]), owner):
            raise UnknownFileError("File not found")

    def init_upload(
        self,
        file_id: str,
        owner: str,
        original_filename: str,
        plaintext_size: int,
        chunk_size: int,
        total_chunks: int,
        resume_token_hash: str,
        resume: bool = False,
    ) -> dict[str, Any]:
        """Create a new upload session or resume an existing incomplete one."""
        canonical = validate_uuid(file_id)
        try:
            filename = sanitize_filename(original_filename)
        except ValueError as exc:
            raise StorageValidationError(str(exc)) from exc
        if not 1 <= plaintext_size <= self._config.max_file_bytes:
            raise StorageValidationError("File size exceeds allowed limit or is empty")
        if not 4096 <= chunk_size <= 4 * 1024 * 1024:
            raise StorageValidationError("Invalid chunk size")
        expected_chunks = math.ceil(plaintext_size / chunk_size)
        if total_chunks != expected_chunks or total_chunks > self._config.max_chunks:
            raise StorageValidationError("Chunk count does not match file size")
        if len(resume_token_hash) != 64:
            raise StorageValidationError("Invalid resume token hash")

        with self._lock:
            metadata_path = self._metadata_path(canonical)
            if metadata_path.exists():
                existing = self._load_metadata(canonical)
                self._require_owner(existing, owner)
                if not resume:
                    raise FileConflictError("File identifier already exists")
                if existing["status"] == "complete":
                    raise FileConflictError("Upload is already complete")
                matches = (
                    hmac.compare_digest(str(existing["resume_token_hash"]), resume_token_hash)
                    and existing["original_filename"] == filename
                    and existing["plaintext_size"] == plaintext_size
                    and existing["chunk_size"] == chunk_size
                    and existing["total_chunks"] == total_chunks
                )
                if not matches:
                    raise FileConflictError("Resume parameters do not match existing upload")
                return self._public_metadata(existing)

            now = _utc_now()
            metadata: dict[str, Any] = {
                "file_id": canonical,
                "owner": owner,
                "original_filename": filename,
                "plaintext_size": plaintext_size,
                "chunk_size": chunk_size,
                "total_chunks": total_chunks,
                "status": "incomplete",
                "created_at": now,
                "updated_at": now,
                "resume_token_hash": resume_token_hash,
                "chunks": {},
                "file_hmac": None,
            }
            file_dir = self._file_dir(canonical)
            file_dir.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(file_dir, 0o700)
            except OSError:
                pass
            self._save_metadata(canonical, metadata)
            return self._public_metadata(metadata)

    def save_chunk(
        self,
        file_id: str,
        owner: str,
        index: int,
        nonce: bytes,
        ciphertext: bytes,
        chunk_hmac: bytes,
    ) -> dict[str, Any]:
        """Validate and atomically store one encrypted chunk (idempotent)."""
        canonical = validate_uuid(file_id)
        if len(nonce) != NONCE_BYTES:
            raise StorageValidationError("Invalid nonce length")
        if len(chunk_hmac) != HMAC_DIGEST_BYTES:
            raise StorageValidationError("Invalid chunk HMAC length")

        with self._lock:
            metadata = self._load_metadata(canonical)
            self._require_owner(metadata, owner)
            if metadata["status"] == "complete":
                raise FileConflictError("Cannot modify a completed upload")
            if not isinstance(index, int) or index < 0 or index >= metadata["total_chunks"]:
                raise StorageValidationError("Chunk index out of bounds")

            chunk_size = int(metadata["chunk_size"])
            plaintext_size = int(metadata["plaintext_size"])
            total_chunks = int(metadata["total_chunks"])
            expected_plaintext = (
                chunk_size if index < total_chunks - 1 else plaintext_size - (total_chunks - 1) * chunk_size
            )
            if len(ciphertext) != expected_plaintext + GCM_TAG_BYTES:
                raise StorageValidationError("Unexpected ciphertext length")

            nonce_b64 = _encode_b64(nonce)
            hmac_b64 = _encode_b64(chunk_hmac)
            ciphertext_hash = hashlib.sha256(ciphertext).hexdigest()
            existing = metadata["chunks"].get(str(index))

            for other_index, record in metadata["chunks"].items():
                if record["nonce"] == nonce_b64 and not (existing and int(other_index) == index):
                    raise FileConflictError("Nonce already used by another chunk")
            if existing is not None:
                if (
                    existing["nonce"] == nonce_b64
                    and existing["chunk_hmac"] == hmac_b64
                    and existing["ciphertext_hash"] == ciphertext_hash
                ):
                    return self._public_metadata(metadata)
                raise FileConflictError("Chunk already uploaded with different content")

            atomic_write_bytes(self._chunk_path(canonical, index), ciphertext)
            metadata["chunks"][str(index)] = {
                "nonce": nonce_b64,
                "ciphertext_size": len(ciphertext),
                "ciphertext_hash": ciphertext_hash,
                "chunk_hmac": hmac_b64,
            }
            metadata["updated_at"] = _utc_now()
            self._save_metadata(canonical, metadata)
            return self._public_metadata(metadata)

    def uploaded_chunks(self, file_id: str, owner: str) -> dict[str, Any]:
        """Return stored chunk indices and HMACs for resuming an upload."""
        with self._lock:
            metadata = self._load_metadata(validate_uuid(file_id))
            self._require_owner(metadata, owner)
            indices = sorted(int(key) for key in metadata["chunks"])
            return {
                "uploaded_chunks": indices,
                "chunk_hmacs": {
                    str(index): metadata["chunks"][str(index)]["chunk_hmac"] for index in indices
                },
            }

    def finalize_upload(
        self,
        file_id: str,
        owner: str,
        chunk_hmacs: list[str],
        file_hmac: str,
    ) -> dict[str, Any]:
        """Mark an upload complete after verifying manifest consistency."""
        canonical = validate_uuid(file_id)
        with self._lock:
            metadata = self._load_metadata(canonical)
            self._require_owner(metadata, owner)
            if metadata["status"] == "complete":
                raise FileConflictError("Upload is already complete")
            total_chunks = int(metadata["total_chunks"])
            if len(chunk_hmacs) != total_chunks:
                raise StorageValidationError("Manifest chunk HMAC count mismatch")
            if len(decode_b64(file_hmac, "file_hmac")) != HMAC_DIGEST_BYTES:
                raise StorageValidationError("Invalid file HMAC length")

            for index in range(total_chunks):
                stored = metadata["chunks"].get(str(index))
                if stored is None:
                    raise StorageValidationError(f"Missing chunk {index}")
                provided = decode_b64(chunk_hmacs[index], f"chunk_hmac[{index}]")
                if len(provided) != HMAC_DIGEST_BYTES or not hmac.compare_digest(
                    provided, decode_b64(stored["chunk_hmac"], "stored chunk_hmac")
                ):
                    raise StorageValidationError("Manifest HMAC does not match stored chunk")

            metadata["file_hmac"] = file_hmac
            metadata["status"] = "complete"
            metadata["updated_at"] = _utc_now()
            self._save_metadata(canonical, metadata)
            return self._public_metadata(metadata)

    def get_manifest(self, file_id: str, owner: str) -> dict[str, Any]:
        """Return the manifest of a completed file (no ciphertext or keys)."""
        with self._lock:
            metadata = self._load_metadata(validate_uuid(file_id))
            self._require_owner(metadata, owner)
            if metadata["status"] != "complete":
                raise UnknownFileError("File is not available for download")
            return self._public_metadata(metadata)

    def get_chunk(self, file_id: str, owner: str, index: int) -> dict[str, Any]:
        """Return one encrypted chunk and its authentication metadata."""
        canonical = validate_uuid(file_id)
        with self._lock:
            metadata = self._load_metadata(canonical)
            self._require_owner(metadata, owner)
            if metadata["status"] != "complete":
                raise UnknownFileError("File is not available for download")
            if not isinstance(index, int) or index < 0 or index >= metadata["total_chunks"]:
                raise StorageValidationError("Chunk index out of bounds")
            record = metadata["chunks"].get(str(index))
            if record is None:
                raise StorageError("Encrypted chunk is missing")
            ciphertext = self._chunk_path(canonical, index).read_bytes()
            return {
                "index": index,
                "nonce": record["nonce"],
                "chunk_hmac": record["chunk_hmac"],
                "ciphertext": _encode_b64(ciphertext),
            }

    def list_files(self, owner: str) -> list[dict[str, Any]]:
        """List metadata for files owned by ``owner``."""
        with self._lock:
            results: list[dict[str, Any]] = []
            for path in sorted(self._config.metadata_dir.glob("*.json")):
                try:
                    metadata = json.loads(path.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    continue
                if isinstance(metadata, dict) and metadata.get("owner") == owner:
                    results.append(self._public_metadata(metadata))
            return sorted(results, key=lambda item: item["created_at"], reverse=True)

    def delete_file(self, file_id: str, owner: str, require_incomplete: bool = False) -> None:
        """Delete metadata and all encrypted chunks for an owned file."""
        canonical = validate_uuid(file_id)
        with self._lock:
            metadata = self._load_metadata(canonical)
            self._require_owner(metadata, owner)
            if require_incomplete and metadata["status"] == "complete":
                raise FileConflictError("File is complete; use the delete endpoint instead")
            shutil.rmtree(self._file_dir(canonical), ignore_errors=True)
            self._metadata_path(canonical).unlink(missing_ok=True)

    def cleanup_incomplete(self, max_age_hours: int | None = None) -> int:
        """Remove incomplete uploads older than the configured TTL; return count."""
        hours = max_age_hours if max_age_hours is not None else self._config.incomplete_ttl_hours
        cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
        removed = 0
        with self._lock:
            for path in list(self._config.metadata_dir.glob("*.json")):
                try:
                    metadata = json.loads(path.read_text(encoding="utf-8"))
                    if metadata.get("status") == "complete":
                        continue
                    updated = datetime.fromisoformat(metadata["updated_at"])
                except (OSError, json.JSONDecodeError, KeyError, ValueError, TypeError):
                    continue
                if updated < cutoff:
                    canonical = validate_uuid(metadata["file_id"])
                    shutil.rmtree(self._file_dir(canonical), ignore_errors=True)
                    self._metadata_path(canonical).unlink(missing_ok=True)
                    removed += 1
        return removed
