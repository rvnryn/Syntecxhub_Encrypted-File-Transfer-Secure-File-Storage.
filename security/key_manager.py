"""Client-side key generation, HKDF derivation, and protected key bundles.

Keys are created and stored only on the client. The server never receives a
master key, an AES key, an HMAC key, or a key-bundle passphrase.
"""

from __future__ import annotations

import base64
import getpass
import json
import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from security.fileops import atomic_write_bytes, restrict_file_permissions

MASTER_KEY_BYTES = 32
HKDF_SALT_BYTES = 16
NONCE_BYTES = 12
PBKDF2_ITERATIONS = 600_000
BUNDLE_VERSION = 1
ENC_KEY_INFO = b"encrypted-file-transfer/aes-256-gcm/v1"
HMAC_KEY_INFO = b"encrypted-file-transfer/hmac-sha256/v1"


class KeyManagerError(Exception):
    """Base error for key management failures."""


class PassphraseError(KeyManagerError):
    """Raised when a key bundle cannot be unlocked."""


class NonceReuseError(KeyManagerError):
    """Raised if a nonce would be reused with the same encryption key."""


def b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64decode(value: str) -> bytes:
    try:
        return base64.b64decode(value, validate=True)
    except Exception as exc:
        raise ValueError("Invalid base64 value") from exc


@dataclass(frozen=True)
class DerivedKeys:
    """Independently derived encryption and integrity keys for one file."""

    encryption_key: bytes
    hmac_key: bytes


def generate_master_key() -> bytes:
    """Generate a cryptographically secure 256-bit per-file master key."""
    return secrets.token_bytes(MASTER_KEY_BYTES)


def generate_salt() -> bytes:
    """Generate a random HKDF salt for one file."""
    return secrets.token_bytes(HKDF_SALT_BYTES)


def derive_keys(master_key: bytes, salt: bytes) -> DerivedKeys:
    """Derive independent AES-256-GCM and HMAC-SHA256 keys using HKDF-SHA256.

    Domain-separated ``info`` labels guarantee that the authentication key is
    cryptographically independent of the encryption key.
    """
    if len(master_key) != MASTER_KEY_BYTES:
        raise ValueError("Master key must be 32 bytes")
    if len(salt) < 8:
        raise ValueError("HKDF salt must be at least 8 bytes")

    def _derive(info: bytes) -> bytes:
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            info=info,
        ).derive(master_key)

    return DerivedKeys(
        encryption_key=_derive(ENC_KEY_INFO),
        hmac_key=_derive(HMAC_KEY_INFO),
    )


class NonceRegistry:
    """Generate unique 96-bit nonces and refuse any reuse under one key.

    Used nonces are persisted in the local key bundle so that resuming an
    interrupted upload cannot accidentally repeat a nonce.
    """

    def __init__(self, used: Iterable[bytes] = ()) -> None:
        self._used: set[bytes] = set()
        for nonce in used:
            if len(nonce) != NONCE_BYTES:
                raise ValueError("Nonce must be 12 bytes")
            self._used.add(nonce)

    @classmethod
    def from_encoded(cls, encoded: Iterable[str]) -> NonceRegistry:
        return cls(b64decode(value) for value in encoded)

    def next_nonce(self) -> bytes:
        """Return a fresh CSPRNG nonce that has never been used by this key."""
        while True:
            nonce = secrets.token_bytes(NONCE_BYTES)
            if nonce not in self._used:
                self._used.add(nonce)
                return nonce

    def reserve(self, nonce: bytes) -> None:
        """Reserve a known nonce; raises NonceReuseError on duplicates."""
        if len(nonce) != NONCE_BYTES:
            raise ValueError("Nonce must be 12 bytes")
        if nonce in self._used:
            raise NonceReuseError("Nonce reuse detected")
        self._used.add(nonce)

    def contains(self, nonce: bytes) -> bool:
        return nonce in self._used

    @property
    def encoded(self) -> list[str]:
        return [b64encode(nonce) for nonce in sorted(self._used)]


@dataclass
class KeyBundle:
    """Client-only secret state needed to upload, resume, and decrypt a file."""

    file_id: str
    original_filename: str
    source_path: str
    plaintext_size: int
    chunk_size: int
    total_chunks: int
    master_key: bytes
    salt: bytes
    resume_token: bytes
    nonces: NonceRegistry = field(default_factory=NonceRegistry)
    chunk_hmacs: dict[int, str] = field(default_factory=dict)
    file_hmac: str | None = None
    upload_status: str = "incomplete"

    @property
    def derived_keys(self) -> DerivedKeys:
        return derive_keys(self.master_key, self.salt)

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": BUNDLE_VERSION,
            "file_id": self.file_id,
            "original_filename": self.original_filename,
            "source_path": self.source_path,
            "plaintext_size": self.plaintext_size,
            "chunk_size": self.chunk_size,
            "total_chunks": self.total_chunks,
            "master_key": b64encode(self.master_key),
            "salt": b64encode(self.salt),
            "resume_token": self.resume_token.hex(),
            "used_nonces": self.nonces.encoded,
            "chunk_hmacs": {str(index): value for index, value in sorted(self.chunk_hmacs.items())},
            "file_hmac": self.file_hmac,
            "upload_status": self.upload_status,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> KeyBundle:
        if data.get("version") != BUNDLE_VERSION:
            raise KeyManagerError("Unsupported key bundle version")
        return cls(
            file_id=str(data["file_id"]),
            original_filename=str(data["original_filename"]),
            source_path=str(data["source_path"]),
            plaintext_size=int(data["plaintext_size"]),
            chunk_size=int(data["chunk_size"]),
            total_chunks=int(data["total_chunks"]),
            master_key=b64decode(data["master_key"]),
            salt=b64decode(data["salt"]),
            resume_token=bytes.fromhex(data["resume_token"]),
            nonces=NonceRegistry.from_encoded(data.get("used_nonces", [])),
            chunk_hmacs={int(index): str(value) for index, value in data.get("chunk_hmacs", {}).items()},
            file_hmac=data.get("file_hmac"),
            upload_status=str(data.get("upload_status", "incomplete")),
        )


def resolve_passphrase(passphrase: str | None = None) -> str:
    """Resolve the key-bundle passphrase from argument, environment, or prompt."""
    if passphrase is not None:
        return passphrase
    env_value = os.environ.get("SFT_KEY_PASSPHRASE")
    if env_value:
        return env_value
    return getpass.getpass("Key bundle passphrase: ")


def _wrap_bundle(bundle: KeyBundle, passphrase: str) -> dict[str, Any]:
    inner = json.dumps(bundle.to_dict(), separators=(",", ":")).encode("utf-8")
    wrap_salt = secrets.token_bytes(HKDF_SALT_BYTES)
    wrap_nonce = secrets.token_bytes(NONCE_BYTES)
    wrap_key = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=wrap_salt,
        iterations=PBKDF2_ITERATIONS,
    ).derive(passphrase.encode("utf-8"))
    aad = f"sft-key-bundle:v{BUNDLE_VERSION}|{bundle.file_id}".encode("utf-8")
    ciphertext = AESGCM(wrap_key).encrypt(wrap_nonce, inner, aad)
    return {
        "version": BUNDLE_VERSION,
        "kdf": "pbkdf2-hmac-sha256",
        "iterations": PBKDF2_ITERATIONS,
        "salt": b64encode(wrap_salt),
        "nonce": b64encode(wrap_nonce),
        "ciphertext": b64encode(ciphertext),
    }


def _unwrap_bundle(outer: dict[str, Any], passphrase: str) -> KeyBundle:
    if outer.get("version") != BUNDLE_VERSION or outer.get("kdf") != "pbkdf2-hmac-sha256":
        raise KeyManagerError("Unsupported key bundle format")
    iterations = int(outer["iterations"])
    if iterations < 100_000:
        raise KeyManagerError("Weak key bundle KDF configuration")
    wrap_salt = b64decode(outer["salt"])
    wrap_nonce = b64decode(outer["nonce"])
    ciphertext = b64decode(outer["ciphertext"])
    if len(wrap_nonce) != NONCE_BYTES or len(ciphertext) <= 16:
        raise KeyManagerError("Malformed key bundle")
    file_id = str(outer.get("file_id", ""))
    aad = f"sft-key-bundle:v{BUNDLE_VERSION}|{file_id}".encode("utf-8")
    wrap_key = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=wrap_salt,
        iterations=iterations,
    ).derive(passphrase.encode("utf-8"))
    try:
        inner = AESGCM(wrap_key).decrypt(wrap_nonce, ciphertext, aad)
    except Exception as exc:
        raise PassphraseError("Incorrect passphrase or modified key bundle") from exc
    try:
        return KeyBundle.from_dict(json.loads(inner.decode("utf-8")))
    except (ValueError, KeyError, TypeError) as exc:
        raise KeyManagerError("Corrupted key bundle contents") from exc


def save_key_bundle(path: Path, bundle: KeyBundle, passphrase: str) -> None:
    """Encrypt and atomically write a key bundle with owner-only permissions."""
    outer = _wrap_bundle(bundle, passphrase)
    outer["file_id"] = bundle.file_id
    encoded = json.dumps(outer, separators=(",", ":")).encode("utf-8")
    atomic_write_bytes(path, encoded)


def load_key_bundle(path: Path, passphrase: str) -> KeyBundle:
    """Decrypt and validate a local key bundle."""
    try:
        outer = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise KeyManagerError("Unable to read key bundle") from exc
    if not isinstance(outer, dict):
        raise KeyManagerError("Malformed key bundle")
    return _unwrap_bundle(outer, passphrase)


