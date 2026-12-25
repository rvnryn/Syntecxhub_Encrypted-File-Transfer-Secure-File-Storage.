"""Tests for passphrase-protected client key bundles."""

from __future__ import annotations

import json
import stat
import sys
from pathlib import Path

import pytest

from security.key_manager import (
    KeyBundle,
    KeyManagerError,
    NonceRegistry,
    PassphraseError,
    b64encode,
    generate_master_key,
    generate_salt,
    load_key_bundle,
    save_key_bundle,
)
from tests.conftest import PASSPHRASE


def _make_bundle() -> KeyBundle:
    registry = NonceRegistry()
    nonce = registry.next_nonce()
    return KeyBundle(
        file_id="12345678-1234-5678-1234-567812345678",
        original_filename="secret.txt",
        source_path="/tmp/secret.txt",
        plaintext_size=100,
        chunk_size=4096,
        total_chunks=1,
        master_key=generate_master_key(),
        salt=generate_salt(),
        resume_token=b"t" * 32,
        nonces=registry,
        chunk_hmacs={0: b64encode(b"h" * 32)},
        upload_status="incomplete",
    )


def test_key_bundle_roundtrip_and_nonce_persistence(tmp_path: Path):
    bundle = _make_bundle()
    path = tmp_path / f"{bundle.file_id}.json"
    save_key_bundle(path, bundle, PASSPHRASE)
    loaded = load_key_bundle(path, PASSPHRASE)
    assert loaded.file_id == bundle.file_id
    assert loaded.master_key == bundle.master_key
    assert loaded.resume_token == bundle.resume_token
    assert loaded.nonces.encoded == bundle.nonces.encoded
    assert loaded.chunk_hmacs == bundle.chunk_hmacs
    assert loaded.upload_status == "incomplete"
    if sys.platform != "win32":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert bundle.master_key.hex().encode() not in path.read_bytes()


def test_wrong_passphrase_and_modified_bundle_fail(tmp_path: Path):
    bundle = _make_bundle()
    path = tmp_path / f"{bundle.file_id}.json"
    save_key_bundle(path, bundle, PASSPHRASE)
    with pytest.raises(PassphraseError):
        load_key_bundle(path, "wrong-passphrase")
    outer = json.loads(path.read_text(encoding="utf-8"))
    outer["ciphertext"] = b64encode(b"tampered" * 4)
    path.write_text(json.dumps(outer), encoding="utf-8")
    with pytest.raises(PassphraseError):
        load_key_bundle(path, PASSPHRASE)


def test_corrupted_bundle_format_rejected(tmp_path: Path):
    path = tmp_path / "broken.json"
    path.write_text("not json", encoding="utf-8")
    with pytest.raises(KeyManagerError):
        load_key_bundle(path, PASSPHRASE)
