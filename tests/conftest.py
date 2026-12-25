"""Shared pytest fixtures for Encrypted File Transfer tests."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from client.api import ApiClient
from generate_certificates import generate_certificates
from server.app import create_app
from server.config import ServerConfig

TOKEN_ALICE = "a" * 64
TOKEN_BOB = "b" * 64
PASSPHRASE = "test-only-passphrase-not-for-production"
CHUNK_SIZE = 4096


@pytest.fixture
def server_config(tmp_path: Path) -> ServerConfig:
    return ServerConfig(
        api_tokens={"alice": TOKEN_ALICE, "bob": TOKEN_BOB},
        storage_dir=tmp_path / "storage",
        chunk_size=CHUNK_SIZE,
        max_file_bytes=512 * 1024,
        incomplete_ttl_hours=24,
        tls_certfile=tmp_path / "certificates" / "server.crt",
        tls_keyfile=tmp_path / "certificates" / "server.key",
        host="127.0.0.1",
        port=8443,
    )


@pytest.fixture
def app(server_config: ServerConfig):
    return create_app(server_config)


@pytest.fixture
def test_client(app) -> TestClient:
    return TestClient(app)


@pytest.fixture
def ca_bundle(tmp_path: Path) -> Path:
    cert_dir = tmp_path / "certificates"
    generate_certificates(cert_dir, "127.0.0.1", force=True)
    return cert_dir / "ca.crt"


@pytest.fixture
def api_client(test_client: TestClient, ca_bundle: Path) -> ApiClient:
    """Real ApiClient wired to the FastAPI app via TestClient's sync transport."""
    return ApiClient(
        base_url="https://testserver",
        api_token=TOKEN_ALICE,
        ca_bundle=ca_bundle,
        transport=test_client._transport,
    )
