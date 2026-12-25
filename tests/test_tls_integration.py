"""Real HTTPS client-server integration test using Uvicorn and a local CA."""

from __future__ import annotations

import socket
import threading
import time
from pathlib import Path

import pytest
import uvicorn

from client.api import ApiClient, ApiError
from client.downloader import download_file, verify_all_authentication
from client.uploader import bundle_path, upload_file
from security.key_manager import load_key_bundle
from server.app import create_app
from server.config import ServerConfig
from tests.conftest import CHUNK_SIZE, PASSPHRASE, TOKEN_ALICE, TOKEN_BOB


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def test_real_https_upload_download_and_ca_validation(tmp_path: Path, ca_bundle: Path):
    cert_dir = ca_bundle.parent
    port = _free_port()
    config = ServerConfig(
        api_tokens={"alice": TOKEN_ALICE, "bob": TOKEN_BOB},
        storage_dir=tmp_path / "live_storage",
        chunk_size=CHUNK_SIZE,
        max_file_bytes=512 * 1024,
        incomplete_ttl_hours=24,
        tls_certfile=cert_dir / "server.crt",
        tls_keyfile=cert_dir / "server.key",
        host="127.0.0.1",
        port=port,
    )
    uv_config = uvicorn.Config(
        create_app(config),
        host="127.0.0.1",
        port=port,
        ssl_certfile=str(config.tls_certfile),
        ssl_keyfile=str(config.tls_keyfile),
        log_level="error",
        access_log=False,
    )
    server = uvicorn.Server(uv_config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 15
        while not server.started and time.monotonic() < deadline:
            time.sleep(0.05)
        assert server.started, "TLS server did not start"

        base_url = f"https://127.0.0.1:{port}"
        with ApiClient(base_url, TOKEN_ALICE, ca_bundle) as api:
            assert api.health()["status"] == "ok"

            source = tmp_path / "live_secret.txt"
            content = b"TLS + AES-256-GCM + HMAC-SHA256 " * 300
            source.write_bytes(content)
            key_dir = tmp_path / "keys"
            download_dir = tmp_path / "downloads"

            result = upload_file(
                api, source, key_dir, PASSPHRASE, chunk_size=CHUNK_SIZE
            )
            bundle = load_key_bundle(bundle_path(key_dir, result["file_id"]), PASSPHRASE)
            assert verify_all_authentication(api, bundle)["gcm_verified"] is True
            downloaded = download_file(api, download_dir, bundle)
            assert Path(downloaded["output_path"]).read_bytes() == content

        # A different CA must never be accepted for this server's certificate.
        from generate_certificates import generate_certificates

        other_dir = tmp_path / "other_certs"
        generate_certificates(other_dir, "127.0.0.1", force=True)
        with ApiClient(base_url, TOKEN_ALICE, other_dir / "ca.crt") as untrusted:
            with pytest.raises(ApiError):
                untrusted.health()
        with pytest.raises(ValueError, match="HTTPS"):
            ApiClient(f"http://127.0.0.1:{port}", TOKEN_ALICE, ca_bundle)
    finally:
        server.should_exit = True
        thread.join(timeout=10)
