"""Tests for HTTP authentication, authorization, validation, and traversal defenses."""

from __future__ import annotations

import base64
import hashlib
import uuid

from fastapi.testclient import TestClient

from tests.conftest import CHUNK_SIZE, TOKEN_ALICE, TOKEN_BOB

FILE_ID = str(uuid.uuid4())
AUTH = {"Authorization": f"Bearer {TOKEN_ALICE}"}


def _init_payload(file_id=FILE_ID, size=CHUNK_SIZE):
    return {
        "file_id": file_id,
        "original_filename": "notes.txt",
        "plaintext_size": size,
        "chunk_size": CHUNK_SIZE,
        "total_chunks": (size + CHUNK_SIZE - 1) // CHUNK_SIZE,
        "resume_token_hash": hashlib.sha256(b"r" * 32).hexdigest(),
    }


def test_health_and_security_headers(test_client: TestClient):
    response = test_client.get("/health")
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert "max-age" in response.headers["strict-transport-security"]


def test_unauthorized_requests_rejected(test_client: TestClient):
    assert test_client.get("/files").status_code == 401
    assert test_client.post("/files/init", json=_init_payload()).status_code == 401
    bad_auth = {"Authorization": f"Bearer {'x' * 64}"}
    assert test_client.get("/files", headers=bad_auth).status_code == 401
    assert test_client.get(f"/files/{FILE_ID}", headers=bad_auth).status_code == 401
    assert test_client.get("/files", headers={"Authorization": "Basic abc"}).status_code == 401


def test_auth_failure_throttling(test_client: TestClient):
    bad_auth = {"Authorization": f"Bearer {'z' * 64}"}
    statuses = [test_client.get("/files", headers=bad_auth).status_code for _ in range(12)]
    assert statuses[:10] == [401] * 10
    assert "Too many" in test_client.get("/files", headers=bad_auth).json()["detail"]
    # Throttling is per client host, so valid tokens are temporarily refused too.
    assert test_client.get("/files", headers=AUTH).status_code == 401


def test_init_chunk_order_and_duplicate_conflict(test_client: TestClient):
    created = test_client.post("/files/init", json=_init_payload(), headers=AUTH)
    assert created.status_code == 201
    assert created.json()["status"] == "incomplete"
    assert test_client.post("/files/init", json=_init_payload(), headers=AUTH).status_code == 409

    chunk = {
        "nonce": base64.b64encode(b"n" * 12).decode(),
        "ciphertext": base64.b64encode(b"c" * (CHUNK_SIZE + 16)).decode(),
        "chunk_hmac": base64.b64encode(b"h" * 32).decode(),
    }
    assert test_client.put(f"/files/{FILE_ID}/chunks/1", json=chunk, headers=AUTH).status_code == 400
    assert test_client.put(f"/files/{FILE_ID}/chunks/0", json=chunk, headers=AUTH).status_code == 200
    assert test_client.get(f"/files/{FILE_ID}/chunks", headers=AUTH).json()["uploaded_chunks"] == [0]


def test_invalid_uuid_and_directory_traversal(test_client: TestClient):
    for attack in ("..%2F..%2Fetc%2Fpasswd", "..", "....//server", "invalid-uuid"):
        response = test_client.get(f"/files/{attack}", headers=AUTH)
        assert response.status_code in (400, 404)
        assert "passwd" not in response.text
    assert test_client.get(f"/files/{str(uuid.uuid4())}", headers=AUTH).status_code == 404
    payload = _init_payload(file_id="z" * 36)
    assert test_client.post("/files/init", json=payload, headers=AUTH).status_code == 400
    payload = _init_payload()
    payload["original_filename"] = "..\\..\\windows\\system32\\evil.txt"
    assert test_client.post("/files/init", json=payload, headers=AUTH).status_code == 400


def test_oversized_file_rejected(test_client: TestClient):
    payload = _init_payload(size=1024 * 1024)
    payload["total_chunks"] = 256
    response = test_client.post("/files/init", json=payload, headers=AUTH)
    assert response.status_code == 400


def test_cross_user_access_denied(test_client: TestClient):
    assert test_client.post("/files/init", json=_init_payload(), headers=AUTH).status_code == 201
    bob = {"Authorization": f"Bearer {TOKEN_BOB}"}
    assert test_client.get("/files", headers=bob).json()["files"] == []
    assert test_client.get(f"/files/{FILE_ID}", headers=bob).status_code == 404
    assert test_client.get(f"/files/{FILE_ID}/chunks", headers=bob).status_code == 404
    assert test_client.delete(f"/files/{FILE_ID}", headers=bob).status_code == 404
    assert test_client.post("/files/init", json=_init_payload(), headers=bob).status_code == 404
