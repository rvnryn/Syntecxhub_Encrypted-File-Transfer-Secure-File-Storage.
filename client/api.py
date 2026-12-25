"""HTTPS client for the FastAPI server with mandatory CA verification."""

from __future__ import annotations

import ssl
from pathlib import Path
from typing import Any

import httpx


class ApiError(Exception):
    """Raised for HTTP, network, or TLS failures."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class ApiClient:
    """Talk to the server over HTTPS using a pinned custom CA bundle."""

    def __init__(
        self,
        base_url: str,
        api_token: str,
        ca_bundle: Path,
        timeout: float = 30.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        if not base_url.startswith("https://"):
            raise ValueError("HTTPS is required for all server communication")
        if not ca_bundle.is_file():
            raise ValueError(f"CA bundle not found: {ca_bundle}")
        base_url = base_url.rstrip("/")
        ssl_context = ssl.create_default_context(cafile=str(ca_bundle))
        self._client = httpx.Client(
            base_url=base_url,
            verify=ssl_context,
            timeout=timeout,
            transport=transport,
            headers={"Authorization": f"Bearer {api_token}"},
        )

    def __enter__(self) -> ApiClient:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def close(self) -> None:
        self._client.close()

    def _request(self, method: str, url: str, **kwargs: Any) -> Any:
        try:
            response = self._client.request(method, url, **kwargs)
        except httpx.HTTPError as exc:
            raise ApiError("Network or TLS error; verify the server and CA certificate") from exc
        if response.status_code >= 400:
            try:
                detail = response.json().get("detail", "Request failed")
            except ValueError:
                detail = "Request failed"
            raise ApiError(f"Server rejected request (HTTP {response.status_code}): {detail}", response.status_code)
        try:
            return response.json()
        except ValueError as exc:
            raise ApiError("Invalid response from server") from exc

    def health(self) -> dict[str, str]:
        return self._request("GET", "/health")

    def init_upload(
        self,
        file_id: str,
        original_filename: str,
        plaintext_size: int,
        chunk_size: int,
        total_chunks: int,
        resume_token_hash: str,
        resume: bool = False,
    ) -> dict[str, Any]:
        return self._request(
            "POST",
            "/files/init",
            json={
                "file_id": file_id,
                "original_filename": original_filename,
                "plaintext_size": plaintext_size,
                "chunk_size": chunk_size,
                "total_chunks": total_chunks,
                "resume_token_hash": resume_token_hash,
                "resume": resume,
            },
        )

    def upload_chunk(
        self,
        file_id: str,
        index: int,
        nonce: str,
        ciphertext: str,
        chunk_hmac: str,
    ) -> dict[str, Any]:
        return self._request(
            "PUT",
            f"/files/{file_id}/chunks/{index}",
            json={"nonce": nonce, "ciphertext": ciphertext, "chunk_hmac": chunk_hmac},
        )

    def get_uploaded_chunks(self, file_id: str) -> dict[str, Any]:
        return self._request("GET", f"/files/{file_id}/chunks")

    def finalize_upload(
        self,
        file_id: str,
        chunk_hmacs: list[str],
        file_hmac: str,
    ) -> dict[str, Any]:
        return self._request(
            "PUT",
            f"/files/{file_id}/manifest",
            json={"chunk_hmacs": chunk_hmacs, "file_hmac": file_hmac},
        )

    def list_files(self) -> list[dict[str, Any]]:
        return self._request("GET", "/files")["files"]

    def get_manifest(self, file_id: str) -> dict[str, Any]:
        return self._request("GET", f"/files/{file_id}")

    def get_chunk(self, file_id: str, index: int) -> dict[str, Any]:
        return self._request("GET", f"/files/{file_id}/chunks/{index}")

    def delete_file(self, file_id: str) -> dict[str, Any]:
        return self._request("DELETE", f"/files/{file_id}")

    def abort_upload(self, file_id: str) -> dict[str, Any]:
        return self._request("POST", f"/files/{file_id}/abort")
