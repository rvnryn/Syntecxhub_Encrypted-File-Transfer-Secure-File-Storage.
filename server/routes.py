"""HTTP API routes for authenticated encrypted file transfer."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field

from server.authentication import AuthError, Authenticator
from server.storage import EncryptedStorage, decode_b64

router = APIRouter(prefix="/files", tags=["files"])


def get_current_user(request: Request) -> str:
    """FastAPI dependency enforcing bearer-token authentication."""
    authenticator: Authenticator = request.app.state.authenticator
    try:
        return authenticator.authenticate(
            request.headers.get("authorization"),
            request.client.host if request.client else None,
        )
    except AuthError as exc:
        raise AuthError(str(exc)) from exc


class InitUploadRequest(BaseModel):
    file_id: str = Field(min_length=36, max_length=36)
    original_filename: str = Field(min_length=1, max_length=255)
    plaintext_size: int = Field(ge=1)
    chunk_size: int = Field(ge=4096, le=4 * 1024 * 1024)
    total_chunks: int = Field(ge=1)
    resume_token_hash: str = Field(min_length=64, max_length=64)
    resume: bool = False


class ChunkUploadRequest(BaseModel):
    nonce: str = Field(min_length=16, max_length=24)
    ciphertext: str = Field(min_length=20, max_length=8 * 1024 * 1024)
    chunk_hmac: str = Field(min_length=44, max_length=44)


class ManifestRequest(BaseModel):
    chunk_hmacs: list[str] = Field(min_length=1, max_length=10000)
    file_hmac: str = Field(min_length=44, max_length=44)


@router.post("/init", status_code=201)
def init_upload(
    payload: InitUploadRequest,
    request: Request,
    username: str = Depends(get_current_user),
) -> dict[str, Any]:
    """Initialize or resume an upload session for a client-generated UUID."""
    storage: EncryptedStorage = request.app.state.storage
    return storage.init_upload(
        file_id=payload.file_id,
        owner=username,
        original_filename=payload.original_filename,
        plaintext_size=payload.plaintext_size,
        chunk_size=payload.chunk_size,
        total_chunks=payload.total_chunks,
        resume_token_hash=payload.resume_token_hash,
        resume=payload.resume,
    )


@router.put("/{file_id}/chunks/{index}")
def upload_chunk(
    file_id: str,
    index: int,
    payload: ChunkUploadRequest,
    request: Request,
    username: str = Depends(get_current_user),
) -> dict[str, Any]:
    """Store one validated encrypted chunk."""
    storage: EncryptedStorage = request.app.state.storage
    nonce = decode_b64(payload.nonce, "nonce")
    ciphertext = decode_b64(payload.ciphertext, "ciphertext")
    chunk_hmac = decode_b64(payload.chunk_hmac, "chunk_hmac")
    return storage.save_chunk(file_id, username, index, nonce, ciphertext, chunk_hmac)


@router.get("/{file_id}/chunks")
def uploaded_chunks(
    file_id: str,
    request: Request,
    username: str = Depends(get_current_user),
) -> dict[str, Any]:
    """List indices of chunks already received for resuming an upload."""
    storage: EncryptedStorage = request.app.state.storage
    return storage.uploaded_chunks(file_id, username)


@router.put("/{file_id}/manifest")
def finalize_upload(
    file_id: str,
    payload: ManifestRequest,
    request: Request,
    username: str = Depends(get_current_user),
) -> dict[str, Any]:
    """Finalize an upload after checking chunk HMAC consistency."""
    storage: EncryptedStorage = request.app.state.storage
    return storage.finalize_upload(file_id, username, payload.chunk_hmacs, payload.file_hmac)


@router.get("")
def list_files(
    request: Request,
    username: str = Depends(get_current_user),
) -> dict[str, Any]:
    """List metadata for files owned by the authenticated user."""
    storage: EncryptedStorage = request.app.state.storage
    return {"files": storage.list_files(username)}


@router.get("/{file_id}")
def get_manifest(
    file_id: str,
    request: Request,
    username: str = Depends(get_current_user),
) -> dict[str, Any]:
    """Return the manifest needed to verify and download a completed file."""
    storage: EncryptedStorage = request.app.state.storage
    return storage.get_manifest(file_id, username)


@router.get("/{file_id}/chunks/{index}")
def download_chunk(
    file_id: str,
    index: int,
    request: Request,
    username: str = Depends(get_current_user),
) -> dict[str, Any]:
    """Return one encrypted chunk for client-side verification and decryption."""
    storage: EncryptedStorage = request.app.state.storage
    return storage.get_chunk(file_id, username, index)


@router.delete("/{file_id}")
def delete_file(
    file_id: str,
    request: Request,
    username: str = Depends(get_current_user),
) -> dict[str, str]:
    """Permanently delete an owned file and its encrypted chunks."""
    storage: EncryptedStorage = request.app.state.storage
    storage.delete_file(file_id, username)
    return {"status": "deleted", "file_id": file_id}


@router.post("/{file_id}/abort")
def abort_upload(
    file_id: str,
    request: Request,
    username: str = Depends(get_current_user),
) -> dict[str, str]:
    """Clean up an incomplete upload safely."""
    storage: EncryptedStorage = request.app.state.storage
    storage.delete_file(file_id, username, require_incomplete=True)
    return {"status": "aborted", "file_id": file_id}
