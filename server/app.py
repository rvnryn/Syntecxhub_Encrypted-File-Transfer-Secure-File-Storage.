"""FastAPI application factory with centralized error handling and security headers."""

from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from server.authentication import AuthError, Authenticator
from server.config import ConfigError, ServerConfig
from server.routes import router
from server.storage import (
    EncryptedStorage,
    FileConflictError,
    StorageError,
    StorageValidationError,
    UnknownFileError,
)


def create_app(config: ServerConfig | None = None) -> FastAPI:
    """Construct a configured application instance (used by server and tests)."""
    try:
        active_config = config if config is not None else ServerConfig.from_env()
    except ConfigError as exc:
        raise RuntimeError(f"Server configuration error: {exc}") from exc

    storage = EncryptedStorage(active_config)
    storage.cleanup_incomplete()
    authenticator = Authenticator(active_config.api_tokens)

    app = FastAPI(
        title="Encrypted File Transfer & Storage",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.config = active_config
    app.state.storage = storage
    app.state.authenticator = authenticator

    @app.middleware("http")
    async def security_headers(request: Request, call_next):  # type: ignore[no-untyped-def]
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response

    @app.exception_handler(AuthError)
    async def handle_auth_error(request: Request, exc: AuthError) -> JSONResponse:
        return JSONResponse(
            status_code=401,
            content={"detail": str(exc)},
            headers={"WWW-Authenticate": "Bearer"},
        )

    @app.exception_handler(StorageValidationError)
    async def handle_validation_error(request: Request, exc: StorageValidationError) -> JSONResponse:
        return JSONResponse(status_code=400, content={"detail": str(exc)})

    @app.exception_handler(FileConflictError)
    async def handle_conflict_error(request: Request, exc: FileConflictError) -> JSONResponse:
        return JSONResponse(status_code=409, content={"detail": str(exc)})

    @app.exception_handler(UnknownFileError)
    async def handle_unknown_file(request: Request, exc: UnknownFileError) -> JSONResponse:
        return JSONResponse(status_code=404, content={"detail": "File not found"})

    @app.exception_handler(StorageError)
    async def handle_storage_error(request: Request, exc: StorageError) -> JSONResponse:
        return JSONResponse(status_code=500, content={"detail": "Internal storage error"})

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    app.include_router(router)
    return app
