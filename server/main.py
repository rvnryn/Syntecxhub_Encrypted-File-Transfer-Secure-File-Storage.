"""HTTPS server entry point: python -m server.main"""

from __future__ import annotations

import sys

import uvicorn

from server.config import ConfigError, ServerConfig


def main() -> None:
    """Start Uvicorn with mandatory TLS certificates."""
    try:
        config = ServerConfig.from_env()
    except ConfigError as exc:
        raise SystemExit(f"Configuration error: {exc}") from exc

    if not config.tls_certfile.is_file() or not config.tls_keyfile.is_file():
        raise SystemExit(
            "TLS certificate and key are required. "
            "Run: python generate_certificates.py"
        )

    uvicorn.run(
        "server.app:create_app",
        factory=True,
        host=config.host,
        port=config.port,
        ssl_certfile=str(config.tls_certfile),
        ssl_keyfile=str(config.tls_keyfile),
        log_level="info",
        access_log=False,
    )


if __name__ == "__main__":
    sys.exit(main())
