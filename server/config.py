"""Server configuration loaded exclusively from environment variables."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

MIN_TOKEN_LENGTH = 32
MIN_CHUNK_SIZE = 4096
MAX_CHUNK_SIZE = 4 * 1024 * 1024
MAX_FILE_BYTES_LIMIT = 256 * 1024 * 1024
_USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")


class ConfigError(ValueError):
    """Raised when server configuration is missing or insecure."""


@dataclass(frozen=True)
class ServerConfig:
    api_tokens: dict[str, str]
    storage_dir: Path
    chunk_size: int
    max_file_bytes: int
    incomplete_ttl_hours: int
    tls_certfile: Path
    tls_keyfile: Path
    host: str
    port: int

    @property
    def max_chunks(self) -> int:
        return (self.max_file_bytes + self.chunk_size - 1) // self.chunk_size

    @property
    def encrypted_dir(self) -> Path:
        return self.storage_dir / "encrypted"

    @property
    def metadata_dir(self) -> Path:
        return self.storage_dir / "metadata"

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> ServerConfig:
        """Validate configuration from ``env`` or the process environment."""
        load_dotenv(override=False)
        source: Mapping[str, str] = env if env is not None else os.environ

        raw_tokens = source.get("SFT_API_TOKENS")
        if not raw_tokens:
            raise ConfigError("SFT_API_TOKENS must be set to a JSON object of username:token")
        try:
            parsed = json.loads(raw_tokens)
        except json.JSONDecodeError as exc:
            raise ConfigError("SFT_API_TOKENS is not valid JSON") from exc
        if not isinstance(parsed, dict) or not parsed:
            raise ConfigError("SFT_API_TOKENS must be a non-empty JSON object")
        api_tokens: dict[str, str] = {}
        for username, token in parsed.items():
            if not isinstance(username, str) or not _USERNAME_RE.fullmatch(username):
                raise ConfigError("Invalid username in SFT_API_TOKENS")
            if not isinstance(token, str) or len(token) < MIN_TOKEN_LENGTH:
                raise ConfigError("Every API token must be at least 32 characters")
            api_tokens[username] = token

        chunk_size = int(source.get("SFT_CHUNK_SIZE", str(1024 * 1024)))
        max_file_bytes = int(source.get("SFT_MAX_FILE_BYTES", str(100 * 1024 * 1024)))
        if not MIN_CHUNK_SIZE <= chunk_size <= MAX_CHUNK_SIZE:
            raise ConfigError("SFT_CHUNK_SIZE is outside allowed bounds")
        if not chunk_size <= max_file_bytes <= MAX_FILE_BYTES_LIMIT:
            raise ConfigError("SFT_MAX_FILE_BYTES is outside allowed bounds")

        ttl = int(source.get("SFT_INCOMPLETE_TTL_HOURS", "24"))
        if ttl < 1 or ttl > 24 * 30:
            raise ConfigError("SFT_INCOMPLETE_TTL_HOURS must be between 1 and 720")

        port = int(source.get("SFT_PORT", "8443"))
        if not 1 <= port <= 65535:
            raise ConfigError("SFT_PORT is invalid")

        return cls(
            api_tokens=api_tokens,
            storage_dir=Path(source.get("SFT_STORAGE_DIR", "storage")),
            chunk_size=chunk_size,
            max_file_bytes=max_file_bytes,
            incomplete_ttl_hours=ttl,
            tls_certfile=Path(source.get("SFT_TLS_CERTFILE", "certificates/server.crt")),
            tls_keyfile=Path(source.get("SFT_TLS_KEYFILE", "certificates/server.key")),
            host=source.get("SFT_HOST", "127.0.0.1"),
            port=port,
        )
