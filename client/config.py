"""Client configuration loaded from environment variables."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

from dotenv import load_dotenv

_USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")


class ClientConfigError(ValueError):
    """Raised when client configuration is missing or insecure."""


@dataclass(frozen=True)
class ClientConfig:
    server_url: str
    username: str
    api_token: str
    ca_bundle: Path
    key_dir: Path
    passphrase: str | None = None
    download_dir: Path = Path("downloads")

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> ClientConfig:
        """Load and validate client settings; HTTPS and a CA bundle are mandatory."""
        load_dotenv(override=False)
        source: Mapping[str, str] = env if env is not None else os.environ
        server_url = source.get("SFT_SERVER_URL", "https://127.0.0.1:8443").rstrip("/")
        if not server_url.startswith("https://"):
            raise ClientConfigError("SFT_SERVER_URL must use https://")
        username = source.get("SFT_USERNAME", "")
        api_token = source.get("SFT_API_TOKEN", "")
        if not _USERNAME_RE.fullmatch(username):
            raise ClientConfigError("SFT_USERNAME is missing or invalid")
        if len(api_token) < 32:
            raise ClientConfigError("SFT_API_TOKEN is missing or too short")
        ca_bundle = Path(source.get("SFT_CA_BUNDLE", "certificates/ca.crt"))
        if not ca_bundle.is_file():
            raise ClientConfigError(f"CA certificate not found: {ca_bundle}")
        return cls(
            server_url=server_url,
            username=username,
            api_token=api_token,
            ca_bundle=ca_bundle,
            key_dir=Path(source.get("SFT_KEY_DIR", "client_keys")),
            passphrase=source.get("SFT_KEY_PASSPHRASE"),
            download_dir=Path(source.get("SFT_DOWNLOAD_DIR", "downloads")),
        )
