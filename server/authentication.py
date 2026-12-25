"""Bearer-token authentication with constant-time comparison and failure throttling."""

from __future__ import annotations

import hmac
import time
from collections import deque


class AuthError(Exception):
    """Raised when a request is not authenticated."""


class Authenticator:
    """Validate bearer tokens mapped to usernames from environment configuration."""

    def __init__(
        self,
        api_tokens: dict[str, str],
        max_failures: int = 10,
        window_seconds: int = 60,
    ) -> None:
        self._api_tokens = dict(api_tokens)
        self._max_failures = max_failures
        self._window_seconds = window_seconds
        self._failures: dict[str, deque[float]] = {}

    def authenticate(
        self,
        authorization: str | None,
        client_host: str | None = None,
    ) -> str:
        """Return the authenticated username or raise AuthError.

        Tokens are compared in constant time; failure details are never
        included in error messages or logs.
        """
        host = client_host or "unknown"
        now = time.monotonic()
        self._prune_failures(host, now)
        if len(self._failures.get(host, ())) >= self._max_failures:
            raise AuthError("Too many failed authentication attempts; try again later")

        token = self._extract_bearer(authorization)
        matched_user: str | None = None
        if token is not None:
            for username, expected in self._api_tokens.items():
                if hmac.compare_digest(token, expected):
                    matched_user = username
        if matched_user is None:
            self._failures.setdefault(host, deque()).append(now)
            raise AuthError("Unauthorized")

        self._failures.pop(host, None)
        return matched_user

    @staticmethod
    def _extract_bearer(authorization: str | None) -> str | None:
        if not authorization:
            return None
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not token.strip() or " " in token.strip():
            return None
        return token.strip()

    def _prune_failures(self, host: str, now: float) -> None:
        attempts = self._failures.get(host)
        if attempts is None:
            return
        cutoff = now - self._window_seconds
        while attempts and attempts[0] < cutoff:
            attempts.popleft()
        if not attempts:
            self._failures.pop(host, None)
