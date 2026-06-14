"""TTL cache for OSV/GHSA lookups.

The deck specifies "results cached in Postgres for 24h" and "cache profile in
Redis keyed by commit SHA". This module provides a single small interface with
two backends:

* Redis when ``REDIS_URL`` is set and the ``redis`` package is importable.
* A JSON file cache under ``$SECURESCOPE_CACHE_DIR`` (defaults to a per-user
  temp directory) otherwise.

Both honour a TTL so stale advisory data is refetched.
"""

from __future__ import annotations

import json
import os
import tempfile
import time
from pathlib import Path

DEFAULT_TTL_SECONDS = 24 * 60 * 60


def _cache_dir() -> Path:
    base = os.environ.get("SECURESCOPE_CACHE_DIR")
    path = Path(base) if base else Path(tempfile.gettempdir()) / "securescope-cache"
    path.mkdir(parents=True, exist_ok=True)
    return path


class _RedisBackend:
    def __init__(self, client) -> None:
        self._client = client

    def get(self, key: str):
        raw = self._client.get(key)
        if raw is None:
            return None
        try:
            return json.loads(raw)
        except (ValueError, TypeError):
            return None

    def set(self, key: str, value, ttl: int) -> None:
        self._client.set(key, json.dumps(value), ex=ttl)


class _FileBackend:
    def __init__(self, directory: Path) -> None:
        self._dir = directory

    def _path(self, key: str) -> Path:
        safe = "".join(c if c.isalnum() or c in "-._" else "_" for c in key)
        return self._dir / f"{safe}.json"

    def get(self, key: str):
        path = self._path(key)
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if payload.get("expires_at", 0) < time.time():
            return None
        return payload.get("value")

    def set(self, key: str, value, ttl: int) -> None:
        path = self._path(key)
        payload = {"expires_at": time.time() + ttl, "value": value}
        try:
            path.write_text(json.dumps(payload), encoding="utf-8")
        except OSError:
            pass


def get_cache():
    """Return the best available cache backend for the environment."""
    redis_url = os.environ.get("REDIS_URL")
    if redis_url:
        try:  # pragma: no cover - depends on optional dependency + server
            import redis  # type: ignore

            client = redis.Redis.from_url(redis_url, decode_responses=True)
            client.ping()
            return _RedisBackend(client)
        except Exception:
            pass
    return _FileBackend(_cache_dir())
