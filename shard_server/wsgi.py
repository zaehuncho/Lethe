"""WSGI entry point for production servers: ``gunicorn shard_server.wsgi:app``.

The data directory comes from ``LETHE_SHARD_DATA`` (default ``/data``).
"""
from __future__ import annotations

import os

from .app import ShardApp
from .runtime import open_service

app = ShardApp(open_service(os.environ.get("LETHE_SHARD_DATA", "/data")))
