"""Lethe server-shard backend (protocol v3).

The production counterpart of ``tools/dev_shard_gate.py``. It accepts the
packer's signed shard publications, issues device-bound shard envelopes to
licensed clients, and releases a build's shard only to an authenticated,
entitled, unrevoked device, sealed to that request with HPKE.

Design: ``docs/SHARD_V3_COMPLETE_DESIGN.md``. Contract:
``docs/shard_backend_v3.yaml``. Operator guide: ``shard_server/README.md``.
"""

PROTOCOL_VERSION = "3.0.0"
PROTOCOL_MAJOR = 3

__all__ = ["PROTOCOL_VERSION", "PROTOCOL_MAJOR"]
