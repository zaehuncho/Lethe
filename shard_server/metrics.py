"""Prometheus text exposition for ``GET /metrics`` (off by default).

Request counters and latency histograms live in process memory, so under
gunicorn each worker reports its own; scrape every worker or aggregate with
``sum by (...)``. Signing-key age and anomaly counts are read from the
keyring and the database at scrape time, so they agree across workers.

Access: ``metrics_enabled = true`` plus either the client address in
``metrics_allow`` (addresses or CIDRs, after ``trusted_proxy_hops``) or
``Authorization: Bearer <secrets/metrics.token>``. Anything else gets 404, as
if the endpoint did not exist.
"""
from __future__ import annotations

import hmac
import ipaddress
import os
import threading
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .service import ShardService

CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"
TOKEN_NAME = "metrics.token"
BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)


def _label(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


class Metrics:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._requests: dict[tuple[str, str], int] = {}
        self._buckets: dict[str, list[int]] = {}
        self._sums: dict[str, float] = {}
        self._counts: dict[str, int] = {}

    def observe(self, endpoint: str, outcome: str, seconds: float) -> None:
        with self._lock:
            key = (endpoint, outcome)
            self._requests[key] = self._requests.get(key, 0) + 1
            buckets = self._buckets.setdefault(endpoint, [0] * len(BUCKETS))
            for index, bound in enumerate(BUCKETS):
                if seconds <= bound:
                    buckets[index] += 1
            self._sums[endpoint] = self._sums.get(endpoint, 0.0) + seconds
            self._counts[endpoint] = self._counts.get(endpoint, 0) + 1

    def render(self, service: "ShardService") -> bytes:
        lines = [
            "# HELP lethe_shard_requests_total Requests by endpoint and outcome "
            "(ok, or the error code).",
            "# TYPE lethe_shard_requests_total counter",
        ]
        with self._lock:
            requests = sorted(self._requests.items())
            buckets = {k: list(v) for k, v in self._buckets.items()}
            sums, counts = dict(self._sums), dict(self._counts)
        for (endpoint, outcome), value in requests:
            lines.append(f'lethe_shard_requests_total{{endpoint="{_label(endpoint)}",'
                         f'outcome="{_label(outcome)}"}} {value}')
        lines += ["# HELP lethe_shard_request_duration_seconds Request latency.",
                  "# TYPE lethe_shard_request_duration_seconds histogram"]
        for endpoint in sorted(buckets):
            name = _label(endpoint)
            for bound, value in zip(BUCKETS, buckets[endpoint]):
                lines.append(f'lethe_shard_request_duration_seconds_bucket{{endpoint="{name}",'
                             f'le="{bound}"}} {value}')
            lines.append(f'lethe_shard_request_duration_seconds_bucket{{endpoint="{name}",'
                         f'le="+Inf"}} {counts[endpoint]}')
            lines.append(f'lethe_shard_request_duration_seconds_sum{{endpoint="{name}"}} '
                         f'{sums[endpoint]:.6f}')
            lines.append(f'lethe_shard_request_duration_seconds_count{{endpoint="{name}"}} '
                         f'{counts[endpoint]}')

        status = service.signer.status()
        if "key_rotation_due_in_days" in status:
            from .keys import KEY_ROTATION_DAYS
            due = int(status["key_rotation_due_in_days"])
            lines += ["# HELP lethe_shard_signing_key_age_days Age of the active envelope "
                      "signing key.",
                      "# TYPE lethe_shard_signing_key_age_days gauge",
                      f'lethe_shard_signing_key_age_days{{key_id="'
                      f'{status.get("active_signing_key_id", "")}"}} {KEY_ROTATION_DAYS - due}',
                      "# HELP lethe_shard_signing_key_rotation_due_days Days until the active "
                      "key is due for rotation.",
                      "# TYPE lethe_shard_signing_key_rotation_due_days gauge",
                      f"lethe_shard_signing_key_rotation_due_days {due}"]
        lines += ["# HELP lethe_shard_anomalies_total Anomaly flags recorded, by kind.",
                  "# TYPE lethe_shard_anomalies_total counter"]
        counts_by_kind = service.anomalies.counts()
        for kind in sorted(set(counts_by_kind) | {"license_sharing", "hwid_drift",
                                                  "failure_burst", "failure_burst_ip"}):
            lines.append(f'lethe_shard_anomalies_total{{kind="{_label(kind)}"}} '
                         f'{counts_by_kind.get(kind, 0)}')
        lines += ["# HELP lethe_shard_up 1 if the database answers.",
                  "# TYPE lethe_shard_up gauge",
                  f"lethe_shard_up {1 if service.db.ping() else 0}"]
        return ("\n".join(lines) + "\n").encode("utf-8")


def load_token(secrets_dir: str) -> bytes | None:
    """The bearer token from ``secrets/metrics.token`` (or LETHE_SHARD_METRICS_TOKEN)."""
    value = os.environ.get("LETHE_SHARD_METRICS_TOKEN")
    if value:
        token = value.strip().encode("ascii")
    else:
        try:
            with open(os.path.join(secrets_dir, TOKEN_NAME), "rb") as handle:
                token = handle.read().strip()
        except FileNotFoundError:
            return None
    if len(token) < 24:
        raise ValueError("the metrics token must be at least 24 characters")
    return token


def authorized(settings, token: bytes | None, client_ip: str, authorization: str) -> bool:
    if not settings.metrics_enabled:
        return False
    if token and authorization.startswith("Bearer "):
        if hmac.compare_digest(authorization[7:].strip().encode("ascii", "replace"), token):
            return True
    try:
        address = ipaddress.ip_address(client_ip)
    except ValueError:
        return False
    return any(address in ipaddress.ip_network(entry, strict=False)
               for entry in settings.metrics_allow)
