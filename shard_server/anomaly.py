"""Anomaly detection over the audit log and device bindings.

Three detectors, all thresholds in ``[anomaly]`` of ``shard-server.toml``:

license_sharing
    One license used successfully (issue, grant, release, rechallenge,
    migrate) from more distinct client-IP hashes than ``sharing_max_ip_hashes``,
    or from more distinct HWID hashes than ``max_devices + sharing_hwid_slack``,
    within ``sharing_window_hours``. Checked after every successful call and by
    ``anomalies scan``. With ``auto_suspend = true`` the license is suspended
    (reversible with ``license reactivate``); off by default.

hwid_drift
    Each binding keeps an *origin* HWID vector (set at issue and migration).
    Scoring a rechallenge against the previous vector lets an attacker walk a
    binding onto different hardware one component at a time; this detector
    sums the weights of every component that differs from the origin. Above
    ``drift_max_changed_weight`` within ``drift_window_days`` the rechallenge,
    re-issue, grant or release is refused with ``hwid_drift_exceeded`` and the
    customer needs a migration token, so a person looks at it. When the window
    has elapsed, the first request starts a new window from the vector the
    binding holds then (its last refreshed vector) and is itself checked
    against it, so crossing the boundary is not a free step: each window
    allows at most ``drift_max_changed_weight``.

failure_burst
    More than ``failure_burst_max`` refused grants/releases in
    ``failure_burst_window_minutes``, per license and per client-IP hash.
    Every refusal after the request body has been parsed and the per-IP rate
    limit charged is audited and counted, including authentication failures
    (malformed or forged envelopes, bad device signatures, certificate
    mismatches) and KR2 request mismatches. A refusal is counted against a
    license only once the envelope's server signature has verified; before
    that it counts against the client-IP hash alone.

Every flag is a row in the ``anomalies`` table (one per kind, subject and
window, so a sustained pattern is flagged once per window) and a chained
``anomaly`` audit row. IP hashes rotate monthly, so a sharing window that
spans a month boundary can count one address twice; the default threshold
leaves room for that.
"""
from __future__ import annotations

import json
import sqlite3
import uuid
from typing import TYPE_CHECKING

from . import hwid as hwid_mod
from .errors import ApiError

if TYPE_CHECKING:
    from .service import RequestContext, ShardService

HOUR_MS = 3_600_000
DAY_MS = 24 * HOUR_MS
SUCCESS_OPERATIONS = ("issue", "grant", "release", "rechallenge", "migrate")
GRANT_OPERATIONS = ("grant", "release")


class AnomalyDetector:
    def __init__(self, service: "ShardService") -> None:
        self.service = service

    @property
    def config(self) -> dict:
        return self.service.settings.anomaly

    # -- HWID drift -------------------------------------------------------------
    def origin_of(self, binding: sqlite3.Row) -> tuple[bytes, int, int]:
        """(packed origin vector, readable bitmap, origin time) of a binding."""
        if binding["hwid_origin_vector"] is not None:
            return (bytes(binding["hwid_origin_vector"]), int(binding["hwid_origin_components"]),
                    int(binding["hwid_origin_ms"]))
        # Bound before schema v3: the vector it holds now is the best origin we have.
        return (bytes(binding["hwid_vector"]), int(binding["hwid_components"]),
                int(binding["created_ms"]))

    def baseline(self, binding: sqlite3.Row, now: int) -> tuple[bytes, int, int, bool]:
        """(packed vector, readable bitmap, window start, window elapsed) that a
        request at ``now`` is measured against.

        Inside the window that is the origin. Once the window has elapsed, a new
        window starts now from the vector the binding holds (the last refreshed
        one), and the request is still checked against it: the boundary is not
        a free step, so no window allows more than ``drift_max_changed_weight``.
        """
        packed, bitmap, origin_ms = self.origin_of(binding)
        if now - origin_ms >= self.config["drift_window_days"] * DAY_MS:
            return (bytes(binding["hwid_vector"]), int(binding["hwid_components"]), now, True)
        return packed, bitmap, origin_ms, False

    def cumulative_drift(self, binding: sqlite3.Row, vector: hwid_mod.HwidVector,
                         now: int) -> tuple[int, tuple[str, ...], bool]:
        """(changed weight since the baseline, changed components, origin window elapsed)."""
        packed, bitmap, _start, elapsed = self.baseline(binding, now)
        origin = hwid_mod.HwidVector.from_packed(packed)
        weight, changed = 0, []
        for index, ((name, _size, component_weight, _grace), before, after) in enumerate(
                zip(hwid_mod.COMPONENTS, origin.components, vector.components)):
            if bitmap & (1 << index) and before != after:
                weight += component_weight
                changed.append(name)
        return weight, tuple(changed), elapsed

    def next_origin(self, binding: sqlite3.Row | None, vector: hwid_mod.HwidVector,
                    now: int) -> tuple[bytes, int, int]:
        """The origin a binding carries after a successful mint."""
        if binding is None:
            return vector.packed(), vector.readable_bitmap(), now
        packed, bitmap, start, _elapsed = self.baseline(binding, now)
        return packed, bitmap, start

    def check_drift(self, binding: sqlite3.Row, vector: hwid_mod.HwidVector, now: int) -> None:
        """Refuse a refresh or grant whose cumulative change since the baseline is too large."""
        if not self.config["enabled"]:
            return
        weight, changed, _elapsed = self.cumulative_drift(binding, vector, now)
        if weight > self.config["drift_max_changed_weight"]:
            exc = ApiError(403, "hwid_drift_exceeded",
                           "too much of this device's hardware changed since it was bound; "
                           "request a migration token")
            exc.anomaly = {"binding_id": int(binding["binding_id"]),
                           "license_id": binding["license_id"],
                           "changed_weight": weight, "changed": list(changed)}
            raise exc

    def record_drift(self, conn: sqlite3.Connection, ctx: "RequestContext", info: dict,
                     now: int) -> dict | None:
        window = max(1, self.config["drift_window_days"] * DAY_MS)
        return self.record(conn, ctx, "hwid_drift", f"binding:{info['binding_id']}",
                           info["license_id"], now - now % window,
                           {"changed_weight": info["changed_weight"],
                            "changed": info["changed"]}, now, action="refused")

    # -- sharing and failure bursts --------------------------------------------
    def check_sharing(self, conn: sqlite3.Connection, ctx: "RequestContext | None",
                      license_id: str, now: int) -> dict | None:
        if not self.config["enabled"]:
            return None
        window = self.config["sharing_window_hours"] * HOUR_MS
        if window <= 0:
            return None
        start = now - now % window
        placeholders = ", ".join("?" * len(SUCCESS_OPERATIONS))
        row = conn.execute(
            "SELECT COUNT(DISTINCT source_ip_hash) AS ips, "
            "COUNT(DISTINCT hwid_vector_hash) AS hwids FROM audit WHERE license_id = ? "
            f"AND timestamp_ms >= ? AND outcome = 'pass' AND operation IN ({placeholders})",
            (license_id, start, *SUCCESS_OPERATIONS)).fetchone()
        lic = conn.execute("SELECT max_devices FROM licenses WHERE license_id = ?",
                           (license_id,)).fetchone()
        if lic is None:
            return None
        max_hwids = int(lic["max_devices"]) + self.config["sharing_hwid_slack"]
        if row["ips"] <= self.config["sharing_max_ip_hashes"] and row["hwids"] <= max_hwids:
            return None
        detail = {"distinct_ip_hashes": row["ips"], "distinct_hwids": row["hwids"],
                  "max_ip_hashes": self.config["sharing_max_ip_hashes"],
                  "max_hwids": max_hwids, "window_hours": self.config["sharing_window_hours"]}
        return self.record(conn, ctx, "license_sharing", license_id, license_id, start, detail,
                           now, action="suspend" if self.config["auto_suspend"] else "flagged")

    def check_failures(self, conn: sqlite3.Connection, ctx: "RequestContext | None",
                       license_id: str | None, ip_hash: bytes | None, now: int) -> list[dict]:
        if not self.config["enabled"]:
            return []
        window = self.config["failure_burst_window_minutes"] * 60_000
        if window <= 0:
            return []
        start = now - now % window
        flags = []
        base = ("SELECT COUNT(*) FROM audit WHERE timestamp_ms >= ? AND outcome != 'pass' "
                "AND operation IN ('grant', 'release') AND ")
        for kind, column, value, subject in (
                ("failure_burst", "license_id", license_id, license_id),
                ("failure_burst_ip", "source_ip_hash", ip_hash,
                 ip_hash.hex() if ip_hash else None)):
            if value is None:
                continue
            count = conn.execute(base + f"{column} = ?", (start, value)).fetchone()[0]
            if count > self.config["failure_burst_max"]:
                flag = self.record(conn, ctx, kind, subject,
                                   license_id if kind == "failure_burst" else None, start,
                                   {"failures": count, "max": self.config["failure_burst_max"],
                                    "window_minutes":
                                        self.config["failure_burst_window_minutes"]},
                                   now, action="flagged")
                if flag:
                    flags.append(flag)
        return flags

    def scan(self, *, since_ms: int | None = None) -> list[dict]:
        """Run the sharing and burst detectors over recent audit history."""
        now = self.service._now()
        since = since_ms if since_ms is not None else now - DAY_MS
        flags: list[dict] = []
        with self.service.db.write() as conn:
            licenses = [r[0] for r in conn.execute(
                "SELECT DISTINCT license_id FROM audit WHERE timestamp_ms >= ? "
                "AND license_id IS NOT NULL", (since,))]
            for license_id in licenses:
                flag = self.check_sharing(conn, None, license_id, now)
                if flag:
                    flags.append(flag)
                flags.extend(self.check_failures(conn, None, license_id, None, now))
            for (ip_hash,) in conn.execute(
                    "SELECT DISTINCT source_ip_hash FROM audit WHERE timestamp_ms >= ? "
                    "AND source_ip_hash IS NOT NULL AND outcome != 'pass' "
                    "AND operation IN ('grant', 'release')", (since,)).fetchall():
                flags.extend(self.check_failures(conn, None, None, bytes(ip_hash), now))
        return flags

    # -- recording --------------------------------------------------------------
    def record(self, conn: sqlite3.Connection, ctx: "RequestContext | None", kind: str,
               subject: str, license_id: str | None, window_start: int, detail: dict,
               now: int, *, action: str) -> dict | None:
        """Store a flag once per (kind, subject, window); audit it; maybe suspend."""
        cursor = conn.execute(
            "INSERT INTO anomalies(kind, subject, license_id, window_start, detected_ms, detail, "
            "action) VALUES (?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(kind, subject, window_start) DO NOTHING",
            (kind, subject, license_id, window_start, now, json.dumps(detail, sort_keys=True),
             action))
        if not cursor.rowcount:
            return None                   # already flagged in this window
        if action == "suspend":
            suspended = conn.execute(
                "UPDATE licenses SET status = 'suspended' WHERE license_id = ? "
                "AND status = 'active'", (license_id,)).rowcount
            action = "suspended" if suspended else "flagged"
            conn.execute("UPDATE anomalies SET action = ? WHERE anomaly_id = ?",
                         (action, cursor.lastrowid))
        from .service import RequestContext
        trigger = ctx.request_id if ctx is not None else "scan"
        self.service._audit(
            conn, RequestContext(request_id=str(uuid.uuid4())), "anomaly", kind,
            license_id=license_id,
            detail=json.dumps({"subject": subject, "action": action, "trigger": trigger,
                               **detail}, sort_keys=True))
        return {"kind": kind, "subject": subject, "license_id": license_id, "action": action,
                **detail}

    def counts(self) -> dict[str, int]:
        with self.service.db.read() as conn:
            return {row["kind"]: int(row["n"]) for row in conn.execute(
                "SELECT kind, COUNT(*) AS n FROM anomalies GROUP BY kind")}
