"""SQLite persistence.

One database file per deployment, WAL mode, a short-lived connection per
request, and ``BEGIN IMMEDIATE`` for every write so concurrent workers
(gunicorn processes or threads) serialize on the write lock instead of racing
read-modify-write sequences such as rotation counters and single-use tokens.
SQLite comfortably carries the request rates a licensing backend sees; the
schema is plain SQL so a move to PostgreSQL is a port, not a redesign.
"""
from __future__ import annotations

import contextlib
import os
import pathlib
import sqlite3
from typing import Iterator

from . import fsperm

SCHEMA_VERSION = 4
# Versions this code upgrades in place. Every change so far only adds tables,
# indexes and nullable/defaulted columns: the idempotent SCHEMA script creates
# the tables, _ADDED_COLUMNS the columns, and POST_SCHEMA the indexes over them.
# Audit rows written before v3 are chained by the operator, once, with
# ``audit backfill`` (``audit_chain.AuditChain.backfill``), never on start.
# Builds published before v4 have no mode; grant and release refuse them until
# it is recorded (republish, or the operator's ``build set-mode``).
_ADDITIVE_UPGRADES = {1, 2, 3}

# table -> ((column, declaration), ...) added in schema v3, or later where marked.
_ADDED_COLUMNS = {
    "audit": (
        ("seq", "INTEGER"),
        ("prev_hash", "BLOB"),
        ("row_hash", "BLOB"),
        ("content_hash", "BLOB"),
        ("pii_hash", "BLOB"),
        ("erased", "INTEGER NOT NULL DEFAULT 0"),
        ("pruned", "INTEGER NOT NULL DEFAULT 0"),
        ("epoch", "INTEGER NOT NULL DEFAULT 0"),        # audit-chain key epoch
    ),
    "licenses": (
        ("activation_required", "INTEGER NOT NULL DEFAULT 0"),
    ),
    "bindings": (
        # HWID vector the cumulative-drift check compares against (anomaly.py).
        ("hwid_origin_vector", "BLOB"),
        ("hwid_origin_components", "INTEGER"),
        ("hwid_origin_ms", "INTEGER"),
        # Schema v4: the P-256 TLS key the device registered (NULL: its
        # certificate is on the Ed25519 key, or it was bound before v4), and
        # whether a revoked binding still occupies its device slot.
        ("tls_pubkey", "BLOB"),
        ("slot_held", "INTEGER NOT NULL DEFAULT 0"),
        # Additive, after v4: when the device deregistered itself, and when a
        # new device took its place (replaced_by_move: on other hardware,
        # which spends a migration; service.py _claim_deregistered_slot).
        ("deregistered_ms", "INTEGER"),
        ("replaced_ms", "INTEGER"),
        ("replaced_by_move", "INTEGER NOT NULL DEFAULT 0"),
    ),
    "activation_codes": (
        # Schema v4: the device a code enrolled. A code enrols one device.
        ("binding_id", "INTEGER"),
    ),
    # Schema v4: the publisher-signed build mode ('static' is served by grant,
    # 'kr2' by release) and, for kr2, the KR2 HKDF domains releases seal with.
    "builds": (
        ("mode", "TEXT CHECK (mode IN ('static', 'kr2'))"),
        ("kr2_salt_domain", "BLOB"),
        ("kr2_info_domain", "BLOB"),
    ),
}

POST_SCHEMA = """
CREATE UNIQUE INDEX IF NOT EXISTS audit_seq ON audit(seq);
"""

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS products (
    product_id TEXT PRIMARY KEY,
    name       TEXT NOT NULL UNIQUE,
    created_ms INTEGER NOT NULL
);
-- Release keys allowed to publish builds for a product (packer --shard-publish-key).
CREATE TABLE IF NOT EXISTS publishers (
    publisher_id INTEGER PRIMARY KEY,
    product_id   TEXT NOT NULL REFERENCES products(product_id),
    public_key   BLOB NOT NULL UNIQUE,
    label        TEXT NOT NULL,
    created_ms   INTEGER NOT NULL,
    revoked      INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS builds (
    build_id     TEXT PRIMARY KEY,
    product_id   TEXT NOT NULL REFERENCES products(product_id),
    publisher_id INTEGER NOT NULL REFERENCES publishers(publisher_id),
    shard_sealed BLOB NOT NULL,
    reason       TEXT NOT NULL,
    published_ms INTEGER NOT NULL,
    expires_ms   INTEGER,
    revoked      INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS publish_nonces (
    nonce   TEXT PRIMARY KEY,
    seen_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS licenses (
    license_id        TEXT PRIMARY KEY,
    product_id        TEXT NOT NULL REFERENCES products(product_id),
    tier              INTEGER NOT NULL,
    max_devices       INTEGER NOT NULL,
    capabilities      INTEGER,
    license_version   INTEGER NOT NULL,
    validity_days     INTEGER NOT NULL,
    status            TEXT NOT NULL CHECK (status IN ('active', 'suspended', 'revoked')),
    label             TEXT NOT NULL,
    created_ms        INTEGER NOT NULL,
    expires_ms        INTEGER,
    rotation_counter  INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS bindings (
    binding_id       INTEGER PRIMARY KEY,
    license_id       TEXT NOT NULL REFERENCES licenses(license_id),
    device_pubkey    BLOB NOT NULL,
    hwid_components  INTEGER NOT NULL,
    hwid_vector      BLOB NOT NULL,
    hwid_last_match  TEXT NOT NULL,
    hwid_hash        BLOB NOT NULL,
    current_counter  INTEGER NOT NULL,
    envelope_hash    BLOB NOT NULL,
    status           TEXT NOT NULL CHECK (status IN ('active', 'revoked', 'migrated')),
    last_score       INTEGER NOT NULL,
    created_ms       INTEGER NOT NULL,
    updated_ms       INTEGER NOT NULL,
    UNIQUE (license_id, device_pubkey)
);
CREATE INDEX IF NOT EXISTS bindings_license ON bindings(license_id, status);
CREATE TABLE IF NOT EXISTS crl (
    license_id     TEXT PRIMARY KEY REFERENCES licenses(license_id),
    cutoff_counter INTEGER NOT NULL,
    cutoff_tier    TEXT NOT NULL CHECK (cutoff_tier IN ('soft', 'hard')),
    reason         TEXT NOT NULL,
    published_ms   INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS rechallenge_tokens (
    token_hash BLOB PRIMARY KEY,
    binding_id INTEGER NOT NULL REFERENCES bindings(binding_id),
    expires_ms INTEGER NOT NULL,
    used_ms    INTEGER
);
CREATE TABLE IF NOT EXISTS migration_tokens (
    token_hash BLOB PRIMARY KEY,
    license_id TEXT NOT NULL REFERENCES licenses(license_id),
    binding_id INTEGER REFERENCES bindings(binding_id),
    created_ms INTEGER NOT NULL,
    expires_ms INTEGER NOT NULL,
    used_ms    INTEGER,
    created_by TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS request_nonces (
    nonce_hash BLOB PRIMARY KEY,
    seen_ms    INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS rate_windows (
    bucket       TEXT NOT NULL,
    window_start INTEGER NOT NULL,
    count        INTEGER NOT NULL,
    PRIMARY KEY (bucket, window_start)
);
CREATE TABLE IF NOT EXISTS audit (
    request_id         TEXT PRIMARY KEY,
    client_request_id  TEXT,
    license_id         TEXT,
    operation          TEXT NOT NULL,
    build_id           TEXT,
    hwid_vector_hash   BLOB,
    score              INTEGER,
    outcome            TEXT NOT NULL,
    source_ip_hash     BLOB,
    user_agent         TEXT,
    kms_signing_key_id INTEGER,
    detail             TEXT,
    timestamp_ms       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_license ON audit(license_id, timestamp_ms);
CREATE INDEX IF NOT EXISTS audit_time ON audit(timestamp_ms);
-- Opt-in, device-signed client telemetry (design §6.2). Schema version 2.
CREATE TABLE IF NOT EXISTS telemetry (
    telemetry_id INTEGER PRIMARY KEY,
    binding_id   INTEGER NOT NULL REFERENCES bindings(binding_id),
    license_id   TEXT NOT NULL,
    client_ms    INTEGER NOT NULL,
    received_ms  INTEGER NOT NULL,
    metrics      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS telemetry_license ON telemetry(license_id, received_ms);
CREATE INDEX IF NOT EXISTS telemetry_time ON telemetry(received_ms);
-- Schema version 3: anomaly flags (anomaly.py), one per kind/subject/window.
CREATE TABLE IF NOT EXISTS anomalies (
    anomaly_id   INTEGER PRIMARY KEY,
    kind         TEXT NOT NULL,
    subject      TEXT NOT NULL,
    license_id   TEXT,
    window_start INTEGER NOT NULL,
    detected_ms  INTEGER NOT NULL,
    detail       TEXT NOT NULL,
    action       TEXT NOT NULL,
    UNIQUE (kind, subject, window_start)
);
CREATE INDEX IF NOT EXISTS anomalies_time ON anomalies(detected_ms);
-- Schema version 3: minted activation codes (activation.py), revocable by id.
CREATE TABLE IF NOT EXISTS activation_codes (
    code_id      INTEGER PRIMARY KEY,
    license_id   TEXT NOT NULL REFERENCES licenses(license_id),
    created_ms   INTEGER NOT NULL,
    expires_ms   INTEGER,
    revoked      INTEGER NOT NULL DEFAULT 0,
    last_used_ms INTEGER
);
"""


class Database:
    def __init__(self, path: str) -> None:
        self.path = path

    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 30000")
        return conn

    def initialize(self) -> None:
        if self.path != ":memory:" and not os.path.exists(self.path):
            # The database holds sealed shards and license IDs: create it
            # owner-only (0600 / a protected DACL) before SQLite opens it. An
            # empty file is an empty database; its -wal and -shm follow it on
            # POSIX and the (private) data directory on Windows.
            try:
                os.close(fsperm.create_private_file(self.path))
            except FileExistsError:
                pass
        with contextlib.closing(self.connect()) as conn:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, "
                         "value TEXT NOT NULL)")
            row = conn.execute("SELECT value FROM meta WHERE key = 'schema_version'").fetchone()
            if row is not None and int(row["value"]) != SCHEMA_VERSION \
                    and int(row["value"]) not in _ADDITIVE_UPGRADES:
                raise RuntimeError(
                    f"database schema {row['value']} is not the supported {SCHEMA_VERSION}")
            conn.executescript(SCHEMA)
            for table, columns in _ADDED_COLUMNS.items():
                present = {r["name"] for r in conn.execute(f"PRAGMA table_info({table})")}
                for name, declaration in columns:
                    if name not in present:
                        conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {declaration}")
            conn.executescript(POST_SCHEMA)
            if row is None:
                conn.execute("INSERT INTO meta(key, value) VALUES ('schema_version', ?)",
                             (str(SCHEMA_VERSION),))
            elif int(row["value"]) != SCHEMA_VERSION:
                conn.execute("UPDATE meta SET value = ? WHERE key = 'schema_version'",
                             (str(SCHEMA_VERSION),))

    @contextlib.contextmanager
    def read(self) -> Iterator[sqlite3.Connection]:
        conn = self.connect()
        try:
            yield conn
        finally:
            conn.close()

    @contextlib.contextmanager
    def read_only(self) -> Iterator[sqlite3.Connection]:
        """A connection that cannot write, inside one read transaction (a
        consistent snapshot). ``audit verify`` and ``audit head`` use it."""
        uri = pathlib.Path(os.path.abspath(self.path)).as_uri() + "?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=30, isolation_level=None)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA busy_timeout = 30000")
            conn.execute("BEGIN")
            try:
                yield conn
            finally:
                conn.execute("ROLLBACK")
        finally:
            conn.close()

    @contextlib.contextmanager
    def write(self) -> Iterator[sqlite3.Connection]:
        """One serialized transaction; commits on success, rolls back on any error."""
        conn = self.connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            conn.execute("COMMIT")
        finally:
            conn.close()

    def ping(self) -> bool:
        try:
            with self.read() as conn:
                conn.execute("SELECT 1").fetchone()
            return True
        except sqlite3.Error:
            return False
