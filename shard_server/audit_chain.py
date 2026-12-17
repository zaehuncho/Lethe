"""Append-only, keyed hash chain over the audit log (schema v3).

Every audit row stores the previous row's hash, so deleting, inserting,
reordering or editing a row breaks the chain at that point and
``python -m shard_server audit verify`` reports where.

Row hashing is split in three layers so that the two sanctioned ways of
removing data, GDPR erasure and retention pruning, keep the chain verifiable:

    pii_hash     = H(source_ip_hash, user_agent, hwid_vector_hash)
    content_hash = H(request_id, client_request_id, license_id, build_id,
                     score, kms_signing_key_id, detail, pii_hash)
    row_hash     = HMAC(chain_key[epoch], prev_hash || H(seq, operation, outcome,
                                                         timestamp_ms, content_hash))

* **Erasure** clears the personal columns of a license's rows and keeps
  ``pii_hash``; the rest of the row still verifies. The erasure itself is a
  chained ``audit_erase`` row, and an erased row without a later erasure
  record for its license is reported as tampering.
* **Pruning** (retention tiers) reduces an expired row to a skeleton: seq,
  operation, outcome, timestamp and the stored ``content_hash``, which still
  link into the chain. Each pruning run is a chained ``audit_prune`` row
  carrying its per-tier cutoffs; a skeleton not covered by one is reported.
  Compaction then deletes the leading run of skeletons, but only after the
  whole chain has verified and only rows that this run's ``audit_prune``
  record covers; the MAC'd *anchor* in ``meta`` that replaces them (seq and
  hash of the last deleted row) is bound to that record.
* **Key epochs.** ``audit rotate-key`` starts a new epoch under a new key
  (``audit_keys.py``). Its first row is a chained ``audit_epoch`` hand-over,
  MAC'd under the new key, that links to the old epoch's last row and carries
  a MAC under the old key over the hand-over. Each row verifies under its
  epoch's key; the head and anchor markers are MAC'd under the newest one. A
  key in ``secrets/`` for an epoch the chain never reached is reported: rows
  were cut off after a rotation, or the rotation was interrupted.

``row_hash`` is an HMAC under a secret key, not a bare hash: someone who can
write the database but not read the secrets cannot recompute a consistent chain
after editing it. The newest row is also recorded in ``meta`` with its own MAC
(``audit_head``), so cutting rows off the tail is detected, unless the attacker
puts back an older head marker they copied earlier (it is still validly MAC'd)
or wipes every row and marker. Only a head kept off the host closes that:
export ``audit head`` regularly to somewhere else (a ticket, a log service) and
check against it with ``audit verify --expect-head``. The exported head
carries the head row's time and tier, and the earliest time the retention in
force could have compacted it away: compaction removes only a leading run of
expired skeletons and never a chain record, so that is once every row up to the
head has expired, and never if one of them is kept forever. A head that has
since been compacted away is accepted only after that time, and only if a
retention record in the chain covers it. That off-host head is
also the only defence against an attacker holding both the database and the
current chain key.
"""
from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import sqlite3
import time
from dataclasses import dataclass, field

ZERO = bytes(32)
EPOCH_RECORD = "audit_epoch"
# Operations that are chain bookkeeping: never pruned, so the records that
# justify erased and pruned rows (and key hand-overs) always stay verifiable.
CHAIN_RECORDS = frozenset({"audit_erase", "audit_prune", EPOCH_RECORD})
SECURITY_OPERATIONS = frozenset({"anomaly", "admin"}) | CHAIN_RECORDS
TIERS = ("routine", "failure", "security")
# The tier an exported head reports for chain records: they are never pruned.
CHAIN_TIER = "chain"

_COLUMNS = ("request_id", "client_request_id", "license_id", "operation", "build_id",
            "hwid_vector_hash", "score", "outcome", "source_ip_hash", "user_agent",
            "kms_signing_key_id", "detail", "timestamp_ms")


class AuditChainError(RuntimeError):
    """The chain does not verify (or cannot be extended), so the operation was refused."""

    def __init__(self, message: str, errors=()) -> None:
        super().__init__(message)
        self.errors = list(errors)


def tier_of(operation: str, outcome: str) -> str:
    if operation in SECURITY_OPERATIONS:
        return "security"
    return "routine" if outcome == "pass" else "failure"


def head_tier(operation: str, outcome: str) -> str:
    """``tier_of``, except that chain records, which retention never removes, are ``chain``."""
    return CHAIN_TIER if operation in CHAIN_RECORDS else tier_of(operation, outcome)


@dataclass(frozen=True)
class RecordedHead:
    """A head exported with ``audit head`` and kept off the host.

    ``timestamp_ms`` is None for an old ``SEQ:HASH`` record: such a head can
    still be matched, but if it has since been compacted away nothing shows
    that retention removed it. ``retained_until_ms`` is the earliest time
    retention could have compacted the head away (:meth:`AuditChain.retained_until`);
    with a timestamp, None means it never can.
    """
    seq: int
    hash: bytes
    timestamp_ms: int | None = None
    tier: str | None = None
    retained_until_ms: int | None = None
    anchor_seq: int | None = None

    @classmethod
    def coerce(cls, value) -> "RecordedHead":
        return value if isinstance(value, cls) else cls(int(value[0]), bytes(value[1]))


@dataclass
class _PruneRecord:
    row_hash: bytes
    cutoffs: dict
    timestamp_ms: int


@dataclass
class _Walk:
    errors: list = field(default_factory=list)
    rows: int = 0
    erased: int = 0
    pruned: int = 0
    anchor: dict | None = None
    epoch: int = 0
    key: bytes | None = None
    last_seq: int = 0
    last_hash: bytes = ZERO
    last_row: tuple | None = None            # (operation, outcome, timestamp_ms)
    prune_records: dict = field(default_factory=dict)
    pending: list = field(default_factory=list)


class _StaticKeys:
    """Chain keys held in memory, ``{epoch: key}``."""

    def __init__(self, keys: dict[int, bytes]) -> None:
        self._keys = dict(keys)

    def epochs(self) -> list[int]:
        return sorted(self._keys)

    def get(self, epoch: int) -> bytes | None:
        return self._keys.get(epoch)

    def create(self, epoch: int) -> bytes:
        raise AuditChainError("these audit-chain keys are fixed; open the deployment to rotate")


def _canon(values: list) -> bytes:
    return json.dumps([v.hex() if isinstance(v, (bytes, bytearray)) else v for v in values],
                      separators=(",", ":"), ensure_ascii=True).encode("ascii")


def pii_hash(source_ip_hash, user_agent, hwid_vector_hash) -> bytes:
    return hashlib.sha256(b"lethe-audit-pii-v1\n" + _canon(
        [source_ip_hash, user_agent, hwid_vector_hash])).digest()


def content_hash(row, pii: bytes) -> bytes:
    return hashlib.sha256(b"lethe-audit-content-v1\n" + _canon([
        row["request_id"], row["client_request_id"], row["license_id"], row["build_id"],
        row["score"], row["kms_signing_key_id"], row["detail"], pii])).digest()


def _body_digest(seq: int, operation: str, outcome: str, timestamp_ms: int,
                 content: bytes) -> bytes:
    return hashlib.sha256(b"lethe-audit-body-v1\n" + _canon(
        [seq, operation, outcome, timestamp_ms, content])).digest()


def _u64(value: int) -> bytes:
    return int(value).to_bytes(8, "big")


def _row_hash(key: bytes, prev: bytes, seq: int, operation: str, outcome: str,
              timestamp_ms: int, content: bytes) -> bytes:
    return hmac.new(key, b"lethe-audit-row-v1\n" + prev + _body_digest(
        seq, operation, outcome, timestamp_ms, content), hashlib.sha256).digest()


def _head_mac(key: bytes, seq: int, row_hash: bytes, epoch: int) -> bytes:
    return hmac.new(key, b"lethe-audit-head-v2\n" + _u64(seq) + row_hash + _u64(epoch),
                    hashlib.sha256).digest()


def _anchor_mac(key: bytes, seq: int, row_hash: bytes, epoch: int, prune_seq: int,
                prune_hash: bytes) -> bytes:
    return hmac.new(key, b"lethe-audit-anchor-v2\n" + _u64(seq) + row_hash + _u64(epoch)
                    + _u64(prune_seq) + prune_hash, hashlib.sha256).digest()


def _key_id(key: bytes) -> bytes:
    return hmac.new(key, b"lethe-audit-key-id-v1", hashlib.sha256).digest()[:16]


def _handover_mac(old_key: bytes, seq: int, prev: bytes, epoch: int, key_id: bytes) -> bytes:
    return hmac.new(old_key, b"lethe-audit-handover-v1\n" + _u64(seq) + prev + _u64(epoch)
                    + key_id, hashlib.sha256).digest()


_BAD = object()


def _marker(conn: sqlite3.Connection, name: str, fields: tuple[str, ...]):
    """A meta marker as a dict, None if absent, or _BAD if unreadable."""
    row = conn.execute("SELECT value FROM meta WHERE key = ?", (name,)).fetchone()
    if row is None:
        return None
    try:
        value = json.loads(row["value"])
        marker = {}
        for part in fields:
            if part in ("hash", "mac"):
                marker[part] = bytes.fromhex(value[part])
            else:
                marker[part] = int(value[part])
                if marker[part] < 0:
                    raise ValueError(part)
        if len(marker["hash"]) != 32:
            raise ValueError("hash")
    except (TypeError, ValueError, KeyError):
        return _BAD
    return marker


_HEAD_FIELDS = ("seq", "hash", "epoch", "mac")
_ANCHOR_FIELDS = ("seq", "hash", "epoch", "prune_seq", "mac")


def _iso(ms: int) -> str:
    return datetime.datetime.fromtimestamp(ms / 1000, datetime.timezone.utc).strftime(
        "%Y-%m-%d %H:%M UTC")


class AuditChain:
    def __init__(self, keys) -> None:
        """``keys``: the epoch-0 key (bytes), or a key store with ``get(epoch)``,
        ``epochs()`` and ``create(epoch)`` (``audit_keys.AuditKeys``)."""
        if isinstance(keys, (bytes, bytearray)):
            keys = _StaticKeys({0: bytes(keys)})
        key = keys.get(0)
        if key is None or len(key) < 32:
            raise ValueError("the audit chain key must be at least 32 bytes")
        self._keys = keys

    def _key(self, epoch: int) -> bytes:
        key = self._keys.get(epoch)
        if key is None:
            raise AuditChainError(f"there is no audit-chain key for epoch {epoch} "
                                  f"(secrets/audit-chain-{epoch}.key)")
        return key

    # -- markers ------------------------------------------------------------------
    @staticmethod
    def _put_meta(conn: sqlite3.Connection, name: str, value: dict) -> None:
        conn.execute("INSERT INTO meta(key, value) VALUES (?, ?) ON CONFLICT(key) "
                     "DO UPDATE SET value = excluded.value", (name, json.dumps(value)))

    def _set_head(self, conn, seq: int, row_hash: bytes, epoch: int) -> None:
        self._put_meta(conn, "audit_head", {
            "seq": seq, "hash": row_hash.hex(), "epoch": epoch,
            "mac": _head_mac(self._key(epoch), seq, row_hash, epoch).hex()})

    def _set_anchor(self, conn, seq: int, row_hash: bytes, epoch: int, prune_seq: int,
                    prune_hash: bytes, mac_epoch: int) -> None:
        self._put_meta(conn, "audit_anchor", {
            "seq": seq, "hash": row_hash.hex(), "epoch": epoch, "prune_seq": prune_seq,
            "mac": _anchor_mac(self._key(mac_epoch), seq, row_hash, epoch, prune_seq,
                               prune_hash).hex()})

    def _tip(self, conn: sqlite3.Connection) -> tuple[int, bytes, int]:
        last = conn.execute("SELECT seq, row_hash, epoch FROM audit WHERE seq IS NOT NULL "
                            "ORDER BY seq DESC LIMIT 1").fetchone()
        if last is not None:
            return int(last["seq"]), bytes(last["row_hash"]), int(last["epoch"] or 0)
        anchor = _marker(conn, "audit_anchor", _ANCHOR_FIELDS)
        if anchor is not None and anchor is not _BAD:
            return anchor["seq"], anchor["hash"], anchor["epoch"]
        return 0, ZERO, 0

    # -- writing ----------------------------------------------------------------
    def _insert(self, conn: sqlite3.Connection, row: dict, seq: int, prev: bytes,
                epoch: int) -> bytes:
        pii = pii_hash(row["source_ip_hash"], row["user_agent"], row["hwid_vector_hash"])
        content = content_hash(row, pii)
        digest = _row_hash(self._key(epoch), prev, seq, row["operation"], row["outcome"],
                           row["timestamp_ms"], content)
        conn.execute(
            f"INSERT INTO audit({', '.join(_COLUMNS)}, seq, prev_hash, row_hash, content_hash, "
            f"pii_hash, epoch) VALUES ({', '.join('?' * (len(_COLUMNS) + 6))})",
            tuple(row[name] for name in _COLUMNS) + (seq, prev, digest, content, pii, epoch))
        self._set_head(conn, seq, digest, epoch)
        return digest

    def append(self, conn: sqlite3.Connection, row: dict) -> bool:
        """Insert one audit row at the chain's tip. Call inside a write transaction.

        Returns False (and writes nothing) if the request ID is already logged.
        """
        if conn.execute("SELECT 1 FROM audit WHERE request_id = ?",
                        (row["request_id"],)).fetchone():
            return False
        seq, prev, epoch = self._tip(conn)
        self._insert(conn, row, seq + 1, prev, epoch)
        return True

    def backfill(self, conn: sqlite3.Connection) -> int:
        """Chain rows written before schema v3, oldest first. Returns how many.

        Run only by the explicit ``audit backfill`` command, never on start or
        by ``audit verify``. Refused once the log has been chained (any chained
        row, a head or anchor marker, or a rotated chain key): an unchained row
        in such a log can only have been inserted behind the server's back, and
        is left for :meth:`verify` to report. Wiping every row and marker does
        not make a log look never-chained to a deployment whose key rotated.
        """
        if conn.execute("SELECT 1 FROM audit WHERE seq IS NOT NULL LIMIT 1").fetchone() \
                or _marker(conn, "audit_head", _HEAD_FIELDS) is not None \
                or _marker(conn, "audit_anchor", _ANCHOR_FIELDS) is not None:
            raise AuditChainError("this audit log is already chained; unchained rows in it "
                                  "were not written by the server and are not backfilled")
        if max(self._keys.epochs()) > 0:
            raise AuditChainError("the audit-chain key has been rotated, so this log was "
                                  "chained before; its unchained rows are not backfilled")
        rows = conn.execute("SELECT rowid AS rid, * FROM audit WHERE seq IS NULL "
                            "ORDER BY timestamp_ms, rowid").fetchall()
        if not rows:
            return 0
        key = self._key(0)
        seq, prev = 0, ZERO
        for row in rows:
            seq += 1
            pii = pii_hash(row["source_ip_hash"], row["user_agent"], row["hwid_vector_hash"])
            content = content_hash(row, pii)
            digest = _row_hash(key, prev, seq, row["operation"], row["outcome"],
                               row["timestamp_ms"], content)
            conn.execute("UPDATE audit SET seq = ?, prev_hash = ?, row_hash = ?, "
                         "content_hash = ?, pii_hash = ?, epoch = 0 WHERE rowid = ?",
                         (seq, prev, digest, content, pii, row["rid"]))
            prev = digest
        self._set_head(conn, seq, prev, 0)
        return len(rows)

    def erase_license(self, conn: sqlite3.Connection, license_id: str) -> int:
        """Clear personal columns of a license's rows (the record row is the caller's)."""
        records = sorted(CHAIN_RECORDS)
        return conn.execute(
            "UPDATE audit SET source_ip_hash = NULL, user_agent = NULL, hwid_vector_hash = NULL, "
            f"erased = 1 WHERE license_id = ? AND pruned = 0 AND operation NOT IN "
            f"({', '.join('?' * len(records))})", (license_id, *records)).rowcount

    def prune(self, conn: sqlite3.Connection, cutoffs: dict[str, int | None]) -> int:
        """Reduce rows older than their tier's cutoff to chained skeletons.

        ``cutoffs`` maps tier -> timestamp (ms) or None (keep forever). The
        caller verifies the chain first, then appends the ``audit_prune``
        record (with the same cutoffs) and calls :meth:`compact` with its seq.
        """
        live = [t for t in TIERS if cutoffs.get(t) is not None]
        if not live:
            return 0
        oldest = max(cutoffs[t] for t in live)
        count = 0
        for row in conn.execute(
                "SELECT seq, operation, outcome, timestamp_ms FROM audit WHERE pruned = 0 "
                "AND seq IS NOT NULL AND timestamp_ms < ?", (oldest,)).fetchall():
            if row["operation"] in CHAIN_RECORDS:
                continue
            cutoff = cutoffs.get(tier_of(row["operation"], row["outcome"]))
            if cutoff is None or row["timestamp_ms"] >= cutoff:
                continue
            conn.execute(
                "UPDATE audit SET request_id = ?, client_request_id = NULL, license_id = NULL, "
                "build_id = NULL, hwid_vector_hash = NULL, score = NULL, source_ip_hash = NULL, "
                "user_agent = NULL, kms_signing_key_id = NULL, detail = NULL, pii_hash = NULL, "
                "pruned = 1 WHERE seq = ?", (f"pruned:{row['seq']}", row["seq"]))
            count += 1
        return count

    def _row_verifies(self, row, prev: bytes, key: bytes) -> bool:
        """One row's own commitments: content (unless a skeleton) and its MAC over ``prev``."""
        content = bytes(row["content_hash"] or b"")
        if not row["pruned"]:
            pii = bytes(row["pii_hash"] or b"") if row["erased"] else pii_hash(
                row["source_ip_hash"], row["user_agent"], row["hwid_vector_hash"])
            if pii != bytes(row["pii_hash"] or b"") or content_hash(row, pii) != content:
                return False
        digest = _row_hash(key, prev, int(row["seq"]), row["operation"], row["outcome"],
                           int(row["timestamp_ms"]), content)
        return hmac.compare_digest(digest, bytes(row["row_hash"] or b""))

    def _prune_record(self, conn: sqlite3.Connection, seq: int) -> tuple[bytes, dict] | None:
        """(row_hash, cutoffs) of a genuine ``audit_prune`` row at ``seq``, else None."""
        row = conn.execute("SELECT * FROM audit WHERE seq = ?", (seq,)).fetchone()
        if row is None or row["operation"] != "audit_prune" or row["pruned"]:
            return None
        key = self._keys.get(int(row["epoch"] or 0))
        if key is None or not self._row_verifies(row, bytes(row["prev_hash"] or b""), key):
            return None
        try:
            cutoffs = json.loads(row["detail"])["cutoffs"]
        except (TypeError, ValueError, KeyError):
            return None
        return (bytes(row["row_hash"]), cutoffs) if isinstance(cutoffs, dict) else None

    def _anchor_verifies(self, conn: sqlite3.Connection, anchor: dict, key: bytes) -> bool:
        record = self._prune_record(conn, anchor["prune_seq"])
        return record is not None and anchor["prune_seq"] > anchor["seq"] and \
            hmac.compare_digest(anchor["mac"], _anchor_mac(
                key, anchor["seq"], anchor["hash"], anchor["epoch"], anchor["prune_seq"],
                record[0]))

    def compact(self, conn: sqlite3.Connection, prune_seq: int) -> int:
        """Delete the leading run of skeletons that the ``audit_prune`` record at
        ``prune_seq`` covers, and move the anchor past them, bound to that record.

        Call inside the write transaction that pruned, after the caller verified
        the whole chain. The segment to delete is re-verified here, from the
        anchor's MAC through each row's MAC and link to the row that follows
        it, so a row is deleted only if it is a genuine skeleton whose deletion
        that retention record justifies: a ``pruned`` flag set behind the
        server's back is never laundered into the anchor.
        """
        _tip_seq, _tip_hash, epoch = self._tip(conn)
        key = self._key(epoch)
        record = self._prune_record(conn, prune_seq)
        if record is None:
            raise AuditChainError(f"seq {prune_seq} is not a retention record in the chain")
        prune_hash, cutoffs = record
        anchor = _marker(conn, "audit_anchor", _ANCHOR_FIELDS)
        if anchor is _BAD or (anchor is not None and not self._anchor_verifies(conn, anchor, key)):
            raise AuditChainError("the chain anchor does not verify; nothing was compacted")
        seq, prev, seg_epoch = (anchor["seq"], anchor["hash"], anchor["epoch"]) if anchor \
            else (0, ZERO, 0)
        seg_key = self._key(seg_epoch)
        first_live = conn.execute("SELECT MIN(seq) FROM audit WHERE pruned = 0").fetchone()[0]
        if first_live is None:
            return 0
        last = None
        for row in conn.execute("SELECT * FROM audit WHERE seq IS NOT NULL AND seq > ? "
                                "AND seq < ? ORDER BY seq", (seq, first_live)):
            cutoff = cutoffs.get(tier_of(row["operation"], row["outcome"]))
            if row["seq"] >= prune_seq or cutoff is None or row["timestamp_ms"] >= cutoff:
                break                       # not justified by this record: keep it, and the rest
            if (int(row["seq"]) != seq + 1 or bytes(row["prev_hash"] or b"") != prev
                    or int(row["epoch"] or 0) != seg_epoch or row["operation"] in CHAIN_RECORDS
                    or not self._row_verifies(row, prev, seg_key)):
                raise AuditChainError(f"seq {row['seq']} does not verify; nothing was compacted")
            last, seq, prev = row, int(row["seq"]), bytes(row["row_hash"])
        if last is None:
            return 0
        following = conn.execute("SELECT prev_hash FROM audit WHERE seq = ?",
                                 (seq + 1,)).fetchone()
        if following is None or bytes(following["prev_hash"] or b"") != prev:
            raise AuditChainError(f"seq {seq + 1} does not link to the rows to be compacted; "
                                  "nothing was compacted")
        removed = conn.execute("DELETE FROM audit WHERE seq IS NOT NULL AND seq <= ?",
                               (seq,)).rowcount
        self._set_anchor(conn, seq, prev, seg_epoch, prune_seq, prune_hash, epoch)
        return removed

    @staticmethod
    def retained_until(conn: sqlite3.Connection, seq: int,
                       retention_ms: dict[str, int]) -> int | None:
        """The earliest time retention could compact the row at ``seq`` away, or
        None if it never can. ``retention_ms`` maps tier -> retention (0 keeps
        forever). Call on a chain that verifies, so the rows already behind the
        anchor are known to have gone to retention.

        :meth:`compact` deletes only a leading run of expired skeletons and
        never a chain record, so the row goes only once every row still at or
        before it has expired: the latest of their expiry times, or never if
        any of them is a chain record or in a tier kept forever. The row's own
        tier is not enough: a forged anchor could then pass a head that a row
        before it, kept forever, would have pinned in place.
        """
        until = None
        for row in conn.execute("SELECT operation, outcome, timestamp_ms FROM audit "
                                "WHERE seq IS NOT NULL AND seq <= ?", (seq,)):
            keep = 0 if row["operation"] in CHAIN_RECORDS else \
                int(retention_ms.get(tier_of(row["operation"], row["outcome"])) or 0)
            if keep <= 0:
                return None
            until = max(until or 0, int(row["timestamp_ms"]) + keep)
        return until

    def handover_epoch(self, conn: sqlite3.Connection) -> int:
        """Verify the whole chain (a read-only snapshot will do) before a key
        rotation; returns its current epoch. A key already on disk for the
        next epoch (a rotation cut short) is allowed: the rotation reuses it."""
        walk = self._walk(conn)
        if walk.errors or [e for e in walk.pending if e != walk.epoch + 1]:
            raise AuditChainError("the audit chain does not verify; the key was not rotated",
                                  walk.errors + self._pending_errors(walk))
        return walk.epoch

    def hand_over(self, conn: sqlite3.Connection, row: dict, epoch: int) -> int:
        """Start epoch ``epoch + 1``: append the ``audit_epoch`` hand-over (``row``
        supplies its request ID and time) under the new key, MAC'd by the old
        one too, and re-MAC the markers with the new key. Call inside a write
        transaction, after :meth:`handover_epoch` returned ``epoch``; the tip,
        head and anchor are checked again here. Returns the new epoch."""
        seq, prev, tip_epoch = self._tip(conn)
        if tip_epoch != epoch:
            raise AuditChainError(f"the chain is in key epoch {tip_epoch}, not {epoch}: "
                                  "it changed while it was being verified; run it again")
        old_key = self._key(epoch)
        head = _marker(conn, "audit_head", _HEAD_FIELDS)
        if seq and (head is None or head is _BAD
                    or (head["seq"], head["hash"], head["epoch"]) != (seq, prev, epoch)
                    or not hmac.compare_digest(head["mac"], _head_mac(old_key, seq, prev, epoch))):
            raise AuditChainError("the chain head marker does not verify; the key was not rotated")
        anchor = _marker(conn, "audit_anchor", _ANCHOR_FIELDS)
        if anchor is _BAD or (anchor is not None
                              and not self._anchor_verifies(conn, anchor, old_key)):
            raise AuditChainError("the chain anchor does not verify; the key was not rotated")
        new_epoch = epoch + 1
        new_key = self._keys.create(new_epoch)
        key_id = _key_id(new_key)
        detail = json.dumps({"epoch": new_epoch, "previous_epoch": epoch,
                             "key_id": key_id.hex(),
                             "handover_mac": _handover_mac(old_key, seq + 1, prev, new_epoch,
                                                           key_id).hex()}, sort_keys=True)
        self._insert(conn, dict(row, operation=EPOCH_RECORD, outcome="pass", detail=detail),
                     seq + 1, prev, new_epoch)
        if anchor is not None:
            self._set_anchor(conn, anchor["seq"], anchor["hash"], anchor["epoch"],
                             anchor["prune_seq"], self._prune_record(conn, anchor["prune_seq"])[0],
                             new_epoch)
        return new_epoch

    # -- checking ---------------------------------------------------------------
    def _check_handover(self, row, seq: int, prev: bytes, epoch: int, key: bytes | None,
                        fail) -> tuple[int | None, bytes | None]:
        try:
            detail = json.loads(row["detail"])
            new_epoch, previous = int(detail["epoch"]), int(detail["previous_epoch"])
            key_id = bytes.fromhex(detail["key_id"])
            mac = bytes.fromhex(detail["handover_mac"])
        except (TypeError, ValueError, KeyError):
            fail(f"seq {seq}: key hand-over record is unreadable")
            return None, None
        if previous != epoch or new_epoch != epoch + 1:
            fail(f"seq {seq}: key hand-over from epoch {previous} to {new_epoch}, but the "
                 f"chain is in epoch {epoch}")
            return None, None
        if key is not None and not hmac.compare_digest(
                mac, _handover_mac(key, seq, prev, new_epoch, key_id)):
            fail(f"seq {seq}: the key hand-over is not authorized by the epoch {epoch} key")
        new_key = self._keys.get(new_epoch)
        if new_key is None:
            fail(f"seq {seq}: there is no audit-chain key for epoch {new_epoch} "
                 f"(secrets/audit-chain-{new_epoch}.key)")
        elif not hmac.compare_digest(_key_id(new_key), key_id):
            fail(f"seq {seq}: the epoch {new_epoch} key on disk is not the one its hand-over names")
        return new_epoch, new_key

    def _walk(self, conn: sqlite3.Connection, max_errors: int = 50) -> _Walk:
        """Recompute the whole chain; everything :meth:`verify` and the writers need."""
        walk = _Walk()
        errors = walk.errors

        def fail(message: str) -> None:
            if len(errors) < max_errors:
                errors.append(message)

        anchor = _marker(conn, "audit_anchor", _ANCHOR_FIELDS)
        if anchor is _BAD:
            fail("the chain anchor in meta was modified")
            anchor = None
        walk.anchor = anchor
        seq, prev, epoch = (anchor["seq"], anchor["hash"], anchor["epoch"]) if anchor \
            else (0, ZERO, 0)
        key = self._keys.get(epoch)
        if key is None:
            fail(f"there is no audit-chain key for epoch {epoch}")
        expected = seq + 1
        unchained = conn.execute("SELECT COUNT(*) FROM audit WHERE seq IS NULL").fetchone()[0]
        if unchained:
            fail(f"{unchained} audit row(s) are not part of the chain (rows written before "
                 "schema v3 are chained once with `audit backfill`)")
        erased: list[tuple[int, str | None]] = []
        pruned: list[tuple[int, str, int]] = []
        erase_records: dict[str, int] = {}
        last_hash, last_seq = prev, seq
        for row in conn.execute("SELECT * FROM audit WHERE seq IS NOT NULL ORDER BY seq"):
            walk.rows += 1
            current = int(row["seq"])
            if current != expected:
                fail(f"seq {expected}..{current - 1}: rows are missing from the chain")
            if bytes(row["prev_hash"] or b"") != last_hash:
                fail(f"seq {current}: does not link to the previous row")
            if row["operation"] == EPOCH_RECORD:
                new_epoch, new_key = self._check_handover(row, current, last_hash, epoch, key,
                                                          fail)
                if new_epoch is not None:
                    epoch, key = new_epoch, new_key
            if int(row["epoch"] or 0) != epoch:
                fail(f"seq {current}: written under key epoch {row['epoch']}, but the chain "
                     f"is in epoch {epoch}")
            if row["pruned"]:
                content = bytes(row["content_hash"] or b"")
                if row["operation"] in CHAIN_RECORDS:
                    fail(f"seq {current}: a {row['operation']} record was reduced to a "
                         "skeleton (chain records are never pruned)")
                pruned.append((current, tier_of(row["operation"], row["outcome"]),
                               int(row["timestamp_ms"])))
            else:
                if row["erased"]:
                    if any(row[c] is not None for c in
                           ("source_ip_hash", "user_agent", "hwid_vector_hash")):
                        fail(f"seq {current}: marked erased but still holds personal data")
                    pii = bytes(row["pii_hash"] or b"")
                    erased.append((current, row["license_id"]))
                else:
                    pii = pii_hash(row["source_ip_hash"], row["user_agent"],
                                   row["hwid_vector_hash"])
                    if pii != bytes(row["pii_hash"] or b""):
                        fail(f"seq {current}: personal-data columns were modified")
                content = content_hash(row, pii)
                if content != bytes(row["content_hash"] or b""):
                    fail(f"seq {current}: row content was modified")
                if row["operation"] == "audit_erase" and row["license_id"]:
                    erase_records[row["license_id"]] = current
                elif row["operation"] == "audit_prune":
                    try:
                        cutoffs = json.loads(row["detail"])["cutoffs"]
                        if not isinstance(cutoffs, dict):
                            raise TypeError("cutoffs")
                        walk.prune_records[current] = _PruneRecord(
                            bytes(row["row_hash"] or b""), cutoffs, int(row["timestamp_ms"]))
                    except (TypeError, ValueError, KeyError):
                        fail(f"seq {current}: prune record is unreadable")
            if key is not None:
                digest = _row_hash(key, last_hash, current, row["operation"], row["outcome"],
                                   int(row["timestamp_ms"]), content)
                if not hmac.compare_digest(digest, bytes(row["row_hash"] or b"")):
                    fail(f"seq {current}: row hash does not verify")
            last_hash, last_seq, expected = bytes(row["row_hash"] or b""), current, current + 1
            walk.last_row = (row["operation"], row["outcome"], int(row["timestamp_ms"]))

        for current, license_id in erased:
            if license_id is None or erase_records.get(license_id, 0) < current:
                fail(f"seq {current}: personal data removed without an erasure record")
        for current, tier, timestamp in pruned:
            if not any(record > current and (rec.cutoffs.get(tier) or 0) > timestamp
                       for record, rec in walk.prune_records.items()):
                fail(f"seq {current}: pruned without a covering retention record")

        # The markers are MAC'd under the newest epoch's key.
        if anchor is not None:
            record = walk.prune_records.get(anchor["prune_seq"])
            if record is None or anchor["prune_seq"] <= anchor["seq"]:
                fail("the chain anchor is not bound to a retention record in the chain")
            elif key is not None and not hmac.compare_digest(anchor["mac"], _anchor_mac(
                    key, anchor["seq"], anchor["hash"], anchor["epoch"], anchor["prune_seq"],
                    record.row_hash)):
                fail("the chain anchor in meta was modified")
        head = _marker(conn, "audit_head", _HEAD_FIELDS)
        if walk.rows:
            if head is None:
                fail("the chain head marker is missing")
            elif head is _BAD or key is None or not hmac.compare_digest(
                    head["mac"], _head_mac(key, head["seq"], head["hash"], head["epoch"])):
                fail("the chain head marker was modified")
            elif (head["seq"], head["hash"], head["epoch"]) != (last_seq, last_hash, epoch):
                fail(f"the chain ends at seq {last_seq} but its head is seq {head['seq']}: "
                     "rows were removed from the end")
        elif head is not None and (head is _BAD or head["seq"] != last_seq):
            fail("every audit row was removed")

        walk.epoch, walk.key = epoch, key
        walk.last_seq, walk.last_hash = last_seq, last_hash
        walk.erased, walk.pruned = len(erased), len(pruned)
        walk.pending = [e for e in self._keys.epochs() if e > epoch]
        return walk

    @staticmethod
    def _pending_errors(walk: _Walk) -> list[str]:
        return [f"secrets/ holds the audit-chain key for epoch {e}, but the chain never handed "
                "over to it: rows were cut off after a key rotation, or `audit rotate-key` was "
                "interrupted (run it again to finish)" for e in walk.pending]

    def verify(self, conn: sqlite3.Connection, *, max_errors: int = 50,
               expected_head: RecordedHead | tuple[int, bytes] | None = None,
               now_ms: int | None = None) -> dict:
        """Recompute the chain. ``expected_head`` is a head recorded earlier with
        ``audit head`` and kept off the host: the local head marker alone cannot
        catch a tail cut back to an older, still validly MAC'd marker, a wipe of
        every row and marker, or (for whoever holds the chain key) a rewrite."""
        walk = self._walk(conn, max_errors)
        errors = walk.errors + self._pending_errors(walk)
        expected_status = None
        if expected_head is not None:
            expected_status = self._check_expected(
                conn, walk, RecordedHead.coerce(expected_head),
                int(time.time() * 1000) if now_ms is None else now_ms, errors)
        head = {"seq": walk.last_seq, "hash": walk.last_hash.hex(),
                "timestamp_ms": walk.last_row[2] if walk.last_row else None,
                "tier": head_tier(*walk.last_row[:2]) if walk.last_row else None}
        return {"ok": not errors, "rows": walk.rows, "erased_rows": walk.erased,
                "expected_head": expected_status,
                "pruned_rows": walk.pruned,
                "anchor_seq": walk.anchor["seq"] if walk.anchor else 0,
                "epoch": walk.epoch,
                "head": head,
                "errors": errors}

    def _check_expected(self, conn, walk: _Walk, head: RecordedHead, now_ms: int,
                        errors: list) -> str:
        anchor_seq = walk.anchor["seq"] if walk.anchor else 0
        if head.anchor_seq is not None and anchor_seq < head.anchor_seq:
            errors.append(f"the chain anchor is at seq {anchor_seq}, behind seq "
                          f"{head.anchor_seq} where it was when the head was recorded: "
                          "the chain was rewritten")
        if head.seq > walk.last_seq:
            errors.append(f"the chain ends at seq {walk.last_seq} but the recorded head is seq "
                          f"{head.seq}: rows were removed from the end")
            return "missing"
        if head.seq == 0:
            status = "match" if head.hash == ZERO else "mismatch"
        elif head.seq <= anchor_seq:
            if head.seq == anchor_seq and walk.anchor["hash"] != head.hash:
                status = "mismatch"
            else:
                status = "pruned"
                reason = self._removal_unjustified(walk, head, now_ms)
                if reason:
                    errors.append(f"the recorded head (seq {head.seq}) was compacted away "
                                  f"(the anchor is at seq {anchor_seq}), but {reason}")
        else:
            row = conn.execute("SELECT row_hash FROM audit WHERE seq = ?",
                               (head.seq,)).fetchone()
            status = "match" if row is not None and bytes(row["row_hash"] or b"") == head.hash \
                else "mismatch"
        if status == "mismatch":
            errors.append(f"seq {head.seq} does not match the recorded head: "
                          "the chain was rewritten")
        return status

    @staticmethod
    def _removal_unjustified(walk: _Walk, head: RecordedHead, now_ms: int) -> str | None:
        """Why retention cannot have removed the recorded head, or None if it can."""
        if head.timestamp_ms is None or head.tier is None:
            return ("the recorded head has no timestamp, so nothing shows that retention "
                    "removed it (record heads with this version's `audit head`)")
        if head.retained_until_ms is None:
            return ("retention could never remove it: it, or a row before it, is a chain "
                    "record or in a tier kept forever")
        if now_ms < head.retained_until_ms:
            return (f"retention keeps it, or a row before it, until "
                    f"{_iso(head.retained_until_ms)}")
        if not any(seq > head.seq and (rec.cutoffs.get(head.tier) or 0) > head.timestamp_ms
                   for seq, rec in walk.prune_records.items()):
            return "no retention record in the chain covers it"
        return None
