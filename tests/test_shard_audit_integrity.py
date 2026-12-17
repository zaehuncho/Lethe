"""Audit chain integrity against the red-team findings (REDTEAM_FINDINGS.md).

RT-11  compaction and `audit prune` launder rows a database-only attacker flagged pruned
RT-12  a forged compaction anchor past the off-host head
RT-13  the audit-chain key could never rotate (the audit-chain half of the finding)
RT-28  operator changes to publishers, license allowances and trusted keys left no row
RT-31  wipe-then-plant: verifying the log chained the attacker's rows

Each test replays the finding's attack on a real deployment and checks that it
is now refused or reported.
"""
from __future__ import annotations

import dataclasses
import json
import os
import secrets
import sqlite3
import uuid

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from shard_server import audit_keys, kms
from shard_server.__main__ import main as cli_main
from shard_server.audit_chain import ZERO, AuditChain, AuditChainError, RecordedHead
from shard_server.client import raw_public
from shard_server.db import Database
from shard_server.runtime import PlaintextKeyError, open_service
from shard_server.service import RequestContext
from tests.test_shard_server import DAY, Deployment, _activity, _ops, vector

ROW_FIELDS = ("request_id", "client_request_id", "license_id", "operation", "build_id",
              "hwid_vector_hash", "score", "outcome", "source_ip_hash", "user_agent",
              "kms_signing_key_id", "detail", "timestamp_ms")


@pytest.fixture
def dep(tmp_path):
    return Deployment(tmp_path)


def _sql(dep, *statements) -> None:
    """A database-only attacker: raw SQL on the live database file."""
    conn = sqlite3.connect(dep.service.db.path)
    for sql, *params in statements:
        conn.execute(sql, params[0] if params else ())
    conn.commit()
    conn.close()


def _row(*, operation="admin", outcome="license_create", detail=None, ts=0) -> dict:
    row = dict.fromkeys(ROW_FIELDS)
    row.update(request_id=str(uuid.uuid4()), operation=operation, outcome=outcome,
               user_agent="", detail=detail, timestamp_ms=ts)
    return row


def _recorded(head: dict) -> RecordedHead:
    """What an operator keeps off the host: the JSON `audit head` printed."""
    return RecordedHead(head["seq"], bytes.fromhex(head["hash"]), head["timestamp_ms"],
                        head["tier"], head["retained_until_ms"], head["anchor_seq"])


def _stolen_chain(dep) -> AuditChain:
    """What an attacker with a copy of secrets/ip_salt.key computes: the epoch-0 chain key."""
    with open(os.path.join(dep.data, "secrets", "ip_salt.key"), "rb") as handle:
        return AuditChain(audit_keys.epoch0_key(handle.read()))


def _attack(path: str, action) -> None:
    conn = sqlite3.connect(path, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("BEGIN IMMEDIATE")
    action(conn)
    conn.execute("COMMIT")
    conn.close()


def _attacked_copy(dep, tmp_path, action, expected_head=None) -> dict:
    """Run ``action(conn)`` on a copy of the database, then verify the copy."""
    path = str(tmp_path / f"copy-{secrets.token_hex(4)}.db")
    source, target = sqlite3.connect(dep.service.db.path), sqlite3.connect(path)
    source.backup(target)
    source.close()
    target.close()
    _attack(path, action)
    with Database(path).read() as conn:
        return dep.service.audit_chain.verify(conn, expected_head=expected_head,
                                              now_ms=dep.clock.now)


def _forge_anchor(chain: AuditChain, conn, seq: int, row_hash: bytes, now: int) -> None:
    """With the chain key: an anchor at ``seq`` bound to a fresh, forged retention record."""
    chain._set_anchor(conn, seq, row_hash, 0, seq + 1, ZERO, 0)
    chain.append(conn, _row(operation="audit_prune", outcome="pass", ts=now, detail=json.dumps(
        {"cutoffs": {"routine": now, "failure": now, "security": now}, "pruned": seq},
        sort_keys=True)))
    prune_hash = bytes(conn.execute("SELECT row_hash FROM audit WHERE seq = ?",
                                    (seq + 1,)).fetchone()[0])
    chain._set_anchor(conn, seq, row_hash, 0, seq + 1, prune_hash, 0)


# ---------------------------------------------------------------------------
# RT-11
# ---------------------------------------------------------------------------
FLAG_ALL_PRUNED = (
    "UPDATE audit SET pruned = 1, request_id = 'pruned:' || seq, client_request_id = NULL, "
    "license_id = NULL, build_id = NULL, hwid_vector_hash = NULL, score = NULL, "
    "source_ip_hash = NULL, user_agent = NULL, kms_signing_key_id = NULL, detail = NULL, "
    "pii_hash = NULL",)


def test_prune_refuses_rows_flagged_pruned_behind_its_back(dep, capsys):
    """RT-11: a database-only attacker flags every row pruned; the next routine
    `audit prune` deleted them all and anchored past them with the real key."""
    _build, lic, _key, _cred = _activity(dep)
    dep.service.set_license_status(lic, "suspended")                 # security-tier rows
    dep.service.set_license_status(lic, "active")
    head = _recorded(dep.service.audit_head())
    before = [tuple(r) for r in _ops(dep)]

    _sql(dep, FLAG_ALL_PRUNED)
    with pytest.raises(AuditChainError) as refused:
        dep.service.prune_audit()
    assert any("covering retention record" in e for e in refused.value.errors)
    after = _ops(dep)
    assert len(after) == len(before) and all(r["pruned"] for r in after)    # nothing deleted
    with dep.service.db.read() as conn:
        assert conn.execute("SELECT 1 FROM meta WHERE key = 'audit_anchor'").fetchone() is None
    report = dep.service.verify_audit(head)
    assert not report["ok"] and report["expected_head"] == "match"

    # The CLI: prune exits 1; `audit head` exits 1 and prints nothing to record.
    assert cli_main(["--data", dep.data, "audit", "prune"]) == 1
    assert cli_main(["--data", dep.data, "audit", "head"]) == 1
    out = capsys.readouterr()
    assert out.out == "" and "does not verify" in out.err
    assert len(_ops(dep)) == len(before)


def test_compaction_deletes_only_what_its_retention_record_covers(dep, tmp_path):
    """RT-11: `audit prune` verifies the chain on a snapshot first; compaction then
    re-verifies every row it deletes, deletes only rows the retention record
    that triggered it covers, and binds the anchor to that record. Attacks made
    after the snapshot (inside that window) are refused or left in place."""
    days = {"routine": 1, "failure": 1, "security": 2}
    dep.service.settings.audit_retention_days = dict(days)
    _activity(dep)                                                    # T0: every row expires
    expired = len(_ops(dep))
    dep.clock.now += 3 * DAY
    dep.service.create_license("orion")                               # not expired
    recent = _ops(dep)[-1]["seq"]
    assert dep.service.verify_audit()["ok"]
    chain = dep.service.audit_chain
    cutoffs = {tier: dep.clock.now - n * DAY for tier, n in days.items()}

    def prune_after(*attack) -> tuple[int, int]:
        """`audit prune` with ``attack`` landing between its verify and its write."""
        _sql(dep, *attack)
        with dep.service.db.write() as conn:
            pruned = chain.prune(conn, cutoffs)
            request_id = str(uuid.uuid4())
            dep.service._audit(conn, RequestContext(request_id=request_id), "audit_prune",
                               "pass", detail=json.dumps({"cutoffs": cutoffs, "pruned": pruned}))
            prune_seq = conn.execute("SELECT seq FROM audit WHERE request_id = ?",
                                     (request_id,)).fetchone()[0]
            return chain.compact(conn, prune_seq), prune_seq

    # An expired row edited behind the server's back is not compacted away.
    with pytest.raises(AuditChainError, match="seq 3 does not verify"):
        prune_after(("UPDATE audit SET timestamp_ms = timestamp_ms - 1 WHERE seq = 3",))
    _sql(dep, ("UPDATE audit SET timestamp_ms = timestamp_ms + 1 WHERE seq = 3",))
    assert len(_ops(dep)) == recent and dep.service.verify_audit()["ok"]     # rolled back

    # An unexpired row flagged pruned is kept (and reported), and compaction stops there.
    removed, prune_seq = prune_after(("UPDATE audit SET pruned = 1, detail = NULL "
                                      "WHERE seq = ?", (recent,)))
    assert removed == expired
    with dep.service.db.read() as conn:
        anchor = json.loads(conn.execute(
            "SELECT value FROM meta WHERE key = 'audit_anchor'").fetchone()[0])
        assert conn.execute("SELECT pruned FROM audit WHERE seq = ?", (recent,)).fetchone()[0]
    assert anchor["seq"] == expired and anchor["prune_seq"] == prune_seq
    report = dep.service.verify_audit()
    assert report["errors"] == [f"seq {recent}: pruned without a covering retention record"]

    with dep.service.db.write() as conn:
        with pytest.raises(AuditChainError, match="not a retention record"):
            chain.compact(conn, recent)
    # The anchor is bound to its retention record: re-pointing it is reported.
    def repoint(conn):
        conn.execute("UPDATE meta SET value = ? WHERE key = 'audit_anchor'",
                     (json.dumps(dict(anchor, prune_seq=recent)),))
    report = _attacked_copy(dep, tmp_path, repoint)
    assert any("not bound to a retention record" in e for e in report["errors"])


# ---------------------------------------------------------------------------
# RT-12
# ---------------------------------------------------------------------------
def test_a_forged_anchor_past_the_recorded_head_fails_the_off_host_check(dep, tmp_path):
    """RT-12: with the database and the chain key, delete every row, anchor a few
    rows past the off-host head and plant a new history (and un-revoke)."""
    _build, lic, _key, _cred = _activity(dep)
    dep.service.set_license_status(lic, "revoked", reason="fraud")       # evidence to hide
    head = _recorded(dep.service.audit_head())
    assert head.tier == "security" and head.retained_until_ms is None     # kept forever
    chain = _stolen_chain(dep)
    now = dep.clock.now

    def replace_history(conn):
        conn.execute("DELETE FROM audit")
        _forge_anchor(chain, conn, head.seq + 3, os.urandom(32), now)
        chain.append(conn, _row(outcome="license_reactivate", ts=now))
        conn.execute("UPDATE licenses SET status = 'active' WHERE license_id = ?", (lic,))
        conn.execute("DELETE FROM crl WHERE license_id = ?", (lic,))

    # The forgery verifies on its own: the attacker holds the key ...
    assert _attacked_copy(dep, tmp_path, replace_history)["ok"]
    # ... but not against the head kept off the host.
    report = _attacked_copy(dep, tmp_path, replace_history, head)
    assert not report["ok"] and report["expected_head"] == "pruned"
    assert any("retention could never remove it" in e for e in report["errors"])


def test_an_anchor_at_the_recorded_head_needs_retention_to_have_expired_it(dep, tmp_path):
    """RT-12: an anchor exactly at the recorded head, with its genuine hash, used to
    report "match"; the head's removal must now be shown to be retention."""
    dep.service.settings.audit_retention_days = {"routine": 400, "failure": 400,
                                                 "security": 400}
    build_id, _lic, key, cred = _activity(dep)
    dep.client.grant(build_id, cred, vector(), key)                       # a routine row
    head = _recorded(dep.service.audit_head())
    assert head.tier == "routine"
    assert head.retained_until_ms == head.timestamp_ms + 400 * DAY
    chain = _stolen_chain(dep)

    def cut_at_head(conn):
        conn.execute("DELETE FROM audit")
        _forge_anchor(chain, conn, head.seq, head.hash, dep.clock.now)

    report = _attacked_copy(dep, tmp_path, cut_at_head, head)
    assert not report["ok"] and report["expected_head"] == "pruned"
    assert any("retention keeps it, or a row before it, until" in e for e in report["errors"])
    # A head recorded the old way (seq:hash) cannot show retention removed it either.
    report = _attacked_copy(dep, tmp_path, cut_at_head, (head.seq, head.hash))
    assert not report["ok"] and any("no timestamp" in e for e in report["errors"])


@pytest.mark.parametrize("days, pinned_by", [
    ({"routine": 30, "failure": 30, "security": 0}, "a revocation kept forever"),
    ({"routine": 30, "failure": 30, "security": 60}, "rows that expire after it"),
    ({"routine": 1, "failure": 1, "security": 1}, "a retention record"),
])
def test_a_head_that_earlier_rows_pin_cannot_be_passed_once_its_own_tier_expires(
        dep, tmp_path, days, pinned_by):
    """RT-12, aged head: compaction removes only a leading run of expired skeletons
    and never a chain record, so the rows before a head pin it in place. Only the
    head row's own tier used to count: once it had expired, an attacker holding
    the database and the chain key could anchor past the head, erase a
    revocation written before it and un-revoke, and `--expect-head` passed."""
    dep.service.settings.audit_retention_days = dict(days)
    build_id, _lic, key, cred = _activity(dep)
    victim = dep.license(label="victim")
    dep.service.set_license_status(victim, "revoked", reason="fraud")   # evidence to hide
    if pinned_by == "a retention record":
        dep.clock.now += 3 * DAY
        assert dep.service.prune_audit()["removed"]       # compacted up to its prune record
    dep.client.grant(build_id, cred, vector(), key)                       # the head: routine
    head = _recorded(dep.service.audit_head())
    assert head.tier == "routine"
    if pinned_by == "rows that expire after it":
        assert head.retained_until_ms == head.timestamp_ms + 60 * DAY
    else:
        assert head.retained_until_ms is None

    dep.clock.now += 31 * DAY                             # past the head's own tier retention
    assert dep.service.prune_audit()["removed"] == 0      # the honest prune cannot reach it
    honest = dep.service.verify_audit(head)
    assert honest["ok"] and honest["expected_head"] == "match", honest["errors"]
    chain = _stolen_chain(dep)
    now = dep.clock.now

    def replace_history(conn):
        conn.execute("DELETE FROM audit")
        _forge_anchor(chain, conn, head.seq + 3, os.urandom(32), now)
        chain.append(conn, _row(outcome="license_reactivate", ts=now))
        conn.execute("UPDATE licenses SET status = 'active' WHERE license_id = ?", (victim,))
        conn.execute("DELETE FROM crl WHERE license_id = ?", (victim,))

    report = _attacked_copy(dep, tmp_path, replace_history, head)
    assert not report["ok"] and report["expected_head"] == "pruned"
    reason = "retention keeps it, or a row before it, until" \
        if pinned_by == "rows that expire after it" else "retention could never remove it"
    assert any(reason in e for e in report["errors"]), report["errors"]

    if pinned_by == "rows that expire after it":
        # Once every row up to the head has expired, compaction reaches it for real.
        dep.clock.now += 30 * DAY
        assert dep.service.prune_audit()["removed"]
        report = dep.service.verify_audit(head)
        assert report["ok"] and report["expected_head"] == "pruned", report["errors"]


def test_under_the_default_retention_no_recorded_head_can_be_compacted_away(dep):
    """RT-12: the default keeps security rows forever, and every chain starts with
    them (the product and publisher), so an exported head is never retention's to
    remove and a compacted one always fails `--expect-head`."""
    build_id, _lic, key, cred = _activity(dep)
    dep.client.grant(build_id, cred, vector(), key)
    exported = dep.service.audit_head()
    assert exported["tier"] == "routine" and exported["retained_until_ms"] is None


def test_a_head_that_retention_expired_is_accepted_once_compacted(dep, capsys):
    """The legitimate case still passes: the head expired under retention, and a
    retention record in the chain covers it."""
    dep.service.settings.audit_retention_days = {"routine": 1, "failure": 1, "security": 2}
    _activity(dep)
    exported = dep.service.audit_head()                  # the refused grant: failure tier
    assert exported["tier"] == "failure"
    # Compaction reaches it only once the security rows before it have expired too.
    assert exported["retained_until_ms"] == exported["timestamp_ms"] + 2 * DAY
    head = _recorded(exported)
    dep.clock.now += 3 * DAY
    dep.service.prune_audit()
    report = dep.service.verify_audit(head)
    assert report["anchor_seq"] >= head.seq and report["expected_head"] == "pruned"
    assert report["ok"], report["errors"]
    # Seq and hash alone are not enough to accept a compacted head.
    assert not dep.service.verify_audit((head.seq, head.hash))["ok"]
    # The anchor never moves back: an anchor behind the recorded one is a rewrite.
    ahead = dataclasses.replace(head, anchor_seq=report["anchor_seq"] + 1)
    report = dep.service.verify_audit(ahead)
    assert any("behind seq" in e for e in report["errors"])

    # The CLI takes the JSON `audit head` prints, with its retention fields.
    assert cli_main(["--data", dep.data, "audit", "head"]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert {"seq", "hash", "timestamp_ms", "tier", "retained_until_ms", "anchor_seq"} <= \
        set(printed)
    assert cli_main(["--data", dep.data, "audit", "verify", "--expect-head",
                     json.dumps(printed)]) == 0


# ---------------------------------------------------------------------------
# RT-31
# ---------------------------------------------------------------------------
WIPE = (("DELETE FROM audit",), ("DELETE FROM meta WHERE key IN ('audit_head', 'audit_anchor')",))
PLANT = ("INSERT INTO audit(request_id, operation, outcome, detail, timestamp_ms) VALUES "
         "('planted', 'admin', 'license_reactivate', 'approved by J. Doe', 1)",)


def test_wipe_then_plant_is_never_chained_by_opening_or_verifying(dep, capsys):
    """RT-31: after deleting every row and marker, the next process that opened the
    deployment, `audit verify` included, chained planted rows under the real key."""
    _activity(dep)
    _sql(dep, *WIPE, PLANT)
    assert cli_main(["--data", dep.data, "audit", "verify"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert any("not part of the chain" in e for e in report["errors"])
    reopened = open_service(dep.data, clock_ms=dep.clock)
    assert not reopened.verify_audit()["ok"]
    with reopened.db.read() as conn:
        assert conn.execute("SELECT seq FROM audit WHERE request_id = 'planted'"
                            ).fetchone()[0] is None


def test_backfill_is_explicit_and_refused_for_a_log_that_was_chained(dep):
    _activity(dep)
    with pytest.raises(AuditChainError, match="already chained"):
        dep.service.backfill_audit()
    # Once the chain key has rotated, even a full wipe of rows and markers does
    # not make the log look never-chained, and verify reports the wipe.
    dep.service.rotate_audit_key()
    _sql(dep, *WIPE, PLANT)
    with pytest.raises(AuditChainError, match="rotated"):
        dep.service.backfill_audit()
    report = dep.service.verify_audit()
    assert not report["ok"] and any("never handed over" in e for e in report["errors"])


def test_verification_uses_a_read_only_connection(dep):
    with dep.service.db.read_only() as conn:
        assert conn.execute("SELECT COUNT(*) FROM audit").fetchone()[0] > 0
        with pytest.raises(sqlite3.OperationalError, match="readonly"):
            conn.execute("DELETE FROM audit")


# ---------------------------------------------------------------------------
# RT-28
# ---------------------------------------------------------------------------
def test_operator_changes_to_publishers_licenses_and_keys_are_audited(dep, tmp_path, capsys):
    lic = dep.license(max_devices=1)
    rogue = Ed25519PrivateKey.generate()
    pem = tmp_path / "rogue_pub.pem"
    pem.write_bytes(rogue.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))

    def one_row(outcome, *args):
        seen = {r["seq"] for r in _ops(dep)}
        assert cli_main(["--data", dep.data, *args]) == 0
        capsys.readouterr()
        rows = [r for r in _ops(dep) if r["seq"] not in seen]
        assert [(r["operation"], r["outcome"]) for r in rows] == [("admin", outcome)]
        return json.loads(rows[0]["detail"]) if rows[0]["detail"] else None

    assert one_row("product_add", "product", "add", "side-project")["name"] == "side-project"
    added = one_row("publisher_add", "publisher", "add", "--product", "orion",
                    "--public-key", str(pem), "--label", "x")
    assert added["public_key"] == raw_public(rogue).hex() and added["label"] == "x"
    update = one_row("license_update", "license", "update", lic, "--max-devices", "50",
                     "--expires", "2099-01-01")
    assert update["changes"]["max_devices"] == [1, 50]
    assert update["changes"]["expires_ms"][0] is None and update["license_version"] == 2
    update = one_row("license_update", "license", "update", lic, "--tier", "255",
                     "--capabilities", "0xffffffff")
    assert update["changes"] == {"tier": [1, 255], "capabilities": [None, 0xFFFFFFFF]}
    assert one_row("publisher_revoke", "publisher", "revoke", "1") == {"publisher_id": 1}
    assert one_row("signing_key_rotate", "keys", "rotate") == {"key_id": 2, "kms_ref": None}
    assert one_row("signing_key_retire", "keys", "retire", "1") == {"key_id": 1}
    assert one_row("metrics_token", "metrics-token") is None          # never the token
    assert open_service(dep.data, clock_ms=dep.clock).verify_audit()["ok"]


# ---------------------------------------------------------------------------
# RT-13 (the audit chain key)
# ---------------------------------------------------------------------------
def test_the_audit_chain_key_rotates_in_epochs(dep, tmp_path, capsys):
    build_id, _lic, key, cred = _activity(dep)
    stolen = _stolen_chain(dep)                          # any copy of ip_salt.key gives this
    with dep.service.db.read() as conn:
        old_head = conn.execute("SELECT value FROM meta WHERE key = 'audit_head'").fetchone()[0]

    assert cli_main(["--data", dep.data, "audit", "rotate-key"]) == 0
    assert json.loads(capsys.readouterr().out) == {"epoch": 1}
    assert os.path.exists(os.path.join(dep.data, "secrets", "audit-chain-1.key"))
    [handover] = _ops(dep, operation="audit_epoch")
    assert handover["epoch"] == 1 and json.loads(handover["detail"])["previous_epoch"] == 0
    # A server started before the rotation picks the new epoch's key up.
    dep.client.grant(build_id, cred, vector(), key)
    assert _ops(dep)[-1]["epoch"] == 1
    report = dep.service.verify_audit()
    assert report["ok"] and report["epoch"] == 1, report["errors"]
    assert dep.service.rotate_audit_key() == 2
    assert dep.service.verify_audit()["ok"]

    # The old key no longer extends the chain ...
    def append_with_old_key(conn):
        seq, prev, _epoch = stolen._tip(conn)
        stolen._insert(conn, _row(ts=dep.clock.now), seq + 1, prev, 0)
    errors = " | ".join(_attacked_copy(dep, tmp_path, append_with_old_key)["errors"])
    assert "but the chain is in epoch 2" in errors and "head marker was modified" in errors

    # ... nor replaces it (RT-12 with the old key, no off-host head needed) ...
    def replace_with_old_key(conn):
        conn.execute("DELETE FROM audit")
        _forge_anchor(stolen, conn, 40, os.urandom(32), dep.clock.now)
    report = _attacked_copy(dep, tmp_path, replace_with_old_key)
    assert not report["ok"] and any("never handed over" in e for e in report["errors"])

    # ... and cutting the tail back past a rotation is reported without one.
    def cut_before_rotation(conn):
        conn.execute("DELETE FROM audit WHERE seq >= ?", (handover["seq"],))
        conn.execute("UPDATE meta SET value = ? WHERE key = 'audit_head'", (old_head,))
    report = _attacked_copy(dep, tmp_path, cut_before_rotation)
    assert not report["ok"] and any("never handed over" in e for e in report["errors"])

    # A key file swapped for another key is not the one the hand-over names.
    with open(os.path.join(dep.data, "secrets", "audit-chain-1.key"), "r+b") as handle:
        handle.write(os.urandom(32))
    report = open_service(dep.data, clock_ms=dep.clock).verify_audit()
    assert any("not the one its hand-over names" in e for e in report["errors"])


def test_an_interrupted_key_rotation_is_reported_then_finished(dep):
    _activity(dep)
    with open(os.path.join(dep.data, "secrets", "ip_salt.key"), "rb") as handle:
        crashed = audit_keys.AuditKeys(os.path.join(dep.data, "secrets"), handle.read())
    written = crashed.create(1)                  # the key reached disk, the hand-over did not
    report = dep.service.verify_audit()
    assert not report["ok"] and any("interrupted" in e for e in report["errors"])
    with pytest.raises(AuditChainError):
        dep.service.prune_audit()
    assert dep.service.rotate_audit_key() == 1   # finishes with the key already on disk
    assert dep.service.audit_chain._keys.get(1) == written
    assert dep.service.verify_audit()["ok"]


def test_key_rotation_is_refused_on_a_chain_that_does_not_verify(dep):
    _activity(dep)
    _sql(dep, ("UPDATE audit SET detail = 'nothing to see' WHERE seq = 3",))
    with pytest.raises(AuditChainError, match="not rotated"):
        dep.service.rotate_audit_key()
    assert not os.path.exists(os.path.join(dep.data, "secrets", "audit-chain-1.key"))


def test_rotated_audit_keys_follow_kms_wrapped_secrets(tmp_path, monkeypatch, capsys):
    from tests.test_shard_kms import KmsDeployment, Provider
    provider = Provider("aws", monkeypatch)
    dep = KmsDeployment(tmp_path, provider.toml(wrap_key=provider.refs["wrap"],
                                                secrets="wrapped"))
    _activity(dep)
    assert dep.service.rotate_audit_key() == 1
    secrets_dir = os.path.join(dep.data, "secrets")
    wrapped = os.path.join(secrets_dir, "audit-chain-1.key.wrapped")
    assert os.path.exists(wrapped)
    assert not os.path.exists(os.path.join(secrets_dir, "audit-chain-1.key"))
    assert open_service(dep.data, clock_ms=dep.clock).verify_audit()["ok"]

    assert cli_main(["--data", dep.data, "keys", "rewrap", "--to", provider.refs["wrap2"]]) == 0
    assert "audit-chain-1.key: rewrapped" in capsys.readouterr().out
    with open(wrapped, "rb") as handle:
        assert kms.wrapped_key_ref(handle.read()) == provider.refs["wrap2"]
    assert open_service(dep.data, clock_ms=dep.clock).verify_audit()["ok"]
    # A plaintext copy beside it is a leftover that a strict start refuses.
    with open(os.path.join(secrets_dir, "audit-chain-1.key"), "wb") as handle:
        handle.write(os.urandom(32))
    with pytest.raises(PlaintextKeyError, match="audit-chain-1.key"):
        open_service(dep.data, clock_ms=dep.clock)
