"""Operator CLI: ``python -m shard_server --data DIR <command>``.

Administration is deliberately local (run on the server host, or with
``docker compose exec shard-server ...``) rather than an HTTP admin API, so the
only network surface is the client protocol.
"""
from __future__ import annotations

import argparse
import base64
import datetime
import json
import os
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import PROTOCOL_VERSION
from .audit_chain import AuditChainError, RecordedHead
from .keys import LocalKeyring


def _ms(date_text: str | None) -> int | None:
    if not date_text:
        return None
    moment = datetime.datetime.fromisoformat(date_text)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=datetime.timezone.utc)
    return int(moment.timestamp() * 1000)


def _device_key(text: str) -> bytes:
    text = text.strip()
    try:
        raw = bytes.fromhex(text)
    except ValueError:
        raw = base64.b64decode(text, validate=True)
    if len(raw) != 32:
        raise SystemExit("device key must be 32 bytes (hex or base64)")
    return raw


def _head(text: str) -> RecordedHead:
    """A head recorded by ``audit head``: its JSON, or ``SEQ:HASH`` (seq and hash
    only: enough to match, not to show that retention removed it later)."""
    extra = {}
    try:
        if text.lstrip().startswith("{"):
            value = json.loads(text)
            seq, digest = int(value["seq"]), bytes.fromhex(value["hash"])
            if value.get("timestamp_ms") is not None:
                until = value.get("retained_until_ms")
                extra = {"timestamp_ms": int(value["timestamp_ms"]), "tier": str(value["tier"]),
                         "retained_until_ms": None if until is None else int(until)}
            if value.get("anchor_seq") is not None:
                extra["anchor_seq"] = int(value["anchor_seq"])
        else:
            seq_text, hash_text = text.strip().split(":", 1)
            seq, digest = int(seq_text), bytes.fromhex(hash_text)
    except (ValueError, KeyError, TypeError, AttributeError):
        raise SystemExit("--expect-head takes the JSON `audit head` printed, or SEQ:HASH") \
            from None
    if seq < 0 or len(digest) != 32:
        raise SystemExit("--expect-head needs a non-negative seq and a 32-byte hex hash")
    return RecordedHead(seq, digest, **extra)


def _refused(exc: AuditChainError) -> int:
    print(json.dumps({"ok": False, "error": str(exc), "errors": exc.errors}, indent=2),
          file=sys.stderr)
    return 1


def _print(rows) -> None:
    for row in rows:
        print(json.dumps({k: (v.hex() if isinstance(v, bytes) else v) for k, v in dict(row).items()}))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="shard_server", description=__doc__.splitlines()[0])
    parser.add_argument("--data", default=os.environ.get("LETHE_SHARD_DATA", "shard-data"),
                        help="data directory (env LETHE_SHARD_DATA)")
    sub = parser.add_subparsers(dest="command", required=True)

    init = sub.add_parser("init", help="create a new deployment in the data directory")
    init.add_argument("--hostname", action="append", default=[],
                      help="also create a private CA + TLS certificate for this name (repeatable)")

    sub.add_parser("serve", help="run the built-in threaded HTTPS server")

    tls = sub.add_parser("tls", help="issue (or reissue) the server certificate from the private CA")
    tls.add_argument("--hostname", action="append", required=True)

    product = sub.add_parser("product", help="products (one per protected application)")
    product_sub = product.add_subparsers(dest="action", required=True)
    product_sub.add_parser("list")
    p_add = product_sub.add_parser("add")
    p_add.add_argument("name")

    pub = sub.add_parser("publisher", help="release keys allowed to publish builds")
    pub_sub = pub.add_subparsers(dest="action", required=True)
    pub_sub.add_parser("list")
    pub_add = pub_sub.add_parser("add")
    pub_add.add_argument("--product", required=True)
    pub_add.add_argument("--public-key", required=True,
                         help="PEM of the packer's Ed25519 release public key")
    pub_add.add_argument("--label", default="release key")
    pub_rev = pub_sub.add_parser("revoke")
    pub_rev.add_argument("publisher_id", type=int)

    lic = sub.add_parser("license", help="customer licenses")
    lic_sub = lic.add_subparsers(dest="action", required=True)
    l_create = lic_sub.add_parser("create")
    l_create.add_argument("--product", required=True)
    l_create.add_argument("--tier", type=int, default=1)
    l_create.add_argument("--max-devices", type=int, default=1)
    l_create.add_argument("--capabilities", type=lambda s: int(s, 0))
    l_create.add_argument("--validity-days", type=int,
                          help="time-shard length (default from settings)")
    l_create.add_argument("--expires", help="ISO date the license ends (default never)")
    l_create.add_argument("--label", default="")
    l_create.add_argument("--require-activation-code", action="store_true",
                          help="new devices must present a signed activation code")
    l_list = lic_sub.add_parser("list")
    l_list.add_argument("--product")
    l_show = lic_sub.add_parser("show")
    l_show.add_argument("license_id")
    l_update = lic_sub.add_parser("update")
    l_update.add_argument("license_id")
    l_update.add_argument("--tier", type=int)
    l_update.add_argument("--max-devices", type=int)
    l_update.add_argument("--capabilities", type=lambda s: int(s, 0))
    l_update.add_argument("--clear-capabilities", action="store_true")
    l_update.add_argument("--expires")
    l_update.add_argument("--downgrade", action="store_true",
                          help="soft-revoke current envelopes so the change lands within a week")
    for name in ("suspend", "reactivate"):
        action = lic_sub.add_parser(name)
        action.add_argument("license_id")
    l_revoke = lic_sub.add_parser("revoke")
    l_revoke.add_argument("license_id")
    l_revoke.add_argument("--soft", action="store_true",
                          help="let current envelopes run out a grace week (default: immediate)")
    l_revoke.add_argument("--reason", default="admin")

    dev = sub.add_parser("device", help="device bindings")
    dev_sub = dev.add_subparsers(dest="action", required=True)
    d_revoke = dev_sub.add_parser(
        "revoke", help="drop one device; its slot stays occupied until `device release`")
    d_revoke.add_argument("license_id")
    d_revoke.add_argument("device_key", help="device public key, hex or base64")
    d_release = dev_sub.add_parser(
        "release", help="give a revoked device's slot back to the license")
    d_release.add_argument("license_id")
    d_release.add_argument("device_key", help="device public key, hex or base64")

    mig = sub.add_parser("migration-token", help="one-time token to move a license to new hardware")
    mig.add_argument("license_id")
    mig.add_argument("--device", help="the device key to retire (default: all of the license's)")

    build = sub.add_parser("build", help="published builds")
    build_sub = build.add_subparsers(dest="action", required=True)
    b_list = build_sub.add_parser("list")
    b_list.add_argument("--product")
    b_rev = build_sub.add_parser("revoke")
    b_rev.add_argument("build_id")
    b_mode = build_sub.add_parser(
        "set-mode", help="record the mode of a build published before modes were signed")
    b_mode.add_argument("build_id")
    b_mode.add_argument("mode", choices=("static", "kr2"))
    b_mode.add_argument("--kr2-salt-domain", metavar="HEX",
                        help="kr2 only: kr2_salt_domain from the build's <exe>.vsg.json")
    b_mode.add_argument("--kr2-info-domain", metavar="HEX",
                        help="kr2 only: kr2_info_domain from the build's <exe>.vsg.json")

    keys = sub.add_parser("keys", help="signing keys, KMS/HSM wrapping")
    keys_sub = keys.add_subparsers(dest="action", required=True)
    keys_sub.add_parser("list")
    k_rotate = keys_sub.add_parser("rotate")
    k_rotate.add_argument("--kms-key", help="make this KMS/HSM Ed25519 key the active "
                                            "envelope key (required when [kms] envelope = kms)")
    k_rewrap = keys_sub.add_parser(
        "rewrap", help="wrap plaintext key material, or rewrap it under a new KMS key")
    k_rewrap.add_argument("--to", help="wrapping key to use (default: [kms] wrap_key)")
    k_rewrap.add_argument("--remove-plaintext", action="store_true",
                          help="delete plaintext key files once their wrapped copy reads back")
    k_rewrap.add_argument("--force", action="store_true",
                          help="re-encrypt blobs already under the target key too (after the "
                               "provider rotated its key material)")
    k_retire = keys_sub.add_parser("retire")
    k_retire.add_argument("key_id", type=int)
    keys_sub.add_parser(
        "rotate-data-key", help="new data key; every stored shard re-sealed under it "
                                "(one transaction)")
    k_create = keys_sub.add_parser(
        "create", help="make a missing release key, activation key or device CA, on purpose "
                       "(nothing else ever makes one after init)")
    k_create.add_argument("role", choices=["release", "activation", "device-ca"])
    keys_sub.add_parser(
        "protect", help="make the data directory, keys, secrets and database owner-only "
                        "(Windows: protected DACL; POSIX: 0700/0600)")
    k_release = keys_sub.add_parser(
        "export-release", help="release public key for the packer (--shard-release-pubkey)")
    k_release.add_argument("--out")
    k_export = keys_sub.add_parser("export-public", help="public keys for clients to pin")
    k_export.add_argument("--out", help="write a JSON key history file here")

    tel = sub.add_parser("telemetry", help="aggregate client telemetry")
    tel.add_argument("--license")
    tel.add_argument("--hours", type=int, default=24)

    audit = sub.add_parser("audit", help="recent audit rows; verify, prune or erase the log")
    audit.add_argument("--license")
    audit.add_argument("--limit", type=int, default=50)
    audit_sub = audit.add_subparsers(dest="action")
    a_verify = audit_sub.add_parser("verify", help="check the audit hash chain for tampering")
    a_verify.add_argument("--expect-head", metavar="HEAD",
                          help="a head recorded earlier with `audit head` and kept off the "
                               "host; catches a tail cut back to an older head, a wipe, or "
                               "a rewrite by whoever holds the chain key")
    audit_sub.add_parser("head", help="print the chain head to record off the host "
                                      "(exit 1, nothing printed, if the chain does not verify)")
    audit_sub.add_parser("prune", help="apply the audit_retention_days tiers "
                                       "(refused if the chain does not verify)")
    audit_sub.add_parser("backfill", help="chain audit rows written before schema v3 "
                                          "(once, after upgrading; refused on a chained log)")
    audit_sub.add_parser("rotate-key", help="start a new audit-chain key epoch "
                                            "(refused if the chain does not verify)")
    a_erase = audit_sub.add_parser(
        "erase", help="GDPR erasure: remove personal data tied to a license")
    a_erase.add_argument("license_id")
    a_erase.add_argument("--yes", action="store_true", help="confirm; erasure is irreversible")

    anomalies = sub.add_parser("anomalies", help="license sharing, HWID drift, failure bursts")
    an_sub = anomalies.add_subparsers(dest="action")
    an_list = an_sub.add_parser("list", help="recorded flags (default)")
    an_scan = an_sub.add_parser("scan", help="run the detectors over recent audit history")
    for item in (anomalies, an_list, an_scan):
        item.add_argument("--hours", type=int, default=24)
    for item in (anomalies, an_list):
        item.add_argument("--license")

    act = sub.add_parser("activation-code", help="signed activation codes for licenses")
    act_sub = act.add_subparsers(dest="action", required=True)
    act_mint = act_sub.add_parser("mint")
    act_mint.add_argument("license_id")
    act_mint.add_argument("--expires", help="ISO date/time the code stops working")
    act_mint.add_argument("--require", action="store_true",
                          help="also make codes mandatory for new devices of this license")
    act_rev = act_sub.add_parser("revoke")
    act_rev.add_argument("code", help="the code text or its numeric serial")
    act_req = act_sub.add_parser("require", help="make codes mandatory (or not) for a license")
    act_req.add_argument("license_id")
    act_req.add_argument("--off", action="store_true")
    act_sub.add_parser("list").add_argument("--license")

    sub.add_parser("metrics-token", help="create (or replace) the /metrics bearer token")

    args = parser.parse_args(argv)

    if args.command == "init":
        from .runtime import create_tls, initialize
        for path in initialize(args.data):
            print(f"created {path}")
        if args.hostname:
            paths = create_tls(args.data, args.hostname)
            _enable_tls(args.data, paths)
            print(f"TLS: pin {paths['ca']} in the packer (--shard-pin-pem) and in clients")
        print("next: shard_server product add <name>; publisher add; license create")
        return 0

    if args.command == "tls":
        from .runtime import create_tls
        paths = create_tls(args.data, args.hostname)
        _enable_tls(args.data, paths)
        print(json.dumps(paths, indent=2))
        return 0

    if args.command == "keys" and args.action == "rewrap":
        from .runtime import rewrap
        for line in rewrap(args.data, to_ref=args.to, remove_plaintext=args.remove_plaintext,
                           force=args.force):
            print(line)
        print("done; restart the server")
        return 0

    # These run before the deployment is opened: opening refuses exactly the
    # states they repair (a missing role key, an unfinished data-key rotation,
    # secrets open to every local user).
    if args.command == "keys" and args.action in ("rotate-data-key", "create", "protect"):
        from . import runtime
        if args.action == "rotate-data-key":
            lines = runtime.rotate_data_key(args.data)
        elif args.action == "create":
            lines = runtime.create_role_key(args.data, args.role)
        else:
            lines = runtime.protect(args.data)
        for line in lines:
            print(line)
        print("done; restart the server")
        return 0

    from .runtime import open_service
    # Key administration must work mid-migration (plaintext keys still on disk).
    service = open_service(args.data, strict=args.command != "keys")

    if args.command == "metrics-token":
        print(service.replace_metrics_token())
        print("set metrics_enabled = true; scrape with 'Authorization: Bearer <token>'",
              file=sys.stderr)
        return 0

    if args.command == "serve":
        from .app import ShardApp, serve
        settings = service.settings
        if settings.client_cert_mode != "off" and not settings.tls_cert:
            raise SystemExit("client_cert_mode needs tls_cert: mutual TLS only works when "
                             "this server terminates TLS itself")
        server = serve(ShardApp(service), settings.host, settings.port,
                       tls_cert=settings.tls_cert, tls_key=settings.tls_key,
                       device_ca=(settings.device_ca_path
                                  if settings.client_cert_mode != "off" else ""))
        scheme = "https" if settings.tls_cert else "http"
        print(f"Lethe shard server {PROTOCOL_VERSION} on {scheme}://{settings.host}:"
              f"{server.server_address[1]}", flush=True)
        if not settings.tls_cert:
            print("WARNING: no TLS configured; only run this behind a TLS-terminating proxy",
                  file=sys.stderr, flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        return 0

    db = service.db
    if args.command == "product":
        if args.action == "add":
            print(service.add_product(args.name))
        else:
            with db.read() as conn:
                _print(conn.execute("SELECT * FROM products ORDER BY created_ms"))
        return 0

    if args.command == "publisher":
        if args.action == "add":
            with open(args.public_key, "rb") as handle:
                key = serialization.load_pem_public_key(handle.read())
            if not isinstance(key, Ed25519PublicKey):
                raise SystemExit("publisher key must be an Ed25519 public key")
            raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            print(service.add_publisher(args.product, raw, args.label))
        elif args.action == "revoke":
            service.revoke_publisher(args.publisher_id)
        else:
            with db.read() as conn:
                _print(conn.execute("SELECT publisher_id, product_id, public_key, label, "
                                    "created_ms, revoked FROM publishers"))
        return 0

    if args.command == "license":
        if args.action == "create":
            print(service.create_license(
                args.product, tier=args.tier, max_devices=args.max_devices,
                capabilities=args.capabilities, validity_days=args.validity_days,
                expires_ms=_ms(args.expires), label=args.label,
                activation_required=args.require_activation_code))
        elif args.action == "list":
            query, params = "SELECT * FROM licenses", ()
            if args.product:
                query, params = query + " WHERE product_id = ?", (service.product_id(args.product),)
            with db.read() as conn:
                _print(conn.execute(query + " ORDER BY created_ms", params))
        elif args.action == "show":
            with db.read() as conn:
                _print(conn.execute("SELECT * FROM licenses WHERE license_id = ?",
                                    (args.license_id,)))
                _print(conn.execute(
                    "SELECT binding_id, device_pubkey, status, slot_held, current_counter, "
                    "last_score, created_ms, updated_ms FROM bindings WHERE license_id = ?",
                    (args.license_id,)))
                _print(conn.execute("SELECT * FROM crl WHERE license_id = ?", (args.license_id,)))
        elif args.action == "update":
            version = service.update_license(
                args.license_id, tier=args.tier, max_devices=args.max_devices,
                capabilities=args.capabilities, clear_capabilities=args.clear_capabilities,
                expires_ms=_ms(args.expires), downgrade=args.downgrade)
            print(f"license_version {version}")
        elif args.action == "suspend":
            service.set_license_status(args.license_id, "suspended")
        elif args.action == "reactivate":
            service.set_license_status(args.license_id, "active")
        elif args.action == "revoke":
            service.set_license_status(args.license_id, "revoked",
                                       tier="soft" if args.soft else "hard", reason=args.reason)
        return 0

    if args.command == "device":
        if args.action == "release":
            service.release_device_slot(args.license_id, _device_key(args.device_key))
            print("slot released: a new device can register with an activation code")
            return 0
        required = service.revoke_device(args.license_id, _device_key(args.device_key))
        print("revoked; its slot stays occupied until `device release`")
        if required:
            print("new devices of this license now need an activation code "
                  "(`activation-code mint`); each code enrols one device")
        return 0

    if args.command == "migration-token":
        print(service.create_migration_token(
            args.license_id, device_pubkey=_device_key(args.device) if args.device else None))
        return 0

    if args.command == "build":
        if args.action == "revoke":
            service.revoke_build(args.build_id)
        elif args.action == "set-mode":
            try:
                domains = {name: bytes.fromhex(value) for name, value in (
                    ("kr2_salt_domain", args.kr2_salt_domain),
                    ("kr2_info_domain", args.kr2_info_domain)) if value is not None}
                service.set_build_mode(args.build_id, args.mode, **domains)
            except (KeyError, ValueError) as exc:
                raise SystemExit(f"error: {exc}") from None
        else:
            query, params = ("SELECT build_id, product_id, publisher_id, mode, reason, "
                             "published_ms, expires_ms, revoked FROM builds"), ()
            if args.product:
                query, params = query + " WHERE product_id = ?", (service.product_id(args.product),)
            with db.read() as conn:
                _print(conn.execute(query + " ORDER BY published_ms", params))
        return 0

    if args.command == "keys":
        keyring = service.signer
        assert isinstance(keyring, LocalKeyring)
        if args.action == "rotate":
            print(f"active signing key is now {service.rotate_signing_key(kms_ref=args.kms_key)}")
            print("restart the server, and ship the new public key in the next client build")
        elif args.action == "retire":
            service.retire_signing_key(args.key_id)
            print("retired; restart the server. Envelopes signed by it no longer verify.")
        elif args.action == "export-release":
            pem = service.release_signer.public_pem()
            if args.out:
                with open(args.out, "wb") as handle:
                    handle.write(pem)
            print(pem.decode("ascii"), end="")
        elif args.action == "export-public":
            history = {
                "active": keyring.active_key_id,
                "keys": {str(key_id): key.public_bytes(
                    serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
                    for key_id, key in sorted(keyring.public_keys().items())},
            }
            text = json.dumps(history, indent=2)
            if args.out:
                with open(args.out, "w", encoding="utf-8") as handle:
                    handle.write(text + "\n")
            print(text)
        else:
            from .kms import KmsSettings
            from .runtime import plaintext_leftovers
            ks = KmsSettings.from_dict(service.settings.kms)
            print(json.dumps({
                **keyring.status(),
                "kms": {"backend": ks.backend, "secrets": ks.secrets, "envelope": ks.envelope,
                        "release": ks.release, "device_ca": ks.device_ca},
                "envelope_keys": keyring.describe(),
                "plaintext_leftovers": plaintext_leftovers(service.settings, ks, keyring),
            }, indent=2))
        return 0

    if args.command == "telemetry":
        import time
        since = int(time.time() * 1000) - args.hours * 3_600_000
        print(json.dumps(service.telemetry_summary(license_id=args.license, since_ms=since),
                         indent=2))
        return 0

    if args.command == "audit":
        if args.action == "verify":
            report = service.verify_audit(
                _head(args.expect_head) if args.expect_head else None)
            print(json.dumps(report, indent=2))
            return 0 if report["ok"] else 1
        if args.action == "head":
            try:
                print(json.dumps(service.audit_head()))
            except AuditChainError as exc:
                return _refused(exc)
            return 0
        if args.action == "prune":
            try:
                print(json.dumps(service.prune_audit(), indent=2))
            except AuditChainError as exc:
                return _refused(exc)
            return 0
        if args.action == "backfill":
            try:
                count = service.backfill_audit()
            except AuditChainError as exc:
                return _refused(exc)
            print(json.dumps({"backfilled": count}))
            return 0
        if args.action == "rotate-key":
            try:
                epoch = service.rotate_audit_key()
            except AuditChainError as exc:
                return _refused(exc)
            print(json.dumps({"epoch": epoch}))
            print(f"audit-chain key epoch {epoch} started; back up secrets/ now (older epochs' "
                  "keys stay there: rows written under them are verified with them)",
                  file=sys.stderr)
            return 0
        if args.action == "erase":
            if not args.yes:
                raise SystemExit("erasure is irreversible; repeat with --yes")
            print(json.dumps(service.erase_personal_data(args.license_id), indent=2))
            return 0
        query, params = ("SELECT seq, request_id, client_request_id, license_id, operation, "
                         "build_id, hwid_vector_hash, score, outcome, source_ip_hash, user_agent, "
                         "kms_signing_key_id, detail, timestamp_ms, erased, pruned FROM audit"), []
        if args.license:
            query += " WHERE license_id = ?"
            params.append(args.license)
        query += " ORDER BY seq DESC LIMIT ?"
        params.append(args.limit)
        with db.read() as conn:
            _print(conn.execute(query, params))
        return 0

    if args.command == "anomalies":
        import time
        since = int(time.time() * 1000) - args.hours * 3_600_000
        if args.action == "scan":
            for flag in service.anomalies.scan(since_ms=since):
                print(json.dumps(flag, sort_keys=True))
            return 0
        query, params = "SELECT * FROM anomalies WHERE detected_ms >= ?", [since]
        if args.license:
            query += " AND license_id = ?"
            params.append(args.license)
        with db.read() as conn:
            _print(conn.execute(query + " ORDER BY detected_ms", params))
        return 0

    if args.command == "activation-code":
        if args.action == "mint":
            print(service.mint_activation_code(args.license_id, expires_ms=_ms(args.expires),
                                               require=args.require))
        elif args.action == "revoke":
            service.revoke_activation_code(args.code)
        elif args.action == "require":
            service.set_activation_required(args.license_id, not args.off)
        else:
            query, params = "SELECT * FROM activation_codes", ()
            if args.license:
                query, params = query + " WHERE license_id = ?", (args.license,)
            with db.read() as conn:
                _print(conn.execute(query + " ORDER BY created_ms", params))
        return 0
    return 2


def _enable_tls(data_dir: str, paths: dict) -> None:
    """Point shard-server.toml at the generated certificate if it has no TLS yet."""
    from .config import CONFIG_NAME
    path = os.path.join(os.path.abspath(data_dir), CONFIG_NAME)
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    cert, key = "tls/server.pem", "tls/server.key"     # relative to the data directory
    text = text.replace('tls_cert = ""', f'tls_cert = "{cert}"', 1)
    text = text.replace('tls_key = ""', f'tls_key = "{key}"', 1)
    # This server terminates TLS itself, so devices can authenticate at the handshake.
    text = text.replace('client_cert_mode = "off"', 'client_cert_mode = "required"', 1)
    # A config written by hand before `init` (e.g. only a [kms] table) may not
    # name these at all; top-level keys must precede the first table.
    missing = [line for name, line in (
        ("tls_cert", f'tls_cert = "{cert}"'), ("tls_key", f'tls_key = "{key}"'),
        ("client_cert_mode", 'client_cert_mode = "required"'))
        if f"{name} =" not in text]
    if missing:
        text = "\n".join(missing) + "\n" + text
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)


if __name__ == "__main__":
    raise SystemExit(main())
