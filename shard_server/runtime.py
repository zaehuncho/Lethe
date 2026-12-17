"""Assemble a running service from a data directory, and initialize one."""
from __future__ import annotations

import datetime
import ipaddress
import os
import secrets

from cryptography import x509
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from . import audit_keys, config, fsperm, kms, metrics
from .activation import ActivationKey
from .db import Database
from .keys import (
    DeviceCA,
    LocalKeyring,
    ReleaseSigner,
    ShardVault,
    data_key_id,
    plaintext_role_leftover,
    rewrap_role,
)
from .service import ShardService

# (file under secrets/, environment override, wrap purpose)
SECRET_FILES = (("data.key", "LETHE_SHARD_DATA_KEY", "data-key"),
                ("ip_salt.key", "LETHE_SHARD_IP_SALT", "ip-salt"))
# meta row naming the data key the stored shards are sealed under (keys.data_key_id)
DATA_KEY_META = "data_key_id"
# roles `keys create` can make
CREATABLE_ROLES = ("release", "activation", "device-ca")


class PlaintextKeyError(RuntimeError):
    """[kms] protects a role, but its plaintext key material is still on disk."""


class ExposedSecretError(RuntimeError):
    """A key, secret or the database can be read or changed by every local user (Windows)."""


class DataKeyMismatchError(RuntimeError):
    """The data key in hand is not the one the database's shards are sealed under."""


class KeyMaterial:
    """Every key and secret of a deployment, opened per its ``[kms]`` settings."""

    def __init__(self, settings: config.Settings, *, clock_ms=None, strict: bool = True) -> None:
        self.settings = settings
        self.kms_settings = kms.KmsSettings.from_dict(settings.kms)
        ks = self.kms_settings
        self.backend = kms.open_backend(ks)
        kwargs = {"clock_ms": clock_ms} if clock_ms else {}
        self.keyring = LocalKeyring(settings.keys_dir, backend=self.backend, mode=ks.envelope,
                                    wrap_ref=ks.wrap_key, **kwargs)
        leftovers = self.plaintext_leftovers()
        if strict and leftovers:
            raise PlaintextKeyError(
                "[kms] protects these keys, but plaintext copies are still on disk: "
                + ", ".join(leftovers) + ". Run `python -m shard_server keys rewrap`, back up, "
                "then `keys rewrap --remove-plaintext` (see shard_server/README.md, KMS).")
        self._strict = strict
        self.data_key = self._secret(*SECRET_FILES[0])
        self.ip_salt = self._secret(*SECRET_FILES[1])
        # Audit-chain keys follow [kms] secrets too (epoch 0 derives from ip_salt).
        self.audit_keys = audit_keys.AuditKeys(
            settings.secrets_dir, self.ip_salt, mode=ks.secrets, backend=self.backend,
            wrap_ref=ks.wrap_key, allow_plaintext=not strict)
        self.device_ca = DeviceCA.open_or_create(
            settings.keys_dir, settings.tls_dir, mode=ks.device_ca, backend=self.backend,
            wrap_ref=ks.wrap_key, key_ref=ks.device_ca_key, allow_plaintext=not strict)
        self.release_signer = ReleaseSigner.open_or_create(
            settings.keys_dir, mode=ks.release, backend=self.backend, wrap_ref=ks.wrap_key,
            key_ref=ks.release_key, allow_plaintext=not strict)
        # The activation-code key follows [kms] secrets: wrapped with them.
        self.activation_key = ActivationKey.open_or_create(
            settings.keys_dir, mode=ks.secrets, backend=self.backend,
            wrap_ref=ks.wrap_key, allow_plaintext=not strict)

    def _secret(self, name: str, env: str, purpose: str) -> bytes:
        if self.kms_settings.secrets == "local":
            return self.settings.secret(name, env)
        wrapped_path = os.path.join(self.settings.secrets_dir, name + ".wrapped")
        if not self._strict and not os.path.exists(wrapped_path):
            return self.settings.secret(name, env)          # mid-migration (CLI only)
        if os.environ.get(env):
            raise ValueError(f"{env} is set, but [kms] secrets = \"wrapped\" reads "
                             f"secrets/{name}.wrapped; unset it")
        raw = kms.read_wrapped(wrapped_path, self.backend, purpose)
        if len(raw) != 32:
            raise ValueError(f"secret {name} must be 32 bytes")
        return raw

    def plaintext_leftovers(self) -> list[str]:
        return plaintext_leftovers(self.settings, self.kms_settings, self.keyring)


def plaintext_leftovers(settings: config.Settings, ks: kms.KmsSettings,
                        keyring: LocalKeyring) -> list[str]:
    """Plaintext key files on disk for roles that [kms] says must not have any."""
    found = []
    if ks.secrets == "wrapped":
        found += [path for name, _env, _p in SECRET_FILES
                  if os.path.exists(path := os.path.join(settings.secrets_dir, name))]
        found += audit_keys.plaintext_files(settings.secrets_dir)
    if ks.envelope != "local":
        found += [os.path.join(keyring.directory, f"signing-{key_id}.pem")
                  for key_id in keyring.plaintext_entries()]
    found += [path for path in keyring.leftover_files() if path not in found]
    for name, mode in ((ReleaseSigner.KEY_NAME, ks.release),
                       (DeviceCA.KEY_NAME, ks.device_ca),
                       (DeviceCA.P256_KEY_NAME, ks.device_ca),
                       (ActivationKey.KEY_NAME, ks.secrets)):
        path = plaintext_role_leftover(settings.keys_dir, name, mode)
        if path:
            found.append(path)
    return found


def open_service(data_dir: str, *, clock_ms=None, strict: bool = True) -> ShardService:
    """Open a deployment. ``strict`` refuses to start while [kms]-protected keys
    still have plaintext copies on disk, or (Windows) while a secret is open to
    every local user (the operator CLI's ``keys`` commands pass
    ``strict=False`` so that the migration itself can run).

    A missing role key is never made here (``MissingKeyError``), and a data
    key other than the one the stored shards are sealed under is refused
    (``DataKeyMismatchError``).
    """
    settings = config.load(data_dir)
    if strict:
        check_secret_exposure(settings)
    db = Database(settings.db_path)
    db.initialize()
    kwargs = {"clock_ms": clock_ms} if clock_ms else {}
    keys = KeyMaterial(settings, clock_ms=clock_ms, strict=strict)
    vault = ShardVault(keys.data_key, guard=lambda key_id: _check_data_key(db, key_id,
                                                                            running=True))
    _check_data_key(db, vault.key_id, running=False)
    return ShardService(settings, db, keys.keyring, vault,
                        ip_salt=keys.ip_salt, device_ca=keys.device_ca,
                        release_signer=keys.release_signer,
                        activation_key=keys.activation_key,
                        metrics_token=metrics.load_token(settings.secrets_dir),
                        audit_keys=keys.audit_keys, **kwargs)


def secret_paths(settings: config.Settings) -> list[str]:
    """Every file that holds key material, or the database (which holds sealed
    shards and license IDs): what must be owner-only."""
    paths = []
    for directory in (settings.keys_dir, settings.secrets_dir):
        if os.path.isdir(directory):
            paths += [path for name in sorted(os.listdir(directory))
                      if os.path.isfile(path := os.path.join(directory, name))]
    root = os.path.normcase(os.path.abspath(settings.data_dir))
    for path in (os.path.join(settings.tls_dir, "ca.key"),
                 os.path.join(settings.tls_dir, "server.key"), settings.tls_key,
                 settings.db_path, settings.db_path + "-wal", settings.db_path + "-shm"):
        if not path or not os.path.isfile(path) or path in paths:
            continue
        try:
            inside = os.path.commonpath([root, os.path.normcase(os.path.abspath(path))]) == root
        except ValueError:                  # another drive
            inside = False
        if inside:                          # a tls_key kept elsewhere is the operator's
            paths.append(path)
    return paths


def check_secret_exposure(settings: config.Settings) -> None:
    """Refuse to start while a secret is readable or writable by a broad principal.

    Windows only (see ``fsperm.exposure``): a data directory made by hand, or
    by a version before owner-only files, passes its folder's ACL down to
    every key.
    """
    exposed = []
    for path in secret_paths(settings):
        found = fsperm.exposure(path)
        if found:
            exposed.append(f"{os.path.relpath(path, settings.data_dir)}: {', '.join(found)}")
    if exposed:
        raise ExposedSecretError(
            "these keys and secrets are open to every local user: " + "; ".join(exposed)
            + ". Run `python -m shard_server --data <dir> keys protect` (owner, SYSTEM and "
            "Administrators only, nothing inherited), then rotate whatever may have been "
            "copied (`keys rotate-data-key`, `keys rotate`).")


def protect(data_dir: str) -> list[str]:
    """``keys protect``: make the data directory, keys/, secrets/, tls/ and every
    secret owner-only (Windows: a protected DACL for this account, SYSTEM and
    Administrators; POSIX: 0700 directories and 0600 files)."""
    settings = config.load(data_dir)
    fsperm.make_private_dir(settings.data_dir)
    done = [f"protected {settings.data_dir}"]
    for directory in (settings.keys_dir, settings.secrets_dir, settings.tls_dir):
        if os.path.isdir(directory):
            fsperm.make_private_dir(directory)
            done.append(f"protected {directory}")
    for path in secret_paths(settings):
        fsperm.make_private_file(path)
        done.append(f"protected {path}")
    return done


def create_metrics_token(data_dir: str) -> str:
    """Write a new bearer token for ``/metrics`` to ``secrets/metrics.token``."""
    settings = config.Settings(data_dir=os.path.abspath(data_dir))
    fsperm.make_private_dir(settings.secrets_dir)
    path = os.path.join(settings.secrets_dir, metrics.TOKEN_NAME)
    if os.path.exists(path):
        os.remove(path)
    token = secrets.token_urlsafe(32)
    _write_secret(path, token.encode("ascii"))
    return token


def initialize(data_dir: str, *, clock_ms=None) -> list[str]:
    """Create a fresh deployment. Refuses to touch an existing one.

    A ``shard-server.toml`` written beforehand is honoured, so a deployment can
    start life with its keys in a KMS/HSM (``[kms]``) and never have them on disk.
    """
    data_dir = os.path.abspath(data_dir)
    if os.path.exists(os.path.join(data_dir, "shard.db")) or \
            os.path.exists(os.path.join(data_dir, "keys")):
        raise FileExistsError(f"{data_dir} already holds a shard server deployment")
    # Owner-only from the start: 0700, or on Windows a protected DACL (this
    # account, SYSTEM, Administrators) that everything made below inherits.
    fsperm.make_private_dir(data_dir)
    settings = config.load(data_dir)
    ks = kms.KmsSettings.from_dict(settings.kms)
    backend = kms.open_backend(ks)
    created: list[str] = []
    device_ca_cert = os.path.join(settings.tls_dir, DeviceCA.CERT_NAME)
    had_device_ca_cert = os.path.exists(device_ca_cert)
    try:
        return _initialize(settings, data_dir, ks, backend, created, clock_ms)
    except BaseException:
        # A KMS/HSM refusal (wrong key type, no CKM_EDDSA, missing permission)
        # must not leave a half-made deployment that `init` then refuses to
        # touch: remove what this run created (the config file is kept).
        import shutil
        for path in created:
            if path.startswith(settings.secrets_dir) and os.path.isfile(path):
                os.remove(path)
        shutil.rmtree(settings.keys_dir, ignore_errors=True)
        if not had_device_ca_cert and os.path.exists(device_ca_cert):
            os.remove(device_ca_cert)
        raise


def _initialize(settings, data_dir: str, ks, backend, created: list[str], clock_ms) -> list[str]:
    fsperm.make_private_dir(settings.secrets_dir)
    values = {}
    for name, env, purpose in SECRET_FILES:
        path = os.path.join(settings.secrets_dir, name)
        # Always fresh: under [kms] a data key is generated and only ever
        # stored wrapped, never taken from an earlier deployment.
        values[name] = secrets.token_bytes(32)
        if ks.secrets == "wrapped":
            if os.environ.get(env):
                raise ValueError(f"{env} is set, but [kms] secrets = \"wrapped\"; unset it")
            kms.write_wrapped(path + ".wrapped", kms.wrap(
                backend, ks.wrap_key, purpose, values[name]))
            created.append(path + ".wrapped")
            continue
        if os.environ.get(env):
            values[name] = settings.secret(name, env)
            continue
        _write_secret(path, values[name])
        created.append(path)
    config_path = os.path.join(data_dir, config.CONFIG_NAME)
    if not os.path.exists(config_path):
        with open(config_path, "w", encoding="utf-8") as handle:
            handle.write(config.DEFAULT_TOML)
        created.append(config_path)
    kwargs = {"clock_ms": clock_ms} if clock_ms else {}
    LocalKeyring.create(settings.keys_dir, backend=backend, mode=ks.envelope,
                        wrap_ref=ks.wrap_key, kms_ref=ks.envelope_key, **kwargs)
    created.append(settings.keys_dir)
    created.append(DeviceCA.open_or_create(
        settings.keys_dir, settings.tls_dir, mode=ks.device_ca, backend=backend,
        wrap_ref=ks.wrap_key, key_ref=ks.device_ca_key, create=True).cert_path)
    ReleaseSigner.open_or_create(settings.keys_dir, mode=ks.release, backend=backend,
                                 wrap_ref=ks.wrap_key, key_ref=ks.release_key, create=True)
    if ks.release != "kms":
        created.append(os.path.join(settings.keys_dir, ReleaseSigner.KEY_NAME
                                    + (".wrapped" if ks.release == "wrapped" else "")))
    ActivationKey.open_or_create(settings.keys_dir, mode=ks.secrets, backend=backend,
                                 wrap_ref=ks.wrap_key, create=True)
    created.append(os.path.join(settings.keys_dir, ActivationKey.KEY_NAME
                                + (".wrapped" if ks.secrets == "wrapped" else "")))
    db = Database(settings.db_path)
    db.initialize()
    with db.write() as conn:
        _record_data_key(conn, values["data.key"])
    created.append(settings.db_path)
    return created


# =============================================================================
# The data key: which key the stored shards are sealed under, and rotation
# =============================================================================
def _record_data_key(conn, data_key: bytes) -> None:
    conn.execute("INSERT INTO meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE "
                 "SET value = excluded.value", (DATA_KEY_META, data_key_id(data_key)))


def _recorded_data_key_id(db: Database) -> str | None:
    with db.read() as conn:
        row = conn.execute("SELECT value FROM meta WHERE key = ?", (DATA_KEY_META,)).fetchone()
    return row["value"] if row else None


def _check_data_key(db: Database, key_id: str, *, running: bool) -> None:
    """Refuse a data key other than the one the database records.

    A deployment from before the record has none, and is not checked until its
    first ``keys rotate-data-key``. ``running``: called before a seal, inside
    the store transaction (its write lock orders it after any rotation).
    """
    recorded = _recorded_data_key_id(db)
    if recorded is None or recorded == key_id:
        return
    if running:
        raise DataKeyMismatchError(
            "the data key was rotated after this server started; restart it to load the "
            "new key (nothing was stored)")
    raise DataKeyMismatchError(
        f"the data key in secrets/ (id {key_id}) is not the one the stored shards are sealed "
        f"under (id {recorded}). If `keys rotate-data-key` or `keys rewrap` stopped part-way, "
        "run it again to finish; otherwise restore secrets/ from the same backup as shard.db.")


def _existing_db(settings: config.Settings) -> Database:
    if not os.path.exists(settings.db_path):
        raise FileNotFoundError(f"no database at {settings.db_path}; run init first")
    db = Database(settings.db_path)
    db.initialize()
    return db


def _reseal_shards(db: Database, old_key: bytes, new_key: bytes) -> int:
    """Re-seal every stored shard under ``new_key`` and record it, in one transaction."""
    old, new = ShardVault(old_key), ShardVault(new_key)
    with db.write() as conn:
        row = conn.execute("SELECT value FROM meta WHERE key = ?", (DATA_KEY_META,)).fetchone()
        if row is not None and row["value"] != old.key_id:
            raise DataKeyMismatchError("the stored shards are not sealed under the current data "
                                       "key; nothing was changed")
        builds = conn.execute("SELECT build_id, shard_sealed FROM builds").fetchall()
        for build in builds:
            try:
                shard = old.open(build["build_id"], build["shard_sealed"])
            except (InvalidTag, ValueError):
                raise DataKeyMismatchError(
                    f"build {build['build_id']} does not open under the current data key; "
                    "nothing was changed") from None
            conn.execute("UPDATE builds SET shard_sealed = ? WHERE build_id = ?",
                         (new.seal(build["build_id"], shard), build["build_id"]))
        _record_data_key(conn, new_key)
    return len(builds)


def _data_key_targets(settings: config.Settings) -> tuple[str, str]:
    path = os.path.join(settings.secrets_dir, SECRET_FILES[0][0])
    return path, path + ".wrapped"


def _finish_data_key_rotation(settings: config.Settings, backend, db: Database) -> list[str]:
    """Complete or discard a rotation that stopped between its commit and the key swap.

    A rotation writes the new key to ``<target>.next``, re-seals the shards
    and records the new key in one transaction, then renames ``.next`` over
    the target. If the database names the staged key, the commit happened:
    install it. Otherwise nothing was changed: drop it.
    """
    done = []
    for target in _data_key_targets(settings):
        staged = target + ".next"
        if not os.path.exists(staged):
            continue
        if target.endswith(".wrapped"):
            if backend is None:
                raise kms.KmsError(f"{staged} is wrapped, but no [kms] backend is configured")
            key = kms.read_wrapped(staged, backend, SECRET_FILES[0][2])
        else:
            with open(staged, "rb") as handle:
                key = handle.read()
        if len(key) == 32 and _recorded_data_key_id(db) == data_key_id(key):
            os.replace(staged, target)
            done.append(f"finished an interrupted data-key rotation: {target} installed")
        else:
            os.remove(staged)
            done.append(f"discarded {staged}: a data-key rotation that never changed the "
                        "database")
    return done


def _rotate_data_key(settings: config.Settings, db: Database, old_key: bytes, target: str, *,
                     backend, wrap_ref: str) -> int:
    """New data key at ``target`` (plaintext, or ``*.wrapped`` under ``wrap_ref``)."""
    new_key = ShardVault.generate_key()
    staged = target + ".next"
    if os.path.exists(staged):
        os.remove(staged)
    if target.endswith(".wrapped"):
        kms.write_wrapped(staged, kms.wrap(backend, wrap_ref, SECRET_FILES[0][2], new_key))
    else:
        _write_secret(staged, new_key)
    try:
        count = _reseal_shards(db, old_key, new_key)
    except BaseException:
        try:                     # committed after all (interrupted late)? then install
            _finish_data_key_rotation(settings, backend, db)
        except Exception:        # noqa: BLE001 - the next run finishes it
            pass
        raise
    os.replace(staged, target)
    return count


def rotate_data_key(data_dir: str) -> list[str]:
    """``keys rotate-data-key``: a new data key, every stored shard re-sealed under it.

    The shards are re-sealed and the new key recorded in one database
    transaction; the key file is swapped after it commits. A run cut short is
    finished (or, if it never committed, discarded) by running it again.
    Works for ``[kms] secrets = "local"`` (``secrets/data.key``) and
    ``"wrapped"`` (``secrets/data.key.wrapped``, under ``wrap_key``), whatever
    mode the signing roles use. Restart the server afterwards.
    """
    settings = config.load(data_dir)
    ks = kms.KmsSettings.from_dict(settings.kms)
    backend = kms.open_backend(ks)
    db = _existing_db(settings)
    done = _finish_data_key_rotation(settings, backend, db)
    if any(line.startswith("finished") for line in done):
        return done
    name, env, purpose = SECRET_FILES[0]
    plain_path, wrapped_path = _data_key_targets(settings)
    if ks.secrets == "wrapped":
        if not os.path.exists(wrapped_path):
            raise FileNotFoundError(f"{wrapped_path} does not exist yet: run `keys rewrap`, "
                                    "which wraps a fresh data key")
        if os.environ.get(env):
            raise ValueError(f"{env} is set, but [kms] secrets = \"wrapped\"; unset it")
        old_key, target = kms.read_wrapped(wrapped_path, backend, purpose), wrapped_path
    else:
        if os.environ.get(env):
            raise ValueError(
                f"{env} is set: the data key lives in your secret manager, and this command "
                f"can only replace {plain_path}. Move it to a file (unset {env} and write the "
                "32 bytes to secrets/data.key) or wrap it ([kms] secrets = \"wrapped\", then "
                "`keys rewrap`, which also makes a fresh key), then rotate.")
        old_key, target = settings.secret(name, env), plain_path
    count = _rotate_data_key(settings, db, old_key, target, backend=backend,
                             wrap_ref=ks.wrap_key)
    done.append(f"{name}: new data key; {count} stored shard(s) re-sealed under it. The old "
                "key opens nothing in shard.db any more, but backups taken before now still "
                "open the shards they hold: take a new backup, then destroy the old ones")
    return done


def rewrap(data_dir: str, *, to_ref: str | None = None, remove_plaintext: bool = False,
           force: bool = False) -> list[str]:
    """``keys rewrap``: bring every [kms]-protected key into its configured form.

    * wrapped blobs are re-encrypted under ``to_ref`` (default: ``[kms] wrap_key``),
      e.g. after creating a new wrapping key; ``force`` re-encrypts blobs that
      are already under it, to move them onto the newest key version/material
      after the provider rotated it;
    * plaintext key material for a role [kms] protects is wrapped (secrets,
      ``wrapped`` roles) or reduced to its public half (old envelope keys under
      ``envelope = "kms"``). The data key is the exception: a plaintext
      ``data.key`` (or ``LETHE_SHARD_DATA_KEY``) is *replaced* by a fresh,
      wrapped key and every stored shard is re-sealed under it, so no copy of
      the old key (a backup, a snapshot) opens what the server stores from
      now on;
    * with ``remove_plaintext``, the plaintext files are then deleted, each
      only after its wrapped copy has been read back through the KMS (or, for
      ``data.key``, after the database records the wrapped key as the one its
      shards are sealed under).

    Every step is atomic per file (the data key: one database transaction)
    and the command is idempotent, so a run cut short can simply be repeated.
    """
    settings = config.load(data_dir)
    ks = kms.KmsSettings.from_dict(settings.kms)
    backend = kms.open_backend(ks)
    if backend is None:
        raise ValueError("keys rewrap needs a KMS backend ([kms] backend = aws, gcp or pkcs11)")
    target = to_ref or ks.wrap_key or None
    done = []
    if ks.secrets == "wrapped":
        db = _existing_db(settings) if os.path.exists(settings.db_path) else None
        if db is not None:
            done += _finish_data_key_rotation(settings, backend, db)
        for name, env, purpose in SECRET_FILES:
            path = os.path.join(settings.secrets_dir, name)
            wrapped_path = path + ".wrapped"
            if os.path.exists(wrapped_path):
                with open(wrapped_path, "rb") as handle:
                    blob = handle.read()
                if force or kms.wrapped_key_ref(blob) != target:
                    secret = kms.unwrap(backend, blob, purpose)
                    kms.write_wrapped(wrapped_path, kms.wrap(backend, target, purpose, secret))
                    done.append(f"{name}: rewrapped under {target}")
            else:
                if os.path.exists(path):
                    with open(path, "rb") as handle:
                        secret = handle.read()
                elif os.environ.get(env):
                    secret = bytes.fromhex(os.environ[env].strip())
                    done.append(f"{name}: wrapped from {env}; unset {env} before starting")
                else:
                    raise FileNotFoundError(f"no {name} to wrap (neither file nor {env})")
                if len(secret) != 32:
                    raise ValueError(f"secret {name} must be 32 bytes")
                if name == SECRET_FILES[0][0] and db is not None:
                    count = _rotate_data_key(settings, db, secret, wrapped_path,
                                             backend=backend, wrap_ref=target)
                    done.append(f"{name}: plaintext -> wrapped as a NEW data key; {count} stored "
                                "shard(s) re-sealed under it, so the old data.key, and every "
                                "backup holding it, no longer opens them")
                else:
                    kms.write_wrapped(wrapped_path, kms.wrap(backend, target, purpose, secret))
                    done.append(f"{name}: plaintext -> wrapped")
            if remove_plaintext and os.path.exists(path):
                with open(path, "rb") as handle:
                    plain = handle.read()
                wrapped_secret = kms.read_wrapped(wrapped_path, backend, purpose)
                # A data.key the database no longer uses is the old key a
                # migration replaced: nothing stored opens with it any more.
                superseded = (name == SECRET_FILES[0][0] and db is not None
                              and len(plain) == 32 and plain != wrapped_secret
                              and _recorded_data_key_id(db) == data_key_id(wrapped_secret))
                if wrapped_secret != plain and not superseded:
                    raise kms.KmsError(f"{wrapped_path} does not match {path}; not removed")
                os.remove(path)
                done.append(f"removed {path}" + (" (the replaced data key)" if superseded
                                                 else ""))
        done += audit_keys.rewrap(settings.secrets_dir, backend, target,
                                  remove_plaintext=remove_plaintext, force=force)
    keyring = LocalKeyring(settings.keys_dir, backend=backend, mode=ks.envelope,
                           wrap_ref=target or "")
    done += keyring.rewrap(target, remove_plaintext=remove_plaintext, force=force)
    for name, mode, purpose in ((ReleaseSigner.KEY_NAME, ks.release, ReleaseSigner.PURPOSE),
                                (DeviceCA.KEY_NAME, ks.device_ca, DeviceCA.PURPOSE),
                                (DeviceCA.P256_KEY_NAME,
                                 DeviceCA.p256_mode(ks.device_ca, target or "") or "kms",
                                 DeviceCA.P256_PURPOSE),
                                (ActivationKey.KEY_NAME, ks.secrets, ActivationKey.PURPOSE)):
        done += rewrap_role(settings.keys_dir, name, mode=mode, backend=backend,
                            target_ref=target, purpose=purpose,
                            remove_plaintext=remove_plaintext, force=force)
    if to_ref and to_ref != ks.wrap_key:
        done.append(f"now set [kms] wrap_key = \"{to_ref}\" in {config.CONFIG_NAME} so new "
                    "keys are wrapped under it too")
    return done


def create_tls(data_dir: str, hostnames: list[str], *, ca_years: int = 10,
               leaf_days: int = 397) -> dict:
    """Create (or reuse) a private CA and issue a server certificate from it.

    The private CA certificate is what the packer and the broker pin
    (``--shard-pin-pem``). Leaf certificates can then be reissued or rotated
    freely without rebuilding any client, as long as the CA key is kept.
    """
    tls_dir = os.path.join(os.path.abspath(data_dir), "tls")
    fsperm.make_private_dir(tls_dir)
    ca_cert_path = os.path.join(tls_dir, "ca.pem")
    ca_key_path = os.path.join(tls_dir, "ca.key")
    now = datetime.datetime.now(datetime.timezone.utc)
    if os.path.exists(ca_cert_path):
        with open(ca_cert_path, "rb") as handle:
            ca_cert = x509.load_pem_x509_certificate(handle.read())
        with open(ca_key_path, "rb") as handle:
            ca_key = serialization.load_pem_private_key(handle.read(), password=None)
    else:
        ca_key = ec.generate_private_key(ec.SECP384R1())
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Lethe shard server CA")])
        ca_cert = (
            x509.CertificateBuilder()
            .subject_name(ca_name).issuer_name(ca_name)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=365 * ca_years))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(
                digital_signature=False, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
                           critical=False)
            .sign(ca_key, hashes.SHA384())
        )
        _write_secret(ca_key_path, ca_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
        with open(ca_cert_path, "wb") as handle:
            handle.write(ca_cert.public_bytes(serialization.Encoding.PEM))

    names: list[x509.GeneralName] = []
    for host in hostnames:
        try:
            names.append(x509.IPAddress(ipaddress.ip_address(host)))
        except ValueError:
            names.append(x509.DNSName(host))
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostnames[0])]))
        .issuer_name(ca_cert.subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=leaf_days))
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                       critical=False)
        .sign(ca_key, hashes.SHA384())
    )
    cert_path = os.path.join(tls_dir, "server.pem")
    key_path = os.path.join(tls_dir, "server.key")
    with open(cert_path, "wb") as handle:
        handle.write(leaf.public_bytes(serialization.Encoding.PEM)
                     + ca_cert.public_bytes(serialization.Encoding.PEM))
    if os.path.exists(key_path):
        os.remove(key_path)
    _write_secret(key_path, leaf_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    return {"ca": ca_cert_path, "cert": cert_path, "key": key_path}


def create_role_key(data_dir: str, role: str) -> list[str]:
    """``keys create ROLE``: make a role key that is missing, on purpose.

    The only way, besides ``init``, that a release key, activation key or
    device CA comes into being: opening a deployment never makes one (a new
    key would silently break everything that trusts the old). Refuses when
    the key is there, so it cannot replace a working key by accident.
    """
    if role not in CREATABLE_ROLES:
        raise ValueError(f"keys create takes one of {', '.join(CREATABLE_ROLES)}")
    settings = config.load(data_dir)
    ks = kms.KmsSettings.from_dict(settings.kms)
    backend = kms.open_backend(ks)
    keys_dir = settings.keys_dir

    def present(name: str) -> bool:
        path = os.path.join(keys_dir, name)
        return os.path.exists(path) or os.path.exists(path + ".wrapped")

    if role == "release":
        if ks.release == "kms":
            raise ValueError('[kms] release = "kms": the release key is release_key in the '
                             "KMS/HSM; point release_key at a new key instead")
        if present(ReleaseSigner.KEY_NAME):
            raise FileExistsError("the release key exists; nothing was created")
        signer = ReleaseSigner.open_or_create(keys_dir, mode=ks.release, backend=backend,
                                              wrap_ref=ks.wrap_key, create=True)
        return ["created a new release key. Builds packed with the old one cannot launch: "
                "re-pack every launch-bound build with the new public key:",
                signer.public_pem().decode("ascii").rstrip()]
    if role == "activation":
        if present(ActivationKey.KEY_NAME):
            raise FileExistsError("the activation key exists; nothing was created")
        ActivationKey.open_or_create(keys_dir, mode=ks.secrets, backend=backend,
                                     wrap_ref=ks.wrap_key, create=True)
        return ["created a new activation key. Codes minted with the old one no longer "
                "verify: mint new ones (activation-code mint)"]
    cert = os.path.join(settings.tls_dir, DeviceCA.CERT_NAME)
    root = ks.device_ca == "kms" or present(DeviceCA.KEY_NAME)
    p256 = DeviceCA.p256_mode(ks.device_ca, ks.wrap_key) is None or \
        present(DeviceCA.P256_KEY_NAME)
    if root and ks.device_ca != "kms" and not os.path.exists(cert):
        raise FileExistsError(f"keys/{DeviceCA.KEY_NAME} exists but {cert} does not: restore "
                              "the certificate, or move the key aside to make a new device CA")
    if root and p256 and os.path.exists(cert):
        raise FileExistsError("the device CA exists; nothing was created")
    DeviceCA.open_or_create(keys_dir, settings.tls_dir, mode=ks.device_ca, backend=backend,
                            wrap_ref=ks.wrap_key, key_ref=ks.device_ca_key, create=True)
    return [f"made the missing parts of the device CA ({cert}). Devices whose certificate "
            "came from a replaced part get a new one at their next issue, rechallenge or "
            "migrate; until then client_cert_mode = \"required\" refuses the old one"]


def _write_secret(path: str, data: bytes) -> None:
    with os.fdopen(fsperm.create_private_file(path), "wb") as handle:
        handle.write(data)
