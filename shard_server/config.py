"""Deployment configuration.

Everything lives under one data directory (a Docker volume in production)::

    <data>/shard-server.toml   settings (this module's defaults apply when absent)
    <data>/shard.db            SQLite database
    <data>/keys/               Ed25519 signing keyring
    <data>/secrets/data.key    32-byte at-rest key for stored shards
    <data>/secrets/ip_salt.key secret for hashing client IPs in the audit log
    <data>/tls/                optional private CA + server certificate

Secrets may instead come from the environment (hex): ``LETHE_SHARD_DATA_KEY``
and ``LETHE_SHARD_IP_SALT``, so a secret manager can inject them without the
files ever touching the volume. With a ``[kms]`` table the keys and secrets can
instead live in (``kms``) or be wrapped by (``wrapped``, ``*.wrapped`` files)
a cloud KMS or an HSM; see ``kms.py``.
"""
from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field, fields

CONFIG_NAME = "shard-server.toml"

# Requests per window. Keys are "<operation>:<scope>"; scope is license,
# binding, or ip. Window is one hour unless noted in RATE_WINDOWS_S.
DEFAULT_RATE_LIMITS = {
    # issue:license counts new devices, charged once the enrolment credential
    # checks out; re-issuing a bound device (proved with its key) counts
    # against issue:binding instead, so a bare license UUID cannot drain either.
    "issue:license": 10,
    "issue:binding": 10,
    "issue:ip": 60,
    "verify:license": 240,
    "verify:ip": 600,
    "rechallenge:binding": 30,
    "rechallenge:ip": 120,
    "migrate:ip": 20,
    "deregister:ip": 60,
    "grant:binding": 600,
    "grant:ip": 1200,
    "crl:ip": 600,
    "store:ip": 120,
    "telemetry:binding": 60,
    "telemetry:ip": 600,
}

# Anomaly detection thresholds ([anomaly] in shard-server.toml). See anomaly.py.
DEFAULT_ANOMALY = {
    "enabled": True,
    # License sharing: one license used from too many places within a window.
    "sharing_window_hours": 24,
    "sharing_max_ip_hashes": 8,         # distinct client IP hashes on successful calls
    "sharing_hwid_slack": 2,            # distinct HWID hashes allowed above max_devices
    # HWID slow drift: cumulative weight of components changed since the
    # binding's origin vector (issue or last rebase) within the window.
    "drift_window_days": 90,
    "drift_max_changed_weight": 40,     # refuse a refresh or grant above this (weights sum to 100)
    # Bursts of failed grants/releases, per license and per client IP hash.
    "failure_burst_window_minutes": 10,
    "failure_burst_max": 20,
    # Suspend a license automatically when it is flagged for sharing.
    "auto_suspend": False,
}

# Audit retention in days per tier ([audit_retention_days]); 0 keeps rows forever.
#   routine   successful client operations
#   failure   refused client operations
#   security  anomaly flags, erasure and retention records, operator actions
DEFAULT_AUDIT_RETENTION = {"routine": 400, "failure": 400, "security": 0}


@dataclass
class Settings:
    data_dir: str
    host: str = "0.0.0.0"
    port: int = 8443
    tls_cert: str = ""                  # PEM chain; empty = plain HTTP behind a TLS proxy
    tls_key: str = ""
    trusted_proxy_hops: int = 0         # >0 only behind a proxy that sets X-Forwarded-For
    envelope_validity_days: int = 30    # Time-shard length for new licenses
    rechallenge_token_hours: int = 12
    migration_token_days: int = 7
    migrations_per_year: int = 3
    clock_skew_seconds: int = 300
    crl_soft_grace_days: int = 7
    crl_cache_seconds: int = 86_400
    time_rotation_days: int = 7         # rechallenge renews a time shard this close to expiry
    # Mutual TLS for devices: "off" (behind a TLS-terminating proxy), "optional"
    # (check a presented certificate), or "required" (grant, verify and
    # telemetry refuse a request without the device's certificate).
    client_cert_mode: str = "off"
    telemetry_enabled: bool = True
    telemetry_retention_days: int = 90
    rate_limits: dict = field(default_factory=lambda: dict(DEFAULT_RATE_LIMITS))
    # [kms] table: where the signing keys and the data key live (kms.KmsSettings).
    kms: dict = field(default_factory=dict)
    # Activation codes: when true, binding a *new* device needs a signed
    # activation code; a bare license UUID only re-issues an existing binding.
    activation_code_required: bool = False
    anomaly: dict = field(default_factory=lambda: dict(DEFAULT_ANOMALY))
    audit_retention_days: dict = field(default_factory=lambda: dict(DEFAULT_AUDIT_RETENTION))
    # Prometheus text endpoint (GET /metrics). Off by default; when on, it is
    # served only to metrics_allow addresses (CIDRs) or with the bearer token
    # in secrets/metrics.token.
    metrics_enabled: bool = False
    metrics_allow: list = field(default_factory=list)

    @property
    def db_path(self) -> str:
        return os.path.join(self.data_dir, "shard.db")

    @property
    def keys_dir(self) -> str:
        return os.path.join(self.data_dir, "keys")

    @property
    def secrets_dir(self) -> str:
        return os.path.join(self.data_dir, "secrets")

    @property
    def tls_dir(self) -> str:
        return os.path.join(self.data_dir, "tls")

    def secret(self, name: str, env: str) -> bytes:
        value = os.environ.get(env)
        if value:
            raw = bytes.fromhex(value.strip())
        else:
            with open(os.path.join(self.secrets_dir, name), "rb") as handle:
                raw = handle.read()
        if len(raw) != 32:
            raise ValueError(f"secret {name} must be 32 bytes")
        return raw

    def policy(self) -> dict:
        """Client-visible policy; its hash is the contract's policy_bundle_hash."""
        return {
            "protocol": "3.0.0",
            "hwid_pass": 70,
            "hwid_rechallenge": 50,
            "clock_skew_seconds": self.clock_skew_seconds,
            "crl_cache_seconds": self.crl_cache_seconds,
            "crl_offline_grace_days": self.crl_soft_grace_days,
            "rechallenge_token_hours": self.rechallenge_token_hours,
            "client_cert_mode": self.client_cert_mode,
            "telemetry": self.telemetry_enabled,
        }

    @property
    def device_ca_path(self) -> str:
        return os.path.join(self.tls_dir, "device-ca.pem")


def load(data_dir: str) -> Settings:
    data_dir = os.path.abspath(data_dir)
    settings = Settings(data_dir=data_dir)
    path = os.path.join(data_dir, CONFIG_NAME)
    if os.path.exists(path):
        with open(path, "rb") as handle:
            raw = tomllib.load(handle)
        known = {f.name for f in fields(Settings)} - {"data_dir"}
        unknown = set(raw) - known
        if unknown:
            raise ValueError(f"unknown settings in {CONFIG_NAME}: {', '.join(sorted(unknown))}")
        for key, value in raw.items():
            if key == "rate_limits":
                merged = dict(DEFAULT_RATE_LIMITS)
                merged.update({str(k): int(v) for k, v in value.items()})
                value = merged
            elif key == "kms":
                from .kms import KmsSettings
                if not isinstance(value, dict):
                    raise ValueError("kms must be a table ([kms])")
                KmsSettings.from_dict(value)            # fail at load, not mid-request
                value = dict(value)
            elif key in ("anomaly", "audit_retention_days"):
                defaults = DEFAULT_ANOMALY if key == "anomaly" else DEFAULT_AUDIT_RETENTION
                if not isinstance(value, dict) or set(value) - set(defaults):
                    raise ValueError(f"[{key}] accepts only: {', '.join(sorted(defaults))}")
                merged = dict(defaults)
                for name, item in value.items():
                    expected = type(defaults[name])
                    if type(item) is not expected or (expected is int and item < 0):
                        raise ValueError(f"{key}.{name} must be a non-negative "
                                         f"{expected.__name__}")
                    merged[name] = item
                value = merged
            elif key == "metrics_allow":
                if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
                    raise ValueError("metrics_allow must be a list of addresses or CIDRs")
            setattr(settings, key, value)
    for key, env in (("host", "LETHE_SHARD_HOST"), ("port", "LETHE_SHARD_PORT")):
        if os.environ.get(env):
            setattr(settings, key, int(os.environ[env]) if key == "port" else os.environ[env])
    # Relative TLS paths are relative to the data directory, so a deployment
    # directory can be moved or mounted elsewhere (e.g. /data in Docker).
    for key in ("tls_cert", "tls_key"):
        value = getattr(settings, key)
        if value and not os.path.isabs(value):
            setattr(settings, key, os.path.join(data_dir, value))
    if settings.client_cert_mode not in ("off", "optional", "required"):
        raise ValueError("client_cert_mode must be off, optional or required")
    import ipaddress
    for entry in settings.metrics_allow:
        try:
            ipaddress.ip_network(entry, strict=False)
        except ValueError:
            raise ValueError(f"metrics_allow entry {entry!r} is not an address or CIDR") from None
    return settings


DEFAULT_TOML = """\
# Lethe shard server settings. Every key is optional; these are the defaults.
host = "0.0.0.0"
port = 8443
# TLS served directly by the shard server (see README "TLS and pinning").
# Leave empty when a reverse proxy terminates TLS.
tls_cert = ""
tls_key = ""
# Set to the number of proxies in front of the server that append to
# X-Forwarded-For. 0 = use the socket peer address.
trusted_proxy_hops = 0
envelope_validity_days = 30
rechallenge_token_hours = 12
migration_token_days = 7
migrations_per_year = 3
clock_skew_seconds = 300
crl_soft_grace_days = 7
crl_cache_seconds = 86400
time_rotation_days = 7
# Mutual TLS for devices. "required" needs this server to terminate TLS itself
# (tls_cert set); behind a TLS-terminating proxy use "off".
client_cert_mode = "off"
# Accept opt-in, device-signed client telemetry.
telemetry_enabled = true
telemetry_retention_days = 90
# Require a signed activation code (not a bare license UUID) to bind a new device.
activation_code_required = false
# Prometheus text endpoint at /metrics: reachable only from these addresses or
# CIDRs, or with the bearer token in secrets/metrics.token (`metrics-token`).
metrics_enabled = false
metrics_allow = []

[rate_limits]   # requests per hour
# "issue:license" = 10   # new devices of one license
# "issue:binding" = 10   # re-issues of one device

# Keys in a cloud KMS or an HSM (threat model T3). See shard_server/README.md,
# "Keys in a KMS or HSM". Uncomment and set before `init`, or migrate an
# existing deployment with `keys rotate --kms-key` and `keys rewrap`.
# [kms]
# backend = "aws"              # local | aws | gcp | pkcs11
# wrap_key = ""                # symmetric KMS/HSM key that wraps local key material
# secrets = "wrapped"          # data.key + ip_salt.key: local | wrapped
# envelope = "kms"             # Ed25519 envelope keys: local | wrapped | kms
# envelope_key = ""
# release = "kms"              # P-256 launch-bound release key: local | wrapped | kms
# release_key = ""
# device_ca = "kms"            # device CA: local | wrapped | kms
# device_ca_key = ""
[anomaly]
# enabled = true
# sharing_window_hours = 24
# sharing_max_ip_hashes = 8
# sharing_hwid_slack = 2
# drift_window_days = 90
# drift_max_changed_weight = 40
# failure_burst_window_minutes = 10
# failure_burst_max = 20
# auto_suspend = false

[audit_retention_days]   # 0 = keep forever; applied by `audit prune`
# routine = 400
# failure = 400
# security = 0
"""
