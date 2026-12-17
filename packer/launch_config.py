"""The broker's per-pack launch config, ``<exe>.vsg.json``.

The packer draws the server-shard frame magics and the KR2 HKDF domains fresh
for every pack (``packer/variance.py``) and writes them next to the packed EXE
(``assemble._write_launch_config``). A broker reads them here so it can speak
to that one build; ``broker/src/codec.c`` ``launch_config_load`` is the native
mirror and follows the same rules:

* no sidecar: ``load`` returns None and the brokers refuse to run the build.
  Its mode says whether to ask for ``/grant`` or ``/release``, and nothing in
  a varied image can say it instead;
* a sidecar that is present but malformed fails closed (``LaunchConfigError``),
  and so does one that repeats a name (the native reader would take the
  first of two, ``json.loads`` the last).
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass

SUFFIX = ".vsg.json"
MAX_SIZE = 64 * 1024

# Pre-variance wire constants (unpatched stubs).
LEGACY_VSG3_MAGIC = b"VSG3"
LEGACY_HELLO_MAGIC = b"VSH4"
LEGACY_GRANT_MAGIC = b"VSG4"

MAGIC_SIZE = 4
SALT_DOMAIN_SIZE = 20
INFO_DOMAIN_SIZE = 34
MODES = ("static", "kr2")


class LaunchConfigError(ValueError):
    """A launch config exists but cannot be used."""


class _RepeatedName(ValueError):
    pass


def _object(pairs: list) -> dict:
    seen = set()
    for name, _value in pairs:
        if name in seen:
            raise _RepeatedName(name)
        seen.add(name)
    return dict(pairs)


@dataclass(frozen=True)
class LaunchConfig:
    mode: str                     # "static" (VSG3 pipe) or "kr2" (launch-bound)
    vsg3_magic: bytes
    hello_magic: bytes
    grant_magic: bytes
    kr2_salt_domain: bytes
    kr2_info_domain: bytes

    @property
    def launch_bound(self) -> bool:
        return self.mode == "kr2"


def path_for(executable: str) -> str:
    return executable + SUFFIX


def _hex_field(doc: dict, name: str, size: int, where: str) -> bytes:
    value = doc.get(name)
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-fA-F]{%d}" % (2 * size), value):
        raise LaunchConfigError(f"{where}: {name} must be {size} bytes of hex")
    return bytes.fromhex(value)


def parse(data: bytes, where: str = "launch config") -> LaunchConfig:
    try:
        doc = json.loads(data, object_pairs_hook=_object)
    except _RepeatedName as exc:
        raise LaunchConfigError(f"{where}: {exc.args[0]!r} appears more than once") from None
    except (ValueError, RecursionError):
        raise LaunchConfigError(f"{where} is not valid JSON") from None
    if not isinstance(doc, dict):
        raise LaunchConfigError(f"{where} must be a JSON object")
    mode = doc.get("mode")
    if mode not in MODES:
        raise LaunchConfigError(f"{where}: mode must be one of {', '.join(MODES)}")
    return LaunchConfig(
        mode=mode,
        vsg3_magic=_hex_field(doc, "vsg3", MAGIC_SIZE, where),
        hello_magic=_hex_field(doc, "hello", MAGIC_SIZE, where),
        grant_magic=_hex_field(doc, "grant", MAGIC_SIZE, where),
        kr2_salt_domain=_hex_field(doc, "kr2_salt_domain", SALT_DOMAIN_SIZE, where),
        kr2_info_domain=_hex_field(doc, "kr2_info_domain", INFO_DOMAIN_SIZE, where),
    )


def load(executable: str, path: str | None = None) -> LaunchConfig | None:
    """The launch config for ``executable``: ``path`` when given (it must
    exist), else ``<executable>.vsg.json`` if present, else None."""
    target = path or path_for(executable)
    try:
        with open(target, "rb") as handle:
            data = handle.read(MAX_SIZE + 1)
    except FileNotFoundError:
        if path is not None:
            raise LaunchConfigError(f"launch config {path} does not exist") from None
        return None
    if len(data) > MAX_SIZE:
        raise LaunchConfigError(f"{target} is too large")
    return parse(data, os.path.basename(target))
