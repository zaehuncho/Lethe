"""``lethe.py doctor``: can this checkout pack, and with which features?

Read-only: it imports modules and reads files, and runs nothing it builds.
Each check reports ``ok``, ``warn`` (works, with a limit worth knowing) or
``fail`` (packing will not work). Exit status 1 means a check failed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import sys
from dataclasses import asdict, dataclass

JSON_SCHEMA_DOCTOR = "lethe.doctor/1"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PREBUILT_STUB = os.path.join(ROOT, "stub", "prebuilt", "lethe_stub_x64.dll")
PREBUILT_MANIFEST = os.path.join(ROOT, "stub", "prebuilt", "lethe_stub_x64.manifest.json")
BUILT_STUB = os.path.join(ROOT, "stub", "build", "Release", "lethe_stub_x64.dll")
BUILT_BROKER = os.path.join(ROOT, "broker", "build", "Release", "lethe_broker.exe")
REQUIRED_PYTHON = (3, 12)


@dataclass(frozen=True)
class Check:
    id: str
    status: str          # ok | warn | fail
    detail: str


def _python() -> Check:
    version = sys.version_info
    found = f"{version.major}.{version.minor}.{version.micro}"
    if (version.major, version.minor) != REQUIRED_PYTHON:
        return Check("python", "fail",
                     f"Python {found}; Lethe needs {REQUIRED_PYTHON[0]}.{REQUIRED_PYTHON[1]} "
                     "(pyproject.toml requires-python)")
    return Check("python", "ok", f"Python {found}")


def _dependencies() -> Check:
    missing = []
    for module in ("cryptography", "lief", "certifi"):
        try:
            __import__(module)
        except Exception:  # noqa: BLE001 - any import failure means unusable
            missing.append(module)
    if missing:
        return Check("dependencies", "fail",
                     f"cannot import {', '.join(missing)}; run 'uv sync --frozen'")
    return Check("dependencies", "ok", "cryptography, lief, certifi")


def _core() -> Check:
    try:
        from packer import orchestrator  # noqa: F401
    except Exception as exc:  # noqa: BLE001
        return Check("core", "fail", f"cannot import packer.orchestrator: {exc}")
    return Check("core", "ok", "packer.orchestrator imports")


def _sha256(path: str) -> str:
    with open(path, "rb") as stream:
        return hashlib.sha256(stream.read()).hexdigest()


def _prebuilt_stub() -> Check:
    if not os.path.isfile(PREBUILT_STUB):
        return Check("prebuilt_stub", "fail", f"missing {os.path.relpath(PREBUILT_STUB, ROOT)}")
    try:
        with open(PREBUILT_MANIFEST, encoding="utf-8") as stream:
            manifest = json.load(stream)
    except (OSError, ValueError) as exc:
        return Check("prebuilt_stub", "fail", f"cannot read the stub manifest: {exc}")
    if manifest.get("sha256") != _sha256(PREBUILT_STUB):
        return Check("prebuilt_stub", "fail",
                     "the prebuilt stub does not match its manifest's SHA-256")
    # The packer's own rule (packer/stub_manifest.py), so doctor can never
    # disagree with what a pack will do (red-team R3-PROV-7).
    from packer import stub_manifest
    with open(PREBUILT_STUB, "rb") as stream:
        blob = stream.read()
    problem = stub_manifest.first_problem(manifest, blob, os.path.basename(PREBUILT_STUB))
    if problem:
        built = os.path.relpath(BUILT_STUB, ROOT)
        status = manifest.get("provenance_status", "unknown")
        return Check("prebuilt_stub", "warn",
                     f"provenance {status}: the packer refuses this stub ({problem}). "
                     f"Until promotion, pack with --stub-path {built}")
    return Check("prebuilt_stub", "ok",
                 f"promoted stub (clean build of {manifest['source_commit'][:12]})")


def _stub_exports(path: str) -> list[str]:
    from packer.assemble import _StubImage
    from lifter.virtualization_plan import (
        STUB_COMMON_ENTRY_EXPORT, STUB_COMMON_LARGE_ENTRY_EXPORT)
    with open(path, "rb") as stream:
        image = _StubImage(stream.read())
    return [name for name in (STUB_COMMON_ENTRY_EXPORT, STUB_COMMON_LARGE_ENTRY_EXPORT)
            if image.find_export_rva(name) is not None]


def _built_stub() -> Check:
    rel = os.path.relpath(BUILT_STUB, ROOT)
    if not os.path.isfile(BUILT_STUB):
        return Check("built_stub", "warn",
                     f"no {rel}: build it (stub/build_stub.ps1) to virtualize functions")
    try:
        exports = _stub_exports(BUILT_STUB)
    except Exception as exc:  # noqa: BLE001
        return Check("built_stub", "fail", f"cannot read {rel}: {exc}")
    if not exports:
        return Check("built_stub", "warn", f"{rel} has no VM bridge entry; it cannot virtualize")
    if len(exports) == 1:
        return Check("built_stub", "warn",
                     f"{rel} lacks the large-frame bridge entry: functions with "
                     "frames over 4 KB will not be virtualized")
    return Check("built_stub", "ok", f"{rel}: VM bridge entries for small and large frames")


def _lift_verification() -> Check:
    # Pack-time lift verification (lifter/lift_verify.py) needs an x64
    # reference engine; the only one is Unicorn, a GPL-2.0 development
    # dependency Lethe never ships.
    try:
        import unicorn
    except Exception:  # noqa: BLE001 - any import failure means unavailable
        return Check("lift_verification", "warn",
                     "no x64 reference engine (unicorn, development dependency): "
                     "virtualized functions are packed UNVERIFIED, and packs "
                     "with --require-lift-verification are refused")
    version = getattr(unicorn, "__version__", "unknown")
    return Check("lift_verification", "ok",
                 f"unicorn {version} (GPL-2.0 development dependency, not shipped)")


def _broker() -> Check:
    if os.path.isfile(BUILT_BROKER):
        return Check("broker", "ok", os.path.relpath(BUILT_BROKER, ROOT))
    return Check("broker", "warn",
                 "no broker build: only server-shard packs need one")


def _platform() -> Check:
    machine = platform.machine().lower()
    if os.name != "nt":
        return Check("platform", "warn",
                     f"{platform.system()} {machine}: packing works, but packed "
                     "programs only run on x64 Windows, so native tests will skip")
    if machine not in ("amd64", "x86_64"):
        return Check("platform", "warn", f"Windows on {machine}: packed programs need x64")
    return Check("platform", "ok", f"Windows {platform.version()} {machine}")


CHECKS = (_python, _dependencies, _core, _prebuilt_stub, _built_stub,
          _lift_verification, _broker, _platform)


def run_checks() -> list[Check]:
    if ROOT not in sys.path:
        sys.path.insert(0, ROOT)
    results = []
    for check in CHECKS:
        try:
            results.append(check())
        except Exception as exc:  # noqa: BLE001 - one broken check must not hide the rest
            results.append(Check(check.__name__.lstrip("_"), "fail", f"{type(exc).__name__}: {exc}"))
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="lethe doctor",
        description="Check that this checkout can pack, and which features it supports.")
    parser.add_argument("--json", action="store_true", help="print lethe.doctor/1")
    args = parser.parse_args(argv)
    results = run_checks()
    ok = not any(check.status == "fail" for check in results)
    if args.json:
        print(json.dumps({"schema": JSON_SCHEMA_DOCTOR, "ok": ok,
                          "checks": [asdict(check) for check in results]}, indent=2))
    else:
        for check in results:
            print(f"{check.status.upper():<4}  {check.id:<14} {check.detail}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
