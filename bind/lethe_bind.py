"""Lethe binding manifest. Not enforced: a reference manifest tool only.

Status: nothing enforces this manifest. The packer does not embed it, the stub
has no verifier, and lethe.py has no bind option, so a packed EXE runs
whatever first-party DLL sits next to it, including a patched one.
verify_manifest() reports a mismatch only to a caller that runs it, and its
failure list stops nothing by itself. Do not rely on this module to stop DLL
swapping. The stub verifier is planned work.

What it does: build_manifest() records the SHA-256 of an EXE and of each
listed FIRST-PARTY dependency, keyed by file name; verify_manifest() re-hashes
those files in a directory; sign_manifest() and verify_signature() add an
optional, separate Ed25519 signature. Third-party / system DLLs are
deliberately not pinned: their legitimate updates would trip the check and
they are not your IP.

Design for the future verifier. Hashing a file by path and then loading it by
name can be raced, skips the DLLs a pinned DLL loads, and trusts an
unauthenticated manifest. The verifier must therefore:

  * open each pinned DLL with a handle that denies write and delete sharing,
    and hash the bytes read through that handle;
  * load the DLL by full path while that handle is still held, then confirm
    the loaded module's path;
  * pin the import closure (every DLL a pinned DLL loads), not only the listed
    files;
  * make signature verification a mandatory part of verification, against a
    public key held in the stub's hashed code, so an edited manifest (for
    example one with no deps) is refused.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
from dataclasses import asdict, dataclass, field
from typing import Dict, List

SCHEME = "lethe-bind-v1"
_CHUNK = 1 << 20


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(_CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


@dataclass
class Manifest:
    scheme: str
    main: str            # main exe filename
    main_sha256: str
    deps: Dict[str, str] = field(default_factory=dict)   # filename -> sha256 hex

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2, sort_keys=True)

    @classmethod
    def from_json(cls, text: str) -> "Manifest":
        d = json.loads(text)
        if not isinstance(d, dict):
            raise ValueError("binding manifest must be a JSON object")
        for key in ("scheme", "main", "main_sha256"):
            if key not in d:
                raise ValueError(f"binding manifest is missing required key {key!r}")
        if d["scheme"] != SCHEME:
            raise ValueError(f"unsupported binding manifest scheme {d['scheme']!r}")
        return cls(scheme=d["scheme"], main=d["main"],
                   main_sha256=d["main_sha256"], deps=dict(d.get("deps", {})))

    def canonical_bytes(self) -> bytes:
        """Deterministic bytes for signing (sorted keys, no whitespace)."""
        return json.dumps(asdict(self), sort_keys=True,
                          separators=(",", ":")).encode()


def build_manifest(exe_path: str, dependency_paths: List[str]) -> Manifest:
    """Hash the main EXE and each first-party dependency into a manifest.

    Dependencies are keyed by file name, so two inputs that share a name (in
    different directories) would collapse into one entry and leave one of them
    unpinned. That is refused rather than silently merged."""
    deps: Dict[str, str] = {}
    origin: Dict[str, str] = {}
    for p in dependency_paths:
        name = os.path.basename(p)
        if name in origin:
            raise ValueError(
                f"dependencies share the file name {name!r}: {origin[name]} and {p}; "
                "rename one or ship them in separate binding manifests")
        origin[name] = p
        deps[name] = sha256_file(p)
    return Manifest(scheme=SCHEME, main=os.path.basename(exe_path),
                    main_sha256=sha256_file(exe_path), deps=deps)


def verify_manifest(manifest: Manifest, base_dir: str, *,
                    check_main: bool = False) -> List[str]:
    """Re-hash the pinned files in base_dir; return failures (empty == all match).

    A missing or mismatched first-party dependency is reported as a failure;
    acting on it is the caller's job, and nothing in the packed EXE calls this.
    The signature is not checked here (see verify_signature). `check_main` also
    re-hashes the EXE itself and defaults off."""
    fails: List[str] = []
    if manifest.scheme != SCHEME:
        fails.append(f"unsupported binding scheme: {manifest.scheme!r}")
        return fails
    if check_main:
        mp = os.path.join(base_dir, manifest.main)
        if not os.path.isfile(mp):
            fails.append(f"main missing: {manifest.main}")
        elif sha256_file(mp) != manifest.main_sha256:
            fails.append(f"main hash mismatch: {manifest.main}")
    for name, expected in sorted(manifest.deps.items()):
        p = os.path.join(base_dir, name)
        if not os.path.isfile(p):
            fails.append(f"dependency missing: {name}")
        elif sha256_file(p) != expected:
            fails.append(f"dependency hash mismatch: {name}")
    return fails


# --- optional Ed25519 signing (standalone tamper-evidence) -----------------
def sign_manifest(manifest: Manifest, private_key_pem: bytes) -> str:
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    key = load_pem_private_key(private_key_pem, password=None)
    return base64.b64encode(key.sign(manifest.canonical_bytes())).decode()


def verify_signature(manifest: Manifest, signature_b64: str,
                     public_key_pem: bytes) -> bool:
    """True iff `signature_b64` is a valid signature over the manifest by the key.
    Any failure (bad signature, malformed input, wrong key) returns False."""
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    try:
        key = load_pem_public_key(public_key_pem)
        key.verify(base64.b64decode(signature_b64), manifest.canonical_bytes())
        return True
    except Exception:
        return False
