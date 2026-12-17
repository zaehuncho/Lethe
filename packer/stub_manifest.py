"""One definition of what a release stub manifest must say.

The packer (``packer/assemble.py``), the production gate
(``tools/production_gate.py``) and the public release check
(``tools/release_check.py``) all judge the same ``<stub>.manifest.json`` that
``tools/promote_stub.py`` writes. They used to carry three copies of these
checks, which drifted. Each caller now runs :func:`manifest_problems` and adds
only the checks that depend on its own context (the packed input, the gate
scope, the git checkout).

Every check fails closed: a missing, mistyped or unexpected field is a problem.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
from pathlib import Path
from typing import Any, Optional, Union

if __package__:                         # normal: imported as ``packer.stub_manifest``
    from .container import V1_SCOPE
else:                                   # fallback: flat import / direct run
    from container import V1_SCOPE  # type: ignore

APPROVED_SCOPES = ("all", V1_SCOPE)
DVM_PROVENANCE_FIELDS = (
    "dvm_opcode_mapping_sha256",
    "dvm_handler_variant_sha256",
    "dvm_python_map_sha256",
    "dvm_native_map_sha256",
)
# Tracked paths whose content determines the stub's bytes. A manifest's
# source_commit must agree with HEAD on all of them.
NATIVE_PROVENANCE_PATHS = (
    "stub/CMakeLists.txt",
    "stub/src",
    "cipher/kalypso.c",
    "cipher/kalypso.h",
    "daedalus",
    "bootstrap",        # the stub compiles bootstrap/key_release_*.c
)

# A full Git object id: SHA-1 (40) or SHA-256 (64) repositories.
_COMMIT = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_HEX = re.compile(r"[0-9a-f]+\Z")

PathLike = Union[str, "os.PathLike[str]"]


class StubManifestError(ValueError):
    """The manifest cannot be read at all."""


def manifest_path_for(stub_path: PathLike) -> Path:
    """``x/lethe_stub_x64.dll`` -> ``x/lethe_stub_x64.manifest.json``."""
    stub = Path(stub_path)
    return stub.with_name(stub.stem + ".manifest.json")


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """json object_pairs_hook: a repeated key is an error, not last-one-wins
    (red-team R3-PROV-10: two readers could otherwise see different values)."""
    seen: dict[str, Any] = {}
    for key, value in pairs:
        if key in seen:
            raise ValueError(f"duplicate JSON key {key!r}")
        seen[key] = value
    return seen


def loads_strict(text: str) -> Any:
    return json.loads(text, object_pairs_hook=_unique_keys)


def load_manifest(stub_path: PathLike) -> dict[str, Any]:
    """Read the manifest beside ``stub_path``; raise StubManifestError if unreadable."""
    path = manifest_path_for(stub_path)
    try:
        metadata = loads_strict(path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeError, ValueError) as exc:
        raise StubManifestError(f"manifest is missing or invalid: {path}: {exc}") from exc
    return metadata


def roundtrip_marker(scope: Any) -> str:
    """The native round-trip marker promote_stub.py writes for ``scope``."""
    return "passed" if scope == V1_SCOPE else "passed-9-of-9"


def manifest_problems(metadata: Any, blob: bytes, artifact_name: str) -> list[str]:
    """Every reason ``metadata`` does not describe ``blob`` as a release stub.

    An empty list means the manifest names exactly these bytes, records a clean
    source build with a full commit, a passed native round trip with real
    counts, an approved production scope, and the generated DVM provenance.
    The order is stable so callers that stop at the first problem report the
    most basic one.
    """
    if not isinstance(metadata, dict) or metadata.get("schema") != 1:
        return ["manifest has an unsupported schema"]
    problems: list[str] = []
    if metadata.get("artifact") != artifact_name:
        problems.append("manifest names a different artifact")
    if metadata.get("size_bytes") != len(blob):
        problems.append("stub size does not match its manifest")
    if metadata.get("sha256") != hashlib.sha256(blob).hexdigest():
        problems.append("stub SHA-256 does not match its manifest")
    status = metadata.get("provenance_status")
    if status != "clean" or metadata.get("source_dirty") is not False:
        problems.append(
            f"stub provenance is {status or 'unlabelled'} and not release-approved "
            "(requires provenance_status='clean' and source_dirty=false); it cannot "
            "be used for a release artifact")
    scope = metadata.get("production_scope")
    if metadata.get("native_roundtrip") != roundtrip_marker(scope):
        problems.append("stub is missing the compatibility round-trip marker")
    actual = metadata.get("native_roundtrip_actual")
    if not isinstance(actual, dict):
        problems.append("stub has no actual native round-trip counts")
    else:
        passed, total = actual.get("passed"), actual.get("total")
        if type(passed) is not int or type(total) is not int or total < 1 or passed != total:
            problems.append("stub native round-trip is not a full N/N pass")
    if scope not in APPROVED_SCOPES:
        problems.append("stub has no approved production scope")
    seed = metadata.get("dvm_shuffle_seed")
    if not isinstance(seed, str) or not _HEX.match(seed) or len(seed) % 2:
        problems.append("stub has no valid generated DVM shuffle seed")
    for field in DVM_PROVENANCE_FIELDS:
        value = metadata.get(field)
        if not isinstance(value, str) or not _SHA256.match(value):
            problems.append(f"stub has no valid {field}")
    commit = metadata.get("source_commit")
    if not isinstance(commit, str) or not _COMMIT.match(commit):
        problems.append("manifest does not record a full source commit")
    sources = metadata.get("native_sources_sha256")
    if not isinstance(sources, str) or not _SHA256.match(sources):
        problems.append("manifest does not record native_sources_sha256")
    return problems


def native_sources_digest(root: PathLike, rev: str = "HEAD") -> str:
    """SHA-256 over the Git blob ids of every tracked native input at ``rev``.

    Blob ids depend only on file content, so the digest is the same in any
    repository holding the same stub sources, whatever its history: the public
    repository, published as one commit, can check a stub promoted in the
    development repository. The ids are always the SHA-1 ones, computed here
    from the content, so a SHA-256 repository gives the same digest as a SHA-1
    one. Raises OSError or SubprocessError if git fails.
    """
    root = Path(root)
    git = ["git", "-c", f"safe.directory={root.as_posix()}", "-C", str(root)]
    completed = subprocess.run(
        [*git, "ls-tree", "-r", "--full-tree", rev, "--", *NATIVE_PROVENANCE_PATHS],
        capture_output=True, check=False, timeout=60)
    if completed.returncode != 0:
        raise subprocess.SubprocessError(
            completed.stderr.decode("utf-8", "replace").strip() or "git ls-tree failed")
    lines = [line for line in completed.stdout.split(b"\n") if line]
    if not lines:
        raise subprocess.SubprocessError(f"no native stub inputs are tracked at {rev}")
    parsed = []
    for line in lines:
        meta, _, path = line.partition(b"\t")
        fields = meta.split(b" ")
        if not path or len(fields) != 3 or fields[1] != b"blob":
            raise subprocess.SubprocessError(f"unexpected git ls-tree entry {line!r}")
        parsed.append((fields[0], fields[2], path))
    batch = subprocess.run(
        [*git, "cat-file", "--batch"],
        input=b"".join(oid + b"\n" for _, oid, _ in parsed),
        capture_output=True, check=False, timeout=60)
    if batch.returncode != 0:
        raise subprocess.SubprocessError(
            batch.stderr.decode("utf-8", "replace").strip() or "git cat-file failed")
    stream, offset, entries = batch.stdout, 0, []
    for mode, oid, path in parsed:
        end = stream.index(b"\n", offset)
        header = stream[offset:end].split(b" ")
        if len(header) != 3 or header[0] != oid or header[1] != b"blob":
            raise subprocess.SubprocessError(f"git cat-file did not return blob {oid!r}")
        size = int(header[2])
        content = stream[end + 1:end + 1 + size]
        offset = end + 1 + size + 1
        sha1 = hashlib.sha1(b"blob %d\0" % size + content).hexdigest().encode()
        entries.append(mode + b" blob " + sha1 + b"\t" + path)
    entries.sort()
    return hashlib.sha256(b"\n".join(entries) + b"\n").hexdigest()


def native_source_drift(commit: str, root: PathLike, sources_sha256: Optional[str] = None) -> str:
    """'' when the stub's native inputs at ``commit`` equal HEAD; otherwise why not.

    With ``commit`` in this checkout, it must be an ancestor of HEAD and no path
    in NATIVE_PROVENANCE_PATHS may differ between it and HEAD. Without it (the
    public repository has none of the development history), HEAD's native
    inputs must match ``sources_sha256``, the manifest's digest of them. When
    both are available, both must hold. Any git failure is a problem, never a
    pass.
    """
    if not isinstance(commit, str) or not _COMMIT.match(commit):
        return "source commit is not a full lowercase Git id"
    root = Path(root)
    git = ["git", "-c", f"safe.directory={root.as_posix()}", "-C", str(root)]
    if sources_sha256 is not None:
        if not isinstance(sources_sha256, str) or not _SHA256.match(sources_sha256):
            return "manifest native_sources_sha256 is not a SHA-256"
        try:
            head_sources = native_sources_digest(root)
        except (OSError, subprocess.SubprocessError) as exc:
            return f"cannot digest the native stub inputs with git: {exc}"
        if head_sources != sources_sha256:
            return "native stub inputs at HEAD differ from the ones the stub was built from"
    try:
        exists = subprocess.run(git + ["cat-file", "-e", f"{commit}^{{commit}}"],
                                capture_output=True, text=True, check=False, timeout=60)
        if exists.returncode != 0:
            if sources_sha256 is not None:
                return ""
            return f"source commit {commit[:12]} does not exist in this checkout"
        ancestor = subprocess.run(git + ["merge-base", "--is-ancestor", commit, "HEAD"],
                                  capture_output=True, text=True, check=False, timeout=60)
        if ancestor.returncode != 0:
            return f"source commit {commit[:12]} is not an ancestor of HEAD"
        drift = subprocess.run(git + ["diff", "--name-only", commit, "HEAD", "--",
                                      *NATIVE_PROVENANCE_PATHS],
                               capture_output=True, text=True, check=False, timeout=60,
                               encoding="utf-8")
    except (OSError, subprocess.SubprocessError) as exc:
        return f"cannot verify source commit {commit[:12]} with git: {exc}"
    if drift.returncode != 0:
        return f"cannot compare native inputs at {commit[:12]} with HEAD"
    changed = [line for line in drift.stdout.splitlines() if line]
    if changed:
        shown = ", ".join(changed[:8])
        if len(changed) > 8:
            shown += f" (+{len(changed) - 8} more)"
        return f"native stub inputs changed since {commit[:12]}: {shown}"
    return ""


def first_problem(metadata: Any, blob: bytes, artifact_name: str) -> Optional[str]:
    problems = manifest_problems(metadata, blob, artifact_name)
    return problems[0] if problems else None
