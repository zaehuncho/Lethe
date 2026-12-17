"""
Lethe -- top-level orchestration: the ONE API every front-end calls.

The CLI (``lethe.py``), the terminal UI and the MCP server (``cli/``) are thin
wrappers over :func:`pack_file` so they can never drift. The pipeline drop-in
(``pack_lethe_release.py --packer-command``) ultimately calls the CLI, which
calls this.

Flow:  analyze  ->  build_payload  ->  assemble  ->  (write on disk)
Every stage reports through an optional ``progress(str)`` callback. Nothing is
allowed to raise past this boundary: any failure becomes ``PackResult(ok=False,
error=...)`` so a batch run keeps going and the CLI can print a clean error.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import ssl
import struct
import tempfile
import time
import traceback
import urllib.error
import urllib.request
from dataclasses import dataclass, replace
from typing import Callable, Optional
from urllib.parse import urlparse

# IMAGE_FILE_DLL bit in the COFF file-header Characteristics field.
_IMAGE_FILE_DLL = 0x2000

# Expected hostname for the shard upload API. A misrouted shard upload permanently
# bricks the packed binary (it is keyed to a shard the real server never receives),
# so a hostname mismatch HARD-FAILS the pack. Override only with an explicit
# allow_unpinned_host / --allow-unpinned-host (e.g. a staging host).
_SHARD_API_HOST = "shard.example.invalid"
_MAX_SHARD_RESPONSE = 64 * 1024


class _RejectRedirects(urllib.request.HTTPRedirectHandler):
    """Never forward shard credentials to a redirected request."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _open_shard_request(req: urllib.request.Request, *,
                        context: ssl.SSLContext, timeout: int):
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=context),
        _RejectRedirects(),
    )
    return opener.open(req, timeout=timeout)


@dataclass(frozen=True, order=True)
class VirtualizationSpec:
    """One explicitly selected whole function; never inferred from the PE.

    ``rva``/``size`` name the primary entry range. ``ranges`` is the sorted
    complete list of owned byte ranges and always contains that primary range;
    ordinary single-range functions leave it empty and are normalized to one
    range.
    """

    name: str
    rva: int
    size: int
    ranges: tuple[tuple[int, int], ...] = ()

    def __post_init__(self) -> None:
        ranges = self.ranges or ((self.rva, self.size),)
        try:
            normalized = tuple(sorted((rva, size) for rva, size in ranges))
        except (TypeError, ValueError):
            normalized = tuple(ranges) if isinstance(ranges, tuple) else ranges
        object.__setattr__(self, "ranges", normalized)


@dataclass(frozen=True, order=True)
class VirtualizationGapAcknowledgement:
    """Exact executable coverage gap deliberately accepted by the caller."""

    rva: int
    size: int
    rationale: str


@dataclass(frozen=True, order=True)
class VirtualizationTailExitApproval:
    """One exact selected-function JMP tail edge approved by the caller."""

    function_rva: int
    instruction_rva: int
    target_rva: int
    rationale: str


@dataclass
class PackOptions:
    """User-facing knobs (global, with per-file override in the GUI)."""
    anti_debug: bool = False
    memory_guard: bool = False          # opt-in; AV-test first (see plan §8)
    process_hardening: bool = False     # opt-in irreversible EXE process policy
    strict_dll_search: bool = False     # opt-in: System32-only DLL search (needs process_hardening)
    tamper_monitor: bool = False        # opt-in EXE-only runtime tamper monitor
    memory_guard_evict: bool = False    # experimental: memguard background eviction
    memory_guard_bind: bool = False     # experimental: integrity-bound memguard keys
    compression_level: int = 6
    output_path: Optional[str] = None   # default: <input>.packed<ext>
    is_dll: Optional[bool] = None       # None => auto-detect from the PE header
    server_shard: bool = False          # Tier 3: XOR a server-held shard into the key
    shard_url: Optional[str] = None     # experimental shard gate base URL
    # V3 publication is authorized by one fresh offline Ed25519 signature.  This
    # is a local PEM path, never a shared cloud/edge/admin credential.
    shard_publish_signing_key_pem: Optional[str] = None
    shard_reason: Optional[str] = None
    # Legacy v2 fields retained so older callers deserialize, but the v3 public
    # release upload never sends them: customer enforcement is per session.
    shard_license_id: Optional[str] = None
    shard_hwid_hash: Optional[str] = None
    shard_max_activations: int = 0           # 0 = unlimited
    shard_ttl_hours: int = 0                 # 0 = no expiry
    allow_unpinned_host: bool = False        # allow a shard_url host != _SHARD_API_HOST
    shard_pin_pem: Optional[str] = None      # path to a pinned leaf/CA PEM (true TLS pin)
    # Launch-bound shard: the shard server's P-256 release public key (PEM). When
    # set, the stub accepts only a per-launch KR2 release sealed to its own
    # ephemeral key and signed by this key (VSH4/VSG4 stdio), never a VSG3 frame.
    shard_release_pubkey_pem: Optional[str] = None
    stub_path: Optional[str] = None           # override prebuilt stub for validation
    virtualization_specs: tuple[VirtualizationSpec, ...] = ()
    virtualization_gap_acknowledgements: tuple[
        VirtualizationGapAcknowledgement, ...
    ] = ()
    virtualization_tail_exit_approvals: tuple[
        VirtualizationTailExitApproval, ...
    ] = ()
    acknowledge_unproven_indirect_targets: bool = False
    # Stage-1 Daedalus block envelopes ('DVSB', descriptor v5): seal selected
    # functions per basic block instead of per 1 KiB page. This is the
    # production envelope whenever virtualization_specs is nonempty; set False
    # to keep the paged compatibility format. Ignored for ordinary packs.
    use_block_vm: bool = True
    # The selection is the whole program (--virtualize-all). Recorded in
    # PackInfo (FLAG_DVM_WHOLE_PROGRAM) for the release gate; no runtime effect.
    virtualize_whole_program: bool = False
    # Append the input's non-certificate overlay (data after its last section)
    # unchanged to the output. Off by default: an input with an overlay is
    # refused rather than silently stripped.
    keep_overlay: bool = False
    v1_release: bool = False
    max_output_bytes: int | None = None
    virtualization_source_sha256: str | None = None
    # Pack-time lift verification (lifter/lift_verify.py) of every selected
    # function, whenever virtualization_specs is nonempty:
    #   "auto"     (default) verify when the x64 reference engine (Unicorn, a
    #              GPL-2.0 development dependency) is installed; without it,
    #              warn and record that nothing was verified, and pack;
    #   "required" refuse the pack when the engine is missing (CLI
    #              --require-lift-verification; always the case for v1_release);
    #   "skip"     explicit opt-out (CLI --skip-lift-verification): warn and
    #              record that the virtualized functions were NOT verified.
    # Whenever verification runs, a divergence or a function with no
    # comparable state refuses the pack. Whether packing should instead
    # always require the engine is an open licensing/product decision.
    lift_verification: str = "auto"
    lift_verification_states: int = 14
    # Per-pack marker set (packer/variance.py). None => a fresh set is drawn
    # for this pack; supply one only for reproducible-build pipelines that
    # record the seed.
    variance: object | None = None


@dataclass
class PackResult:
    input_path: str
    output_path: Optional[str]
    ok: bool
    error: Optional[str]
    original_size: int
    packed_size: int
    ratio: float                        # packed / original (lower is better)
    elapsed_ms: float
    build_id: Optional[str] = None      # signing-stable SHA-256 PE content ID
    # Stable refusal code for a known refusal (docs/CLI.md), else None.
    error_code: Optional[str] = None
    # Things the packed program does differently from the input; the pack
    # still succeeded.
    warnings: tuple[str, ...] = ()
    # The lift-verification report (lifter/lift_verify.py, schema
    # lethe.lift-verification/1) for a pack with selected functions, also
    # when verification refused the pack or was skipped; None otherwise.
    lift_verification: Optional[dict] = None


ProgressFn = Optional[Callable[[str], None]]


def _emit(progress: ProgressFn, msg: str) -> None:
    if progress is not None:
        try:
            progress(msg)
        except Exception:
            pass                         # a noisy UI callback must never fail a pack


def _make_pinned_context(pin_pem: Optional[str] = None) -> ssl.SSLContext:
    """SSLContext for the shard upload.

    If ``pin_pem`` is given (a PEM file holding the shard API's leaf or issuing
    CA), trust ONLY that certificate -- true pinning: even a valid public-CA cert
    for the host is rejected, defeating a mis-issued-cert MITM. Otherwise fall
    back to the curated ``certifi`` CA bundle (CA-level trust, not leaf pinning),
    which still excludes rogue system-installed CAs. ``check_hostname`` stays on
    in both cases.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    if pin_pem:
        # Trust ONLY the pinned leaf/CA. A wrong or unreadable pin must fail the
        # pack (ssl raises), never silently widen trust.
        ctx.load_verify_locations(cafile=pin_pem)
        return ctx
    # No explicit pin: curated CA bundle rather than the OS store, so a rogue
    # system-installed CA can't intercept. Set LETHE_SHARD_PIN_PEM (or PackOptions
    # .shard_pin_pem) to the deployment's leaf/CA for true pinning.
    try:
        import certifi
    except ImportError as exc:
        raise RuntimeError(
            "certifi is required for shard uploads unless shard_pin_pem is set; "
            "refusing to widen trust to the Windows system CA store") from exc
    ctx.load_verify_locations(certifi.where())
    return ctx


def _extract_error(raw: bytes) -> str:
    """Pull the ``error`` field out of a v2 error body, defensively."""
    try:
        return str(json.loads(raw).get("error", "no error field"))
    except (ValueError, TypeError, AttributeError):
        return "unparseable error body"


def _pe_content_id(path: str) -> str:
    """Return a signing-stable SHA-256 identifier for an x64 PE.

    The digest follows the Authenticode exclusion model: the mutable PE checksum,
    the certificate-table directory entry, and the certificate bytes themselves
    are omitted. Consequently the same packed image has the same ID before and
    after signing, while changes to executable content still change the ID.

    A certificate table is accepted only where Authenticode puts it: 8-byte
    aligned, after every section's raw data, and ending the file. Anywhere
    else its range would leave loaded bytes (a new section table, new code)
    out of the hash, so a different program could carry a published build's
    ID (red-team R3-S-1). broker/src/codec.c pe_content_id applies the same rule.
    """
    with open(path, "rb") as f:
        data = f.read()

    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError(f"{path!r} is not a valid PE (missing DOS header)")
    (e_lfanew,) = struct.unpack_from("<I", data, 0x3C)
    file_header = e_lfanew + 4
    optional_header = file_header + 20
    if (e_lfanew + 24 > len(data)
            or data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00"):
        raise ValueError(f"{path!r} is not a valid PE (missing PE signature)")

    (optional_size,) = struct.unpack_from("<H", data, file_header + 16)
    optional_end = optional_header + optional_size
    if optional_end > len(data) or optional_size < 0x98:
        raise ValueError(f"{path!r} has a truncated PE32+ optional header")
    if struct.unpack_from("<H", data, file_header)[0] != 0x8664:
        raise ValueError(f"{path!r} is not an AMD64 PE image")
    if struct.unpack_from("<H", data, optional_header)[0] != 0x20B:
        raise ValueError(f"{path!r} is not an x64 PE32+ image")

    checksum_off = optional_header + 0x40
    number_of_dirs = struct.unpack_from("<I", data, optional_header + 0x6C)[0]
    if number_of_dirs <= 4:
        raise ValueError(f"{path!r} has no certificate-table directory entry")
    security_dir_off = optional_header + 0x70 + (4 * 8)
    if security_dir_off + 8 > optional_end:
        raise ValueError(f"{path!r} has a truncated certificate-table directory")

    cert_off, cert_size = struct.unpack_from("<II", data, security_dir_off)
    after_security_dir = security_dir_off + 8
    if bool(cert_off) != bool(cert_size):
        raise ValueError(f"{path!r} has an invalid certificate-table range")
    if cert_off:
        cert_end = cert_off + cert_size
        if cert_off < after_security_dir or cert_end > len(data):
            raise ValueError(f"{path!r} has an out-of-range certificate table")
        if cert_end != len(data) or cert_off % 8:
            raise ValueError(f"{path!r} has a certificate table that does not end the file")
        sections = struct.unpack_from("<H", data, file_header + 2)[0]
        if optional_end + 40 * sections > len(data):
            raise ValueError(f"{path!r} has a truncated section table")
        for index in range(sections):
            raw_size, raw_ptr = struct.unpack_from(
                "<II", data, optional_end + 40 * index + 16)
            if raw_size and raw_ptr + raw_size > cert_off:
                raise ValueError(
                    f"{path!r} has a certificate table overlapping section {index}")
    else:
        cert_end = 0

    digest = hashlib.sha256()
    digest.update(data[:checksum_off])
    digest.update(data[checksum_off + 4:security_dir_off])
    if cert_off:
        digest.update(data[after_security_dir:cert_off])
        digest.update(data[cert_end:])
    else:
        digest.update(data[after_security_dir:])
    return digest.hexdigest()


def _validate_build_id(build_id: str) -> str:
    normalized = build_id.strip().lower()
    if len(normalized) != 64 or any(c not in "0123456789abcdef" for c in normalized):
        raise ValueError("build_id must be a 64-character SHA-256 PE content ID")
    return normalized


_V3_BUILD_MODES = ("static", "kr2")
_KR2_SALT_DOMAIN_SIZE = 20
_KR2_INFO_DOMAIN_SIZE = 34


def _v3_publish_message(*, build_id: str, shard_hex: str, mode: str, ttl_hours: int,
                        reason: str, publish_timestamp: int,
                        publish_nonce: str,
                        kr2_salt_domain_hex: Optional[str] = None,
                        kr2_info_domain_hex: Optional[str] = None) -> bytes:
    """Build the exact offline release-signature transcript accepted by V3.

    Protocol 2 signs the build's mode ("static" VSG3 pipe or "kr2"
    launch-bound) and, for kr2, the per-pack KR2 HKDF domains, so the server
    serves the shard only through the matching endpoint and seals releases
    with the domains this pack's stub expects.
    """
    canonical = {
        "protocol": 2,
        "build_id": build_id,
        "shard": shard_hex,
        "mode": mode,
    }
    if mode == "kr2":
        canonical["kr2_salt_domain"] = kr2_salt_domain_hex
        canonical["kr2_info_domain"] = kr2_info_domain_hex
    canonical.update({
        "ttl_hours": ttl_hours,
        "reason": reason,
        "publish_timestamp": publish_timestamp,
        "publish_nonce": publish_nonce,
    })
    return (b"orion-shard-v3-store-publish\n"
            + json.dumps(canonical, separators=(",", ":"), ensure_ascii=True).encode("ascii"))


def _v3_build_mode_fields(mode: str, kr2_salt_domain: Optional[bytes],
                          kr2_info_domain: Optional[bytes]) -> dict:
    """The store body's mode fields; refuses a missing or inconsistent mode."""
    if mode not in _V3_BUILD_MODES:
        raise ValueError("V3 shard publication requires the build mode: static or kr2")
    if mode == "static":
        if kr2_salt_domain is not None or kr2_info_domain is not None:
            raise ValueError("a static build has no KR2 HKDF domains")
        return {"mode": mode}
    if (not isinstance(kr2_salt_domain, bytes)
            or len(kr2_salt_domain) != _KR2_SALT_DOMAIN_SIZE
            or not isinstance(kr2_info_domain, bytes)
            or len(kr2_info_domain) != _KR2_INFO_DOMAIN_SIZE):
        raise ValueError("a launch-bound (kr2) publication needs its 20-byte KR2 salt "
                         "domain and 34-byte KR2 info domain")
    return {"mode": mode, "kr2_salt_domain": kr2_salt_domain.hex(),
            "kr2_info_domain": kr2_info_domain.hex()}


def _publication_mode(stage_path: str, options, launch_config) -> tuple:
    """(mode, kr2_salt_domain, kr2_info_domain) of a staged server-shard build.

    Read from the launch config the assembler wrote next to the staged file,
    which is exactly what a broker relays. Without one (hand-built artifacts
    with no variance) the stub keeps its placeholder KR2 domains.
    """
    staged = launch_config.load(stage_path)
    if staged is not None:
        if staged.mode == "kr2":
            return "kr2", staged.kr2_salt_domain, staged.kr2_info_domain
        return "static", None, None
    if getattr(options, "shard_release_pubkey_pem", None):
        try:
            from . import key_release_crypto
        except ImportError:                              # flat / frozen layout
            import key_release_crypto  # type: ignore
        return ("kr2", key_release_crypto.HKDF_SALT_DOMAIN,
                key_release_crypto.HKDF_INFO_DOMAIN)
    return "static", None, None


def _load_v3_publish_signer(signing_key_pem: str):
    """Load one local Ed25519 release key without ever serializing its bytes."""
    if not isinstance(signing_key_pem, str) or not signing_key_pem.strip():
        raise ValueError("V3 shard publication requires a local signing-key PEM path")
    path = os.path.abspath(signing_key_pem)
    if not os.path.isfile(path):
        raise ValueError("V3 shard publication signing-key PEM is unavailable")
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        with open(path, "rb") as pem_file:
            signer = serialization.load_pem_private_key(pem_file.read(), password=None)
    except Exception as exc:
        raise ValueError("V3 shard publication signing key could not be loaded") from exc
    if not isinstance(signer, Ed25519PrivateKey):
        raise ValueError("V3 shard publication key must be an Ed25519 private key")
    return signer


def _build_v3_publish_body(*, build_id: str, shard: bytes, ttl_hours: int,
                           reason: str, signing_key_pem: str, mode: str,
                           kr2_salt_domain: Optional[bytes] = None,
                           kr2_info_domain: Optional[bytes] = None) -> dict:
    """Return one short-lived, signed V3 storage request body.

    The private key signs only the canonical publication transcript.  The
    resulting proof contains a fresh nonce and timestamp, so it is neither a
    reusable bearer credential nor a substitute for the backend's KMS policy.
    ``mode`` is the build's server-shard mode ("static" or "kr2"); a kr2
    build also names its KR2 HKDF domains.
    """
    mode_fields = _v3_build_mode_fields(mode, kr2_salt_domain, kr2_info_domain)
    if not isinstance(reason, str) or not reason.strip() or len(reason.strip()) > 200:
        raise ValueError("V3 shard publication requires a bounded reason")
    reason = reason.strip()
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in reason):
        raise ValueError("V3 shard publication reason contains control characters")
    publish_timestamp = int(time.time())
    publish_nonce = secrets.token_urlsafe(32).rstrip("=")
    shard_hex = shard.hex()
    message = _v3_publish_message(
        build_id=build_id, shard_hex=shard_hex, mode=mode, ttl_hours=ttl_hours,
        reason=reason, publish_timestamp=publish_timestamp,
        publish_nonce=publish_nonce,
        kr2_salt_domain_hex=mode_fields.get("kr2_salt_domain"),
        kr2_info_domain_hex=mode_fields.get("kr2_info_domain"))
    signature = _load_v3_publish_signer(signing_key_pem).sign(message)
    return {
        "build_id": build_id,
        "shard": shard_hex,
        **mode_fields,
        "ttl_hours": ttl_hours,
        "reason": reason,
        "publish_timestamp": publish_timestamp,
        "publish_nonce": publish_nonce,
        "signature": base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii"),
    }


def _upload_shard(shard: bytes, *, build_id: str, url: str,
                  signing_key_pem: str, reason: str, mode: str,
                  kr2_salt_domain: Optional[bytes] = None,
                  kr2_info_domain: Optional[bytes] = None,
                  license_id: str = "", hwid_hash: str = "",
                  max_activations: int = 0, ttl_hours: int = 0,
                  allow_unpinned_host: bool = False,
                  pin_pem: Optional[str] = None,
                  progress: ProgressFn = None) -> dict:
    """Upload a build's server shard to the V3 Lambda gate.

    The shard is sent hex-encoded under the signing-stable SHA-256 PE content
    ``build_id``. An offline release signature controls build admission before
    storage; the server encrypts the accepted shard with its V3 KMS envelope. Customer,
    license, device-key, build, nonce, and binding-revision enforcement happens
    only at V3 grant time.  Old per-customer upload fields are rejected rather
    than silently ignored. ``mode`` ("static" or "kr2", with the KR2 HKDF
    domains for kr2) is signed into the publication; the server serves a kr2
    build only through ``/release`` and a static one only through ``/grant``.
    Returns ``{ok, build_id, expires_at}``. Raises on any
    non-success so the
    caller can delete the half-baked output (a shard that never reached the
    server leaves the packed binary permanently unrunnable).
    """
    build_id = _validate_build_id(build_id)
    if len(shard) != 32:
        raise ValueError("server shard must be exactly 32 bytes")
    _v3_build_mode_fields(mode, kr2_salt_domain, kr2_info_domain)
    if license_id or hwid_hash or max_activations:
        raise ValueError(
            "V3 shard storage is build-scoped; license, HWID, and activation "
            "limits belong to the authenticated grant path, not the upload")
    if ttl_hours < 0:
        raise ValueError("shard TTL must be non-negative")
    # --- HTTPS enforcement: never send the shard + Bearer token in cleartext --
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise ValueError(
            f"shard upload requires HTTPS, got {parsed.scheme!r} — "
            f"refusing to send shard over plaintext")
    # --- hostname pin: HARD-FAIL on an unexpected host ------------------------
    # A shard uploaded to the wrong host never reaches the real gate, so the
    # packed binary is keyed to a shard the server can never release -> a
    # permanent brick. Refuse rather than warn, unless explicitly allowed.
    if _SHARD_API_HOST and parsed.hostname != _SHARD_API_HOST:
        if not allow_unpinned_host:
            raise ValueError(
                f"shard upload host {parsed.hostname!r} does not match the pinned "
                f"{_SHARD_API_HOST!r}; refusing (a misrouted shard permanently "
                f"bricks the binary). Pass allow_unpinned_host / "
                f"--allow-unpinned-host to override for a staging host.")
        _emit(progress, f"WARNING: shard upload host {parsed.hostname!r} != "
                        f"pinned {_SHARD_API_HOST!r} (allowed by override)")

    endpoint = f"{parsed.scheme}://{parsed.netloc}/api/shard/v3/store"
    body = json.dumps(_build_v3_publish_body(
        build_id=build_id, shard=shard, ttl_hours=int(ttl_hours), reason=reason,
        signing_key_pem=signing_key_pem, mode=mode, kr2_salt_domain=kr2_salt_domain,
        kr2_info_domain=kr2_info_domain), separators=(",", ":"),
        ensure_ascii=True).encode("ascii")
    request_headers = {"Content-Type": "application/json"}
    req = urllib.request.Request(
        endpoint,
        data=body,
        headers=request_headers,
        method="POST",
    )
    # Pin the CA chain instead of trusting the whole system store (anti-MITM).
    try:
        with _open_shard_request(
                req, timeout=15,
                context=_make_pinned_context(pin_pem)) as resp:
            status = resp.status
            payload = resp.read(_MAX_SHARD_RESPONSE + 1)
            if len(payload) > _MAX_SHARD_RESPONSE:
                raise RuntimeError("shard upload response exceeds 64 KiB")
    except urllib.error.HTTPError as e:
        # The v2 server returns {"error": "..."} with a 4xx/5xx on failure.
        error_body = e.read(_MAX_SHARD_RESPONSE + 1)
        if len(error_body) > _MAX_SHARD_RESPONSE:
            error_detail = "error response exceeds 64 KiB"
        else:
            error_detail = _extract_error(error_body)
        raise RuntimeError(
            f"shard upload rejected: HTTP {e.code} "
            f"({error_detail})") from None
    except (OSError, TimeoutError) as e:
        # Never include request data in the exception: it contains the shard.
        raise RuntimeError(
            f"shard upload failed before a valid response: {type(e).__name__}"
        ) from None

    try:
        data = json.loads(payload)
    except (ValueError, TypeError):
        data = {}
    if status not in (200, 201) or not data.get("ok"):
        raise RuntimeError(
            f"shard upload failed: HTTP {status} "
            f"({data.get('error', 'unexpected response')})")
    returned_build_id = str(data.get("build_id", "")).strip().lower()
    if returned_build_id != build_id:
        raise RuntimeError(
            "shard upload returned a mismatched build_id; refusing to publish "
            "an artifact whose shard cannot be retrieved")
    return data


def _default_output_path(input_path: str) -> str:
    root, ext = os.path.splitext(input_path)
    return f"{root}.packed{ext}"


def _same_file_or_path(left: str, right: str) -> bool:
    """Return whether two paths identify the same file or canonical location."""
    try:
        if os.path.samefile(left, right):
            return True
    except (OSError, ValueError):
        pass
    canonical_left = os.path.normcase(os.path.realpath(os.path.abspath(left)))
    canonical_right = os.path.normcase(os.path.realpath(os.path.abspath(right)))
    return canonical_left == canonical_right


def detect_is_dll(input_path: str, display_path: Optional[str] = None) -> bool:
    """Auto-detect EXE vs DLL straight from the COFF Characteristics field.

    ``display_path`` names the file in messages when ``input_path`` is a
    private snapshot of it. A file too short to hold the headers is refused
    with a ``ValueError``, never a ``struct.error``.
    """
    shown = display_path or input_path
    with open(input_path, "rb") as f:
        header = f.read(0x40)
        if len(header) < 0x40 or header[:2] != b"MZ":
            raise ValueError(f"{shown} is not a PE file (no MZ header)")
        (e_lfanew,) = struct.unpack_from("<I", header, 0x3C)
        f.seek(e_lfanew)
        coff = f.read(24)
        if len(coff) < 24 or coff[:4] != b"PE\x00\x00":
            raise ValueError(f"{shown} is not a valid PE (no PE signature)")
        (characteristics,) = struct.unpack_from("<H", coff, 4 + 18)
    return bool(characteristics & _IMAGE_FILE_DLL)


def _validate_output_path(output_path: str, stub_path: Optional[str]) -> None:
    """Refuse output paths that cannot name the one file the pack publishes."""
    if output_path.endswith(("\\", "/")):
        raise ValueError(
            f"output path '{output_path}' ends in a path separator; give the "
            "packed file's name, not a folder")
    if os.path.isdir(output_path):
        raise ValueError(
            f"output path '{output_path}' is an existing folder; give the "
            "packed file's name")
    if ":" in os.path.splitdrive(os.path.abspath(output_path))[1]:
        raise ValueError(
            f"output path '{output_path}' names an NTFS alternate data stream "
            "(':' after the drive); give a plain file path")
    if stub_path and _same_file_or_path(stub_path, output_path):
        raise ValueError(
            "output resolves to the stub DLL; refusing to overwrite the stub")


def _make_output_dir(out_dir: str) -> list[str]:
    """``os.makedirs`` that returns the folders it created, deepest last."""
    created = []
    probe = out_dir
    while probe and not os.path.isdir(probe):
        created.append(probe)
        parent = os.path.dirname(probe)
        if parent == probe:
            break
        probe = parent
    os.makedirs(out_dir, exist_ok=True)
    return list(reversed(created))


def _remove_created_dirs(created: list[str]) -> None:
    """Remove folders a failed pack created, if they are still empty."""
    for folder in reversed(created):
        try:
            os.rmdir(folder)
        except OSError:
            break


def _user_facing_error(text: str, private_path: Optional[str],
                       user_path: str) -> str:
    """Name the user's input, not the private snapshot, in an error."""
    if not private_path:
        return text
    for private, public in ((private_path, user_path),
                            (repr(private_path)[1:-1], repr(user_path)[1:-1])):
        text = text.replace(private, public)
    return text


# Refusals whose message says everything; a traceback tail adds nothing.
_CLEAN_REFUSALS = (ValueError, FileNotFoundError)


def _warn_dropped_exports(parsed, warn: Callable[[str], None]) -> None:
    """An EXE's export table does not survive packing; say so.

    The table lies in encrypted section data, so the packed header cannot
    point at it (scanners would read garbage); the packed EXE exports
    nothing. Hosts that look symbols up in the main module (plugins linked
    against the EXE, GPU drivers reading NvOptimusEnablement, N-API addons)
    then fail."""
    names = int(getattr(parsed, "export_name_count", 0) or 0)
    functions = int(getattr(parsed, "export_function_count", 0) or 0)
    if names < 0 or functions < 0:
        what = "symbols"
    elif names:
        what = f"{names} symbol{'s' if names != 1 else ''}"
    elif functions:
        what = (f"{functions} symbol{'s' if functions != 1 else ''} "
                "by ordinal")
    else:
        return
    warn(f"this EXE exports {what}; the packed program does not export them, "
         "so plugins or drivers that look them up (e.g. NvOptimusEnablement) "
         "will not find them")


def _stat_identity(stat_result: os.stat_result) -> tuple[int, int, int, int]:
    """Return the file identity and mutation fields used by one pack."""
    return (
        int(stat_result.st_dev),
        int(stat_result.st_ino),
        int(stat_result.st_size),
        int(stat_result.st_mtime_ns),
    )


def _sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as source:
        while True:
            chunk = source.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _assert_source_unchanged(
        input_path: str,
        expected_identity: tuple[int, int, int, int],
        expected_sha256: str) -> None:
    """Fail publication if the path no longer names the snapshotted source."""
    before = _stat_identity(os.stat(input_path))
    if before != expected_identity:
        raise RuntimeError("source binary changed during packing; refusing publication")
    actual_sha256 = _sha256_file(input_path)
    after = _stat_identity(os.stat(input_path))
    if after != before or actual_sha256 != expected_sha256:
        raise RuntimeError("source binary changed during packing; refusing publication")


def _snapshot_source(input_path: str, directory: str) -> tuple[
        str, int, str, tuple[int, int, int, int]]:
    """Copy one opened source identity into a private per-pack snapshot."""
    snapshot_fd, snapshot_path = tempfile.mkstemp(
        prefix=f".{os.path.basename(input_path)}.",
        suffix=".source",
        dir=directory,
    )
    digest = hashlib.sha256()
    total = 0
    try:
        with os.fdopen(snapshot_fd, "wb") as snapshot, \
                open(input_path, "rb") as source:
            identity = _stat_identity(os.fstat(source.fileno()))
            while True:
                chunk = source.read(1024 * 1024)
                if not chunk:
                    break
                snapshot.write(chunk)
                digest.update(chunk)
                total += len(chunk)
            snapshot.flush()
            os.fsync(snapshot.fileno())
            if _stat_identity(os.fstat(source.fileno())) != identity:
                raise RuntimeError("source binary changed while it was being snapshotted")
        if total != identity[2]:
            raise RuntimeError("source binary size changed while it was being snapshotted")
        source_digest = digest.hexdigest()
        _assert_source_unchanged(input_path, identity, source_digest)
        return snapshot_path, total, source_digest, identity
    except Exception:
        try:
            os.remove(snapshot_path)
        except OSError:
            pass
        raise


_VIRTUALIZATION_GATE = "LETHE_ENABLE_EXPERIMENTAL_VIRTUALIZATION"


def _validate_virtualization_specs(
        specs: tuple[VirtualizationSpec, ...]) -> tuple[VirtualizationSpec, ...]:
    """Validate the immutable explicit allowlist before reading build inputs."""
    if not isinstance(specs, tuple):
        raise ValueError("virtualization_specs must be an immutable tuple")
    names: set[str] = set()
    starts: set[int] = set()
    ordered: list[VirtualizationSpec] = []
    for spec in specs:
        if not isinstance(spec, VirtualizationSpec):
            raise ValueError(
                "virtualization_specs entries must be VirtualizationSpec instances")
        if (not isinstance(spec.name, str) or not spec.name
                or len(spec.name) > 128 or "\0" in spec.name):
            raise ValueError("virtualization function names must be 1..128 characters")
        if (not isinstance(spec.rva, int) or isinstance(spec.rva, bool)
                or not isinstance(spec.size, int) or isinstance(spec.size, bool)
                or spec.rva < 0 or spec.size < 5
                or spec.rva + spec.size > 0x1_0000_0000):
            raise ValueError(
                f"invalid virtualization range for {spec.name!r}: "
                f"RVA 0x{spec.rva:X}, size {spec.size}")
        if not isinstance(spec.ranges, tuple) or not spec.ranges:
            raise ValueError("virtualization ranges must be a nonempty tuple")
        normalized_ranges = []
        for item in spec.ranges:
            if (not isinstance(item, tuple) or len(item) != 2
                    or not isinstance(item[0], int) or isinstance(item[0], bool)
                    or not isinstance(item[1], int) or isinstance(item[1], bool)
                    or item[0] < 0 or item[1] <= 0
                    or item[0] + item[1] > 0x1_0000_0000):
                raise ValueError(
                    f"invalid virtualization fragment range for {spec.name!r}")
            normalized_ranges.append(item)
        normalized_ranges.sort()
        if normalized_ranges != list(spec.ranges):
            raise ValueError(
                f"virtualization ranges for {spec.name!r} are not canonical")
        if (spec.rva, spec.size) not in normalized_ranges:
            raise ValueError(
                f"primary virtualization range for {spec.name!r} is not selected")
        for left_range, right_range in zip(
                normalized_ranges, normalized_ranges[1:]):
            if left_range[0] + left_range[1] > right_range[0]:
                raise ValueError(
                    f"virtualization fragment ranges overlap for {spec.name!r}")
        if spec.name in names or spec.rva in starts:
            raise ValueError(
                f"duplicate virtualization function {spec.name!r} or entry RVA")
        names.add(spec.name)
        starts.add(spec.rva)
        ordered.append(spec)

    ordered.sort(key=lambda item: item.rva)
    owned = sorted(
        (rva, size, spec)
        for spec in ordered
        for rva, size in spec.ranges
    )
    for left, right in zip(owned, owned[1:]):
        if left[0] + left[1] > right[0]:
            raise ValueError(
                "virtualization ranges overlap: "
                f"{left[2].name!r} and {right[2].name!r}")
    return tuple(ordered)


def _validate_virtualization_controls(
    options: PackOptions,
    specs: tuple[VirtualizationSpec, ...],
) -> tuple[
    tuple[VirtualizationGapAcknowledgement, ...],
    tuple[VirtualizationTailExitApproval, ...],
]:
    """Validate immutable proof acknowledgements before analyzing the PE."""

    gap_acknowledgements = getattr(
        options, "virtualization_gap_acknowledgements", ())
    tail_exit_approvals = getattr(
        options, "virtualization_tail_exit_approvals", ())
    acknowledge_indirect = getattr(
        options, "acknowledge_unproven_indirect_targets", False)
    if not isinstance(gap_acknowledgements, tuple):
        raise ValueError(
            "virtualization_gap_acknowledgements must be an immutable tuple")
    if not isinstance(tail_exit_approvals, tuple):
        raise ValueError(
            "virtualization_tail_exit_approvals must be an immutable tuple")
    if not isinstance(acknowledge_indirect, bool):
        raise ValueError(
            "acknowledge_unproven_indirect_targets must be boolean")

    if not specs:
        if gap_acknowledgements or tail_exit_approvals or acknowledge_indirect:
            raise ValueError(
                "virtualization proof acknowledgements require at least one "
                "selected function")
        return (), ()
    if acknowledge_indirect is not True:
        raise ValueError(
            "selected-function virtualization requires explicit acknowledgment "
            "that indirect and address-taken target closure is unproven")

    normalized_gaps = []
    seen_gaps = set()
    for acknowledgement in gap_acknowledgements:
        if not isinstance(acknowledgement, VirtualizationGapAcknowledgement):
            raise ValueError(
                "virtualization gap entries must be "
                "VirtualizationGapAcknowledgement instances")
        if (not isinstance(acknowledgement.rva, int)
                or isinstance(acknowledgement.rva, bool)
                or not isinstance(acknowledgement.size, int)
                or isinstance(acknowledgement.size, bool)
                or acknowledgement.rva <= 0
                or acknowledgement.size <= 0
                or acknowledgement.rva + acknowledgement.size
                > 0x1_0000_0000):
            raise ValueError(
                "virtualization gap must describe a nonempty uint32 RVA range")
        if (not isinstance(acknowledgement.rationale, str)
                or not acknowledgement.rationale.strip()
                or "\0" in acknowledgement.rationale):
            raise ValueError(
                "virtualization gap acknowledgement requires a nonempty rationale")
        identity = (acknowledgement.rva, acknowledgement.size)
        if identity in seen_gaps:
            raise ValueError("duplicate virtualization gap acknowledgement")
        seen_gaps.add(identity)
        normalized_gaps.append(acknowledgement)

    specs_by_rva = {spec.rva: spec for spec in specs}
    normalized_tails = []
    seen_tails = set()
    for approval in tail_exit_approvals:
        if not isinstance(approval, VirtualizationTailExitApproval):
            raise ValueError(
                "virtualization tail-exit entries must be "
                "VirtualizationTailExitApproval instances")
        rvas = (
            approval.function_rva,
            approval.instruction_rva,
            approval.target_rva,
        )
        if any(not isinstance(rva, int) or isinstance(rva, bool)
               or rva <= 0 or rva >= 0x1_0000_0000 for rva in rvas):
            raise ValueError(
                "virtualization tail-exit RVAs must be nonzero uint32 values")
        if (not isinstance(approval.rationale, str)
                or not approval.rationale.strip()
                or "\0" in approval.rationale):
            raise ValueError(
                "virtualization tail-exit approval requires a nonempty rationale")
        owner = specs_by_rva.get(approval.function_rva)
        if owner is None:
            raise ValueError(
                "virtualization tail-exit function RVA must name a selected "
                "function entry")
        # A function split into fragments (hot/cold, shrink-wrapped) can
        # leave through a tail call in any of its selected ranges; the
        # selection tool emits such approvals for --virtualize-all.
        if not any(start <= approval.instruction_rva < start + size
                   for start, size in owner.ranges):
            raise ValueError(
                "virtualization tail-exit instruction RVA must lie inside one "
                "of its selected function's ranges")
        identity = rvas
        if identity in seen_tails:
            raise ValueError("duplicate virtualization tail-exit approval")
        seen_tails.add(identity)
        normalized_tails.append(approval)

    return tuple(sorted(normalized_gaps)), tuple(sorted(normalized_tails))


def _load_virtualization_build(stub_path: str, require_block_runtime: bool = False):
    """Load one exact candidate stub and reconstruct its immutable opcode map.

    ``require_block_runtime`` additionally demands the manifest prove the
    stub was built with DVM_BLOCK_RUNTIME (the 'DVSB' v5 descriptor path)."""
    manifest_path = stub_path + ".manifest.json"
    try:
        with open(manifest_path, "r", encoding="utf-8-sig") as manifest_file:
            metadata = json.load(manifest_file)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(
            "experimental virtualization requires the adjacent fresh-build "
            f"manifest: {manifest_path}") from exc
    if not isinstance(metadata, dict):
        raise ValueError("virtualization stub manifest root must be an object")

    try:
        with open(stub_path, "rb") as stub_file:
            stub_bytes = stub_file.read()
    except OSError as exc:
        raise ValueError(f"cannot read virtualization stub: {stub_path}") from exc

    stub_sha256 = hashlib.sha256(stub_bytes).hexdigest()
    if metadata.get("schema") != 1:
        raise ValueError("virtualization stub manifest has an unsupported schema")
    if metadata.get("artifact") != os.path.basename(stub_path):
        raise ValueError("virtualization stub manifest names a different artifact")
    size_bytes = metadata.get("size_bytes")
    if isinstance(size_bytes, bool) or size_bytes != len(stub_bytes):
        raise ValueError("virtualization stub size does not match its manifest")
    manifest_hash = metadata.get("sha256")
    if (not isinstance(manifest_hash, str)
            or manifest_hash.lower() != stub_sha256):
        raise ValueError("virtualization stub SHA-256 does not match its manifest")

    seed_hex = metadata.get("dvm_shuffle_seed")
    if not isinstance(seed_hex, str) or not seed_hex:
        raise ValueError(
            "virtualization stub manifest lacks a nonempty dvm_shuffle_seed")
    try:
        shuffle_seed = bytes.fromhex(seed_hex)
    except ValueError as exc:
        raise ValueError(
            "virtualization stub dvm_shuffle_seed must be hexadecimal") from exc
    if len(shuffle_seed) != 32:
        raise ValueError(
            "virtualization stub dvm_shuffle_seed must encode exactly 32 bytes")
    rolling = metadata.get("dvm_rolling")
    if not isinstance(rolling, bool):
        raise ValueError("virtualization stub manifest dvm_rolling must be boolean")
    if metadata.get("dvm_paged_runtime") is not True:
        raise ValueError(
            "virtualization stub manifest does not prove authenticated paging runtime support"
        )
    if require_block_runtime and metadata.get("dvm_block_runtime") is not True:
        raise ValueError(
            "block-format virtualization requires a stub built with "
            "DVM_BLOCK_RUNTIME; the manifest does not prove block runtime support"
        )

    from daedalus import shuffle_opcodes
    from lifter import virtualization_plan

    shuffled = shuffle_opcodes.generate_shuffle(shuffle_seed)
    handler_variant_sha256 = metadata.get("dvm_handler_variant_sha256")
    if (
        not isinstance(handler_variant_sha256, str)
        or handler_variant_sha256 != shuffled["handler_variant_sha256"]
    ):
        raise ValueError(
            "virtualization handler variants do not match the build manifest"
        )
    mapping = {
        name: (
            wire,
            shuffle_opcodes.CANONICAL_OPCODES[name][1],
            shuffle_opcodes.CANONICAL_OPCODES[name][2],
        )
        for name, wire in shuffled["real_map"].items()
    }
    # Operand wire masks derive from the same recorded shuffle seed
    # (operand-encoding/v1 domain family). The manifest's optional
    # dvm_operand_masks_sha256 is provenance evidence: when present it must
    # match the re-derived table.
    operand_masks = shuffled["operand_masks"]
    manifest_masks_sha256 = metadata.get("dvm_operand_masks_sha256")
    if manifest_masks_sha256 is not None and (
        not isinstance(manifest_masks_sha256, str)
        or manifest_masks_sha256 != shuffled["operand_masks_sha256"]
    ):
        raise ValueError(
            "virtualization operand masks do not match the build manifest"
        )
    # The operand-stack value encoding derives from the same seed
    # (value-encoding/v1); dvm_value_mask_sha256 is the same kind of
    # provenance evidence: when present it must match the re-derived table.
    manifest_vmask_sha256 = metadata.get("dvm_value_mask_sha256")
    if manifest_vmask_sha256 is not None and (
        not isinstance(manifest_vmask_sha256, str)
        or manifest_vmask_sha256 != shuffled["value_mask_sha256"]
    ):
        raise ValueError(
            "virtualization value mask does not match the build manifest"
        )
    opcode_table = virtualization_plan.OpcodeTable.from_mapping(
        mapping, identity=f"stub-shuffle:{stub_sha256[:16]}",
        operand_masks=operand_masks)
    if opcode_table.sha256 != shuffled["mapping_sha256"]:
        raise ValueError("reconstructed virtualization opcode mapping is inconsistent")
    return (
        stub_bytes,
        stub_sha256,
        opcode_table,
        handler_variant_sha256,
        rolling,
    )


def _v1_excluded_runtime_flags(options: "PackOptions") -> int:
    """The requested runtime-hardening flags a v1 release build may not carry.

    Which ones that is follows ``container.V1_EXCLUDED_FLAGS``, so promoting a
    hardening row (``container.V1_PROMOTED_ROWS``) admits its option here
    without a second hard-coded list.
    """
    try:
        from . import container
    except ImportError:                              # flat / frozen layout
        import container  # type: ignore
    requested = 0
    for enabled, flag in (
        (options.anti_debug, container.FLAG_ANTIDEBUG),
        (options.memory_guard, container.FLAG_MEMGUARD),
        (options.memory_guard_evict, container.FLAG_MEMGUARD_EVICT),
        (options.memory_guard_bind, container.FLAG_MEMGUARD_BIND),
        (options.process_hardening, container.FLAG_PROCESS_HARDENING),
        (options.tamper_monitor, container.FLAG_TAMPER_MONITOR),
    ):
        if enabled:
            requested |= flag
    return requested & container.V1_EXCLUDED_FLAGS


_LIFT_VERIFICATION_MODES = ("auto", "required", "skip")


def _verify_lifts(parsed, specs, options, progress: ProgressFn,
                  warn: Callable[[str], None]):
    """Pack-time lift verification of the selected functions (1.1).

    Returns the report; raises LiftVerificationError (a divergence, or
    LiftVerificationInconclusive: a function no state could be compared for)
    or LiftVerificationUnavailable (no x64 reference engine, when the mode is
    "required" or the pack is a v1 release) to refuse the pack.
    """
    from lifter import lift_verify

    mode = getattr(options, "lift_verification", "auto")
    if getattr(options, "v1_release", False):
        # A release build may carry a virtualized function only once
        # pack-time lift verification proves it.
        if mode == "skip":
            raise ValueError(
                "--v1-release requires pack-time lift verification of every "
                "virtualized function; --skip-lift-verification is not allowed")
        mode = "required"
    if mode == "skip":
        warn("the virtualized functions were NOT verified at pack time "
             "(--skip-lift-verification): a mis-lift would fail in the packed "
             "program instead of refusing the pack")
        return lift_verify.not_run(
            "skipped by explicit opt-out (--skip-lift-verification)")
    states = getattr(options, "lift_verification_states",
                     lift_verify.DEFAULT_STATES)
    try:
        reference = lift_verify.load_reference()
    except lift_verify.LiftVerificationUnavailable:
        if mode == "required":
            raise
        warn("the virtualized functions were NOT verified at pack time: no x64 "
             "reference engine is installed (Unicorn, a GPL-2.0 development "
             "dependency Lethe never ships). Install the development "
             "dependency group to verify them, or pass "
             "--require-lift-verification to refuse such a pack")
        return lift_verify.not_run(
            "no x64 reference engine is installed (Unicorn, a GPL-2.0 "
            "development dependency); verification is optional for this pack "
            "(--require-lift-verification makes it mandatory)")
    _emit(progress, f"verifying {len(specs)} lifted function(s) against the "
                    f"original x64 ({reference.name} {reference.version}, "
                    f"{states} generated states each)")
    report = lift_verify.verify_selected_functions(
        parsed, specs, reference=reference, states=states,
        progress=(lambda line: _emit(progress, line)) if progress else None)
    summary = report.summary()
    _emit(progress,
          f"lift verification: {summary['verified']} of {summary['functions']} "
          f"function(s) verified, {summary['diverged']} diverged, "
          f"{summary['unverified']} unverified; covered "
          f"{summary['instructions_covered']}/{summary['instructions_total']} "
          f"instructions, {summary['blocks_covered']}/{summary['blocks_total']} "
          "blocks")
    lift_verify.require_verified(report)
    return report


def pack_file(input_path: str, options: PackOptions,
              progress: ProgressFn = None) -> PackResult:
    """Pack one PE. Returns a :class:`PackResult`; never raises past this boundary.

    ``perf_counter`` (monotonic) is used *only* for the elapsed measurement, so
    the timing never depends on wall-clock adjustments.
    """
    start = time.perf_counter()
    output_path: Optional[str] = None
    original_size = 0
    packed_size = 0
    build_id: Optional[str] = None
    stage_path: Optional[str] = None
    source_snapshot_path: Optional[str] = None
    created_dirs: list[str] = []
    published = False
    source_identity: Optional[tuple[int, int, int, int]] = None
    source_sha256: Optional[str] = None
    lift_report: Optional[dict] = None

    warnings: list[str] = []

    def _elapsed_ms() -> float:
        return (time.perf_counter() - start) * 1000.0

    def _warn(message: str) -> None:
        warnings.append(message)
        _emit(progress, f"WARNING: {message}")

    try:
        # --- input validation ------------------------------------------------
        if not os.path.isfile(input_path):
            raise FileNotFoundError(f"input not found: {input_path}")
        max_output_bytes = getattr(options, "max_output_bytes", None)
        if max_output_bytes is not None and (type(max_output_bytes) is not int or max_output_bytes < 0):
            raise ValueError("max_output_bytes must be a non-negative integer")

        virtualization_specs = _validate_virtualization_specs(
            getattr(options, "virtualization_specs", ()))
        virtualization_source_sha256 = getattr(options, "virtualization_source_sha256", None)
        if virtualization_source_sha256 is not None and not virtualization_specs:
            raise ValueError("a virtualization source hash requires selected functions")
        if options.v1_release and (
            _v1_excluded_runtime_flags(options) or options.server_shard
        ):
            raise ValueError("v1 requires experimental features off")
        if options.v1_release and virtualization_specs:
            # Promoted for v1 (approved opt-in): lifter-accepted functions in
            # either format, chosen or whole-program, each verified at pack
            # time (_verify_lifts), with the bundled stub when none is given.
            if not getattr(options, "stub_path", None):
                try:
                    from . import assemble as _bundled
                except ImportError:
                    import assemble as _bundled  # type: ignore
                options = replace(options, stub_path=_bundled._default_stub_path())
        if options.strict_dll_search and not options.process_hardening:
            raise ValueError(
                "strict DLL search refines process hardening; it requires "
                "process_hardening")
        virtualization_enabled = (
            os.environ.get(_VIRTUALIZATION_GATE) == "1"
            or bool(options.v1_release and virtualization_specs))
        if virtualization_specs and not virtualization_enabled:
            raise ValueError(
                "selected functions require the named experimental "
                "virtualization acknowledgment")
        if virtualization_enabled and not virtualization_specs:
            raise ValueError(
                "experimental virtualization acknowledgment requires at least "
                "one explicit function spec")
        if virtualization_specs and not getattr(options, "stub_path", None):
            raise ValueError(
                "experimental virtualization requires an explicit fresh stub_path")
        virtualization_gap_acknowledgements, virtualization_tail_exit_approvals = \
            _validate_virtualization_controls(options, virtualization_specs)
        lift_verification = getattr(options, "lift_verification", "auto")
        if lift_verification not in _LIFT_VERIFICATION_MODES:
            raise ValueError(
                f"lift_verification must be one of {_LIFT_VERIFICATION_MODES}")
        lift_states = getattr(options, "lift_verification_states", 14)
        if type(lift_states) is not int or not 1 <= lift_states <= 256:
            raise ValueError("lift_verification_states must be an integer 1..256")

        # --- shard config sanity (fail loud BEFORE we key anything) ----------
        # assemble.py XORs the server shard into the key whenever server_shard
        # is True. If we then have no URL + auth to upload that shard, the
        # packed binary is keyed to a shard that never reaches the server and is
        # permanently unrunnable -- with no error. Refuse up front.
        if getattr(options, "server_shard", False):
            _shard_url = getattr(options, "shard_url", None)
            _shard_signing_key = getattr(options, "shard_publish_signing_key_pem", None)
            _shard_reason = getattr(options, "shard_reason", None)
            if not _shard_url or not _shard_signing_key or not _shard_reason:
                raise ValueError(
                    "server_shard=True requires shard_url, shard_reason, and a local "
                    "V3 publication signing-key PEM — without them, the packed binary "
                    "would be permanently unrunnable (keyed to a shard that was never uploaded)")
            # v3 uses one shard per public release. Legacy caller fields are
            # deliberately ignored and never uploaded; the backend rejects a
            # per-customer build row.

        # --- lazy imports of the sibling builder modules --------------------
        # Imported here (not at module load) so the front-ends can import the
        # orchestrator even while the parallel modules are still landing, and so
        # a missing dependency surfaces as a clean PackResult error.
        try:
            from . import pe_analyze, payload, assemble, report, keyed_validation
            from . import launch_config
        except ImportError:                              # flat / frozen layout
            import launch_config       # type: ignore
            import pe_analyze          # type: ignore
            import payload             # type: ignore
            import assemble            # type: ignore
            import report              # type: ignore
            import keyed_validation    # type: ignore

        # --- resolve output + is_dll ----------------------------------------
        output_path = options.output_path or _default_output_path(input_path)
        if _same_file_or_path(input_path, output_path):
            raise ValueError(
                "input and output resolve to the same file; refusing to overwrite "
                "the source binary")
        stub_for_check = getattr(options, "stub_path", None)
        if not stub_for_check:
            try:
                stub_for_check = assemble._default_stub_path()
            except Exception:  # noqa: BLE001 - the assembler reports it later
                stub_for_check = None
        _validate_output_path(output_path, stub_for_check)
        out_dir = os.path.dirname(os.path.abspath(output_path))
        created_dirs = _make_output_dir(out_dir)

        # Parsers and the assembler consume one private snapshot. A concurrent
        # path replacement can no longer combine parsed bytes from one PE with
        # headers or exports reopened from another PE.
        (source_snapshot_path, original_size, source_sha256,
         source_identity) = _snapshot_source(input_path, out_dir)
        if virtualization_source_sha256 is not None and source_sha256 != virtualization_source_sha256:
            raise ValueError("selection source EXE SHA-256 mismatch; regenerate the selection")

        is_dll = options.is_dll
        if is_dll is None or options.v1_release:
            _emit(progress, "detecting PE type")
            is_dll = detect_is_dll(source_snapshot_path)
        eff = replace(options, is_dll=is_dll, output_path=output_path)
        if eff.variance is None:
            try:
                from . import variance as _variance_mod
            except ImportError:
                import variance as _variance_mod  # type: ignore
            eff = replace(eff, variance=_variance_mod.Variance.generate())
        if is_dll and eff.memory_guard:
            raise ValueError(
                "memory guard is unsupported for DLLs because loader-lock "
                "teardown cannot safely establish handler rundown")
        if is_dll and eff.process_hardening:
            raise ValueError(
                "process hardening is EXE-only and must not mutate a DLL host")
        if is_dll and eff.tamper_monitor:
            raise ValueError(
                "the runtime tamper monitor is EXE-only; a DLL cannot safely own "
                "its background worker thread under the loader lock")

        # --- 1. analyze ------------------------------------------------------
        _emit(progress, f"analyzing {os.path.basename(input_path)} "
                        f"({'DLL' if is_dll else 'EXE'})")
        # pe_analyze's public entry is analyze_pe(); tolerate an analyze() alias.
        _analyze = getattr(pe_analyze, "analyze_pe", None) or \
            getattr(pe_analyze, "analyze")
        # Messages that name the private snapshot are rewritten to name the
        # user's input in the handler below.
        parsed = _analyze(source_snapshot_path)

        # Data appended after the last section is read back by the program
        # itself (archives, installer payloads, launcher scripts). The packed
        # image does not carry it, so refuse unless the caller opts in to
        # appending it unchanged.
        overlay_size = int(getattr(parsed, "overlay_size", 0) or 0)
        keep_overlay = bool(getattr(eff, "keep_overlay", False))
        if overlay_size and not keep_overlay:
            raise ValueError(
                f"input carries {overlay_size:,} bytes of overlay data after its "
                "last section (for example an appended archive, installer "
                "payload, or launcher script); packing would drop it and break "
                "the program. Pass --keep-overlay to append it unchanged after "
                "the packed image. Overlay bytes are not encrypted, and only "
                "programs that locate them relative to the end of the file keep "
                "working.")
        coff_symbol_table_size = int(
            getattr(parsed, "coff_symbol_table_size", 0) or 0)
        if coff_symbol_table_size:
            _emit(progress, f"input COFF symbol and string tables "
                            f"({coff_symbol_table_size:,} B) are not carried "
                            "over; the packed output has no symbols")
        if getattr(parsed, "certificate_table_size", 0):
            _warn("the input is Authenticode-signed; the packed output is not "
                  "(the signature covers the original bytes), so sign the "
                  "packed output if it needs a signature")
        if not is_dll:
            _warn_dropped_exports(parsed, _warn)
        if getattr(parsed, "pdata_reordered", False):
            _emit(progress, "input exception table was not sorted by address; "
                            "the packed image registers a sorted copy")

        # Function virtualization is an explicit, experimental transform of the
        # analyzed original image. Its generated sections then flow through the
        # ordinary compression, encryption, assembly, and keyed-validation path.
        expected_stub_sha256 = None
        pack_master_key = None
        if virtualization_specs:
            from lifter import direct_control_flow, virtualization_plan
            try:
                from . import virtualize
            except ImportError:  # flat / frozen layout
                import virtualize  # type: ignore

            function_specs = tuple(
                virtualization_plan.FunctionSpec(
                    spec.name, spec.rva, spec.size, ranges=spec.ranges)
                for spec in virtualization_specs
            )
            proof = direct_control_flow.analyze_direct_control_flow(
                parsed,
                function_specs,
                tail_exit_policy=direct_control_flow.TailExitPolicy(tuple(
                    direct_control_flow.TailExitApproval(
                        approval.function_rva,
                        approval.instruction_rva,
                        approval.target_rva,
                        approval.rationale,
                    )
                    for approval in virtualization_tail_exit_approvals
                )),
                coverage_acknowledgements=tuple(
                    direct_control_flow.CoverageGapAcknowledgement(
                        acknowledgement.rva,
                        acknowledgement.size,
                        acknowledgement.rationale,
                    )
                    for acknowledgement in virtualization_gap_acknowledgements
                ),
                production=True,
            )
            _emit(
                progress,
                "virtualization control-flow proof: "
                f"{len(proof.direct_transfers)} direct transfer(s), "
                f"{len(proof.coverage_gaps)} coverage gap(s) "
                f"({len(proof.acknowledged_coverage_gaps)} acknowledged, "
                "not proven), "
                f"{len(proof.indirect_transfers)} indirect transfer(s) "
                "(closure unproven, acknowledged)",
            )
            _emit(
                progress,
                f"virtualizing {len(virtualization_specs)} explicitly selected "
                "function(s)",
            )
            (stub_bytes, expected_stub_sha256, opcode_table,
             handler_variant_sha256, rolling) = \
                _load_virtualization_build(
                    eff.stub_path,
                    require_block_runtime=bool(
                        getattr(eff, "use_block_vm", False)))
            if rolling:
                raise ValueError(
                    "production selected-function virtualization requires "
                    "authenticated bytecode paging; rolling stub builds are incompatible"
                )
            # Every selected function must agree with its original x64 on the
            # generated states before anything is materialized.
            try:
                lift_report = _verify_lifts(
                    parsed, function_specs, eff, progress, _warn).to_dict()
            except Exception as exc:
                report_object = getattr(exc, "report", None)
                if report_object is not None:
                    lift_report = report_object.to_dict()
                raise
            pack_master_key = secrets.token_bytes(payload.AES_KEY_LEN)
            materialized = virtualize.materialize_selected_functions(
                parsed,
                function_specs,
                stub_bytes=stub_bytes,
                opcode_table=opcode_table,
                expected_handler_variant_sha256=handler_variant_sha256,
                page_master_key=pack_master_key,
                # Temporary materializer compatibility gate. The proof above
                # covers decoded direct transfers only; executable gaps were
                # explicitly acknowledged and indirect closure remains unproven.
                acknowledge_no_interior_entries=True,
                rolling=False,
                rolling_seed=None,
                block_format=bool(getattr(eff, "use_block_vm", False)),
                markers=eff.variance,
            )
            parsed = materialized.parsed
            _emit(
                progress,
                f"virtualized {len(materialized.manifest.functions)} selected "
                "function(s)",
            )

        # --- 2. build payload (compress + encrypt + serialize metadata) ------
        _emit(progress, "building payload (compress + AES-256-GCM)")
        if pack_master_key is None:
            artifacts = payload.build_payload(parsed, eff)
        else:
            artifacts = payload.build_payload(
                parsed,
                eff,
                master_key=pack_master_key,
                paged_vm=True,
            )

        # --- 3. assemble the output PE (graft stub, patch PackInfo, write) ---
        # Always assemble into a unique sibling staging file. This preserves any
        # existing output until every local check and optional shard upload has
        # succeeded, and prevents concurrent packs from sharing a .pending path.
        _emit(progress, "assembling packed PE (grafting stub)")
        stage_fd, stage_path = tempfile.mkstemp(
            prefix=f".{os.path.basename(output_path)}.",
            suffix=".pending",
            dir=out_dir,
        )
        os.close(stage_fd)
        assembly_pins = (
            {"expected_stub_sha256": expected_stub_sha256}
            if expected_stub_sha256 is not None else {}
        )
        asm_result = assemble.build_output_pe(
            parsed, artifacts, stage_path, input_path=source_snapshot_path,
            options=eff,
            stub_path=eff.stub_path, **assembly_pins)

        if overlay_size and keep_overlay:
            overlay, _certificate_size = pe_analyze.extract_overlay(
                source_snapshot_path)
            if len(overlay) != overlay_size:
                raise RuntimeError("input overlay changed during packing")
            _emit(progress, f"appending {overlay_size:,} B of input overlay "
                            "unchanged (not encrypted)")
            with open(stage_path, "ab") as staged:
                staged.write(overlay)

        # Reject a corrupt, truncated, or unpopulated staged PE before deriving
        # an external identifier, uploading a shard, or replacing an existing
        # release. validate_packed() is deliberately non-executing and returns a
        # result object instead of raising for malformed artifacts.
        _emit(progress, "validating staged output")
        validation = report.validate_packed(
            stage_path,
            expected_magic=(eff.variance.pi_magic
                            if eff.variance is not None else None))
        if not validation.ok:
            raise RuntimeError(
                "staged output failed structural validation: "
                f"{validation.reason or 'unspecified validation failure'}")
        _emit(progress, validation.summary())

        # Structural validity alone cannot prove that the staged ciphertext is
        # authentic or that the emitted key/code-hash binding is runnable. Use
        # the builder-held artifacts and key for a non-executing cryptographic
        # round trip before an external side effect or publication occurs.
        _emit(progress, "authenticating staged payload")
        keyed = keyed_validation.validate_staged_output(
            stage_path, artifacts,
            server_shard=asm_result.server_shard,
            release_pubkey=assemble._load_release_pubkey(
                getattr(eff, "shard_release_pubkey_pem", None)),
            expected_stub_text_rva=getattr(
                asm_result, "stub_text_rva", None),
            expected_stub_text_size=getattr(
                asm_result, "stub_text_size", None),
            structural=validation,
        )
        if not keyed.ok:
            raise RuntimeError(
                "staged output failed keyed validation: "
                f"{keyed.reason or 'unspecified validation failure'}")
        _emit(progress, keyed.summary())

        packed_size = os.path.getsize(stage_path)
        if max_output_bytes is not None and packed_size > max_output_bytes:
            raise ValueError(
                f"packed output is {packed_size:,} bytes and exceeds the "
                f"{max_output_bytes:,}-byte output limit")

        # The shard gate and bootstrap use the same signing-stable PE content
        # ID. Compute it only after the complete artifact exists but before a
        # server shard is stored. Authenticode signing later preserves this ID.
        build_id = _pe_content_id(stage_path)

        # The staged artifact is internally consistent because it came from the
        # snapshot. Refuse to publish it under a source path that changed while
        # this pack was running.
        assert source_identity is not None and source_sha256 is not None
        _assert_source_unchanged(input_path, source_identity, source_sha256)

        # --- 3b. upload server shard if one was generated --------------------
        if (asm_result.server_shard and eff.shard_url
                and eff.shard_publish_signing_key_pem and eff.shard_reason):
            _emit(progress, "uploading server shard (V3 KMS gate)")
            try:
                build_mode, kr2_salt_domain, kr2_info_domain = _publication_mode(
                    stage_path, eff, launch_config)
                _upload_shard(asm_result.server_shard,
                              build_id=build_id,
                              url=eff.shard_url,
                              signing_key_pem=eff.shard_publish_signing_key_pem,
                              reason=eff.shard_reason,
                              mode=build_mode,
                              kr2_salt_domain=kr2_salt_domain,
                              kr2_info_domain=kr2_info_domain,
                              ttl_hours=eff.shard_ttl_hours,
                              allow_unpinned_host=getattr(eff, "allow_unpinned_host", False),
                              pin_pem=(eff.shard_pin_pem
                                       or os.environ.get("LETHE_SHARD_PIN_PEM")),
                              progress=progress)
            except Exception:
                # The staged binary is keyed to a shard that never reached the
                # server. The function-wide finally block removes it.
                _emit(progress, "shard upload failed; removing staged output")
                raise

        # Size plus structural and keyed validation happen before publication.
        # os.replace is atomic within this directory/filesystem.
        os.replace(stage_path, output_path)
        # A server-shard build's launch config (<exe>.vsg.json, written next to
        # the staged file) is published with it; any older one next to the
        # output belongs to a previous pack and would misdirect the broker.
        staged_config = launch_config.path_for(stage_path)
        if os.path.exists(staged_config):
            os.replace(staged_config, launch_config.path_for(output_path))
        elif os.path.exists(launch_config.path_for(output_path)):
            os.remove(launch_config.path_for(output_path))
        stage_path = None
        published = True
        asm_result.output_path = output_path

        # --- 4. results ------------------------------------------------------
        ratio = (packed_size / original_size) if original_size else 0.0
        _emit(progress, f"done: {packed_size:,} B "
                        f"({ratio * 100:.1f}% of original)")
        return PackResult(
            input_path=input_path, output_path=output_path, ok=True, error=None,
            original_size=original_size, packed_size=packed_size, ratio=ratio,
            elapsed_ms=_elapsed_ms(), build_id=build_id,
            warnings=tuple(warnings), lift_verification=lift_report)

    except Exception as exc:                             # never raise past here
        detail = _user_facing_error(
            f"{type(exc).__name__}: {exc}", source_snapshot_path, input_path)
        _emit(progress, f"FAILED: {detail}")
        # keep a compact traceback tail in the error for post-mortem in logs,
        # except for refusals, whose message is the whole story
        tb = traceback.format_exc(limit=4).strip().splitlines()
        error = (detail if len(tb) <= 1 or isinstance(exc, _CLEAN_REFUSALS)
                 else detail + "\n" + "\n".join(tb[-6:]))
        code = getattr(exc, "lethe_error_code", None)
        return PackResult(
            input_path=input_path, output_path=output_path, ok=False, error=error,
            original_size=original_size, packed_size=packed_size,
            ratio=0.0, elapsed_ms=_elapsed_ms(), build_id=build_id,
            error_code=code if isinstance(code, str) else None,
            lift_verification=lift_report)
    finally:
        if stage_path is not None:
            for leftover in (stage_path, launch_config.path_for(stage_path)):
                try:
                    os.remove(leftover)
                except OSError:
                    pass
        if source_snapshot_path is not None:
            try:
                os.remove(source_snapshot_path)
            except OSError:
                pass
        if not published:
            _remove_created_dirs(created_dirs)
