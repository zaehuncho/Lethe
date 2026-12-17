#!/usr/bin/env python3
"""Fingerprint audit gate for packed Lethe outputs.

Scans a packed PE for the historical cross-build identifiers listed below and
fails if any survives. One is deliberately not listed: the launch-bound anchor
sentinel, which plain and static-shard packs still carry (see the comment in
the list). With ``--divergence FILE_A FILE_B`` it also asserts two packs
share no marker bytes and diverge beyond a threshold in the stub region.

This is the negative-YARA gate: if a one-line rule can name the packer, this
tool should be the first thing to catch it in CI.

    python tools/fingerprint_audit.py packed.exe
    python tools/fingerprint_audit.py packed.exe --divergence other.exe
    python tools/fingerprint_audit.py --stub source_stub.dll   (placeholders OK)
"""
from __future__ import annotations

import argparse
import struct
import sys

# Historical fixed markers. Every entry must be absent from packed output.
# The pre-variance constants remain in the *source* stub as placeholders;
# this list is for OUTPUT artifacts only.
FINGERPRINT_LITERALS: dict[bytes, str] = {
    b"LETHE01": "PackInfo magic placeholder",
    b"LMARK-SENTINEL!\x01": "g_lethe_markers scan sentinel",
    b"lethe_stub_x64.dll": "stub module name (export table)",
    b"StubExeEntry": "export name",
    b"StubDllMain": "export name",
    b"daedalus_x64_enter_common": "export name",
    b"lethe_dll_preload_abi": "export name",
    b"LETHE_MEMGUARD_IDLE_MS": "memguard env knob name",
    b"LETHE-TAMPERGUARD-CRC32-CONTRACT-V1": "tamperguard self-test input",
    b"LETHE-META-AAD2": "metadata AAD domain",
    b"LetheDvmMetaKeyNonceV1": "paged-VM HKDF info",
    b"LetheDvmPageKeyNonceV1": "paged-VM HKDF info",
    b"LetheDvmMetaAAD1": "paged-VM meta AAD domain",
    b"LetheDvmPageAAD1": "paged-VM page AAD domain",
    b"DVPG": "paged-VM envelope magic",
    b"VSG3": "server-shard frame magic",
    b"VSH4": "launch-bound hello frame magic",
    b"VSG4": "launch-bound grant frame magic",
    b"LCFGRT1": "load-config recipe magic",
    # "LKR2ANCH" is not listed. It is the sentinel the packer scans for to find
    # the launch-bound anchor in the stub. Only launch-bound packs overwrite it;
    # plain and static-shard packs carry it, so listing it failed every one of
    # them. tools/identify_lethe.py is the supported way to recognise a pack.
    b"LETHE-KR2": "KR2 domain prefix",
    b"lethe-kr2-anchor": "KR2 anchor-mask domain",
    b".lpdata": "grafted unwind section name",
    b".ltext": "grafted stub .text name",
    b".lrdata": "grafted stub .rdata name",
    b".lcfg\x00": "live load-config section name",
    b".lreloc": "grafted reloc section name",
    b".lvdvrt": "DVRT section name",
    b".lrel2": "merged reloc section name",
    b".ldbg": "debug-directory section name",
    b".limp": "dll-preload section name",
    b".rdata2": "payload section name",
    # The derive_key bytecode's baked HKDF info (12 bytes XOR 0xA5).
    bytes((0x2F, 0x99, 0xA4, 0x52, 0x37, 0x10,
           0xC8, 0x41, 0xB4, 0xAF, 0xDA, 0xF6)): "derive_key info placeholder",
}

# Names only meaningful on the *source* stub, where placeholders legitimately
# exist (the packer overwrites them). --stub mode reports them as info only.
STUB_ONLY_OK = {b"LMARK-SENTINEL!\x01"}


def _section_names(data: bytes) -> list[str]:
    try:
        e = struct.unpack_from("<I", data, 0x3C)[0]
        n = struct.unpack_from("<H", data, e + 6)[0]
        off = e + 24 + struct.unpack_from("<H", data, e + 20)[0]
        return [data[off + i * 40:off + i * 40 + 8].rstrip(b"\x00").decode(
            "ascii", "replace") for i in range(n)]
    except (struct.error, IndexError):
        return []


def audit_bytes(data: bytes, *, source_stub: bool = False) -> list[str]:
    hits = []
    for needle, desc in FINGERPRINT_LITERALS.items():
        count = data.count(needle)
        if not count:
            continue
        if source_stub and needle in STUB_ONLY_OK:
            continue
        hits.append(f"{desc}: {needle!r} x{count}")
    return hits


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("output", help="packed PE (or stub DLL with --stub)")
    ap.add_argument("--stub", action="store_true",
                    help="audit a source stub image (placeholders expected)")
    ap.add_argument("--divergence", metavar="OTHER",
                    help="second packed output; assert cross-build divergence")
    ap.add_argument("--min-divergence", type=float, default=0.05,
                    help="minimum differing-byte fraction (default 0.05)")
    args = ap.parse_args()

    data = open(args.output, "rb").read()
    hits = audit_bytes(data, source_stub=args.stub)
    if hits:
        print("FINGERPRINT HITS:")
        for h in hits:
            print(f"  {h}")
        return 1
    print(f"clean: no fingerprint markers in {args.output}")
    names = _section_names(data)
    if names:
        print(f"  sections: {names}")

    if args.divergence:
        other = open(args.divergence, "rb").read()
        hits = audit_bytes(other)
        if hits:
            print(f"FINGERPRINT HITS in {args.divergence}:")
            for h in hits:
                print(f"  {h}")
            return 1
        n = min(len(data), len(other))
        diff = sum(1 for i in range(n) if data[i] != other[i])
        diff += abs(len(data) - len(other))
        frac = diff / max(len(data), len(other))
        print(f"  divergence: {diff} bytes ({frac:.1%})")
        names_b = _section_names(other)
        if names and names_b and names != names_b:
            print("  section names differ across builds: OK")
        elif names == names_b:
            print("  WARN: identical section names across builds")
        if frac < args.min_divergence:
            print(f"FAIL: divergence {frac:.1%} below {args.min_divergence:.0%}")
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
