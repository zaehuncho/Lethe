#!/usr/bin/env python3
"""Say whether a PE file was packed by Lethe.

Lethe output is meant to be recognisable. This is the project's own identifier
for it: analysts, incident responders and security vendors can use it to tell
that a file is a Lethe pack and which stub build produced it, and then judge
the file by who signed it. docs/IDENTIFYING_LETHE_OUTPUT.md describes each
check and how it was measured.

    python tools/identify_lethe.py file.exe [more.exe ...]
    python tools/identify_lethe.py --json file.exe

Exit status: 0 if every file given is Lethe output ("lethe" or
"likely-lethe"), 1 if at least one is not, 2 on a usage or read error.

The checks read only the file. Nothing is executed and no key is needed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import struct
import sys
import zlib

# --- The marker block (stub/src/markers.h, packer/variance.py) --------------
# Every pack carries one 384-byte LetheMarkers block in a writable section of
# the grafted stub. Its values are random per pack, but two things hold in
# every pack: the ABI word, and a CRC-32 the stub checks against itself.
# tests/test_identify_and_leak_audit.py reads these fields out of a block the
# packer itself generates, so a format change that moves them fails the tests.
MARKERS_SIZE = 384
MARKERS_ABI_OFFSET = 16
MARKERS_ABIS = (2,)                 # LETHE_MARKERS_ABI values this tool knows
MARKERS_TG_INPUT_OFFSET = 238
MARKERS_TG_INPUT_LEN = 35
MARKERS_TG_KAT_OFFSET = MARKERS_TG_INPUT_OFFSET + MARKERS_TG_INPUT_LEN   # 273
# In a stub image that has not been packed yet the block still starts with the
# packer's scan sentinel; in a pack those 16 bytes are random.
MARKERS_SENTINEL = b"LMARK-SENTINEL!\x01"
# hkdf_codehash, 12 bytes at +28. The packer also writes it, XORed with 0xA5,
# into the stub's code (the derive-key program's HKDF info), so that copy is
# the one part of the stub's code that differs from pack to pack.
MARKERS_CODEHASH_OFFSET = 28
MARKERS_CODEHASH_LEN = 12
DERIVE_INFO_XOR = 0xA5

# --- The identity record (packer/identity_record.py) -----------------------
# Every pack written since record version 1 carries a 64-byte record at file
# offset 0x80: magic, versions, kind and the packer version, with a CRC-32.
# It is a label, not proof: anyone can copy it. This is a standalone copy of
# the packer's parser; tests/test_identity_record.py keeps the two in step.
RECORD_OFFSET = 0x80
RECORD_SIZE = 0x40
RECORD_MAGIC = b"LETHE-ID"
RECORD_VERSIONS = (1,)
RECORD_KINDS = {1: "exe", 2: "dll"}



def _tg_kat32(tg_input: bytes) -> int:
    """g_lethe_markers.tg_kat for ``tg_input``: SHA256(key16 || len64le ||
    msg)[0:4] little-endian, key16 = tg_input[:16] (packer.variance
    tamperguard_kat32, kept standalone so this tool imports nothing)."""
    key, msg = tg_input[:16], tg_input[16:]
    digest = hashlib.sha256(key + len(msg).to_bytes(8, "little") + msg).digest()
    return int.from_bytes(digest[:4], "little")
def parse_identity_record(data: bytes) -> dict | None:
    """The identity record's fields, or None when there is no valid one."""
    blob = data[RECORD_OFFSET:RECORD_OFFSET + RECORD_SIZE]
    if len(blob) < RECORD_SIZE or blob[:8] != RECORD_MAGIC:
        return None
    rversion, rsize, fmt, kind = struct.unpack_from("<HHHH", blob, 8)
    version = blob[16:32].rstrip(b"\0")
    if (rversion not in RECORD_VERSIONS or rsize != RECORD_SIZE
            or kind not in RECORD_KINDS or any(blob[32:60])
            or not version or b"\0" in version
            or struct.unpack_from("<I", blob, 60)[0] != zlib.crc32(blob[:60]) & 0xFFFFFFFF):
        return None
    return {"record_version": rversion, "container_format": fmt,
            "kind": RECORD_KINDS[kind],
            "packer_version": version.decode("ascii", "replace")}


# --- Section characteristics ------------------------------------------------
SCN_CNT_CODE = 0x00000020
SCN_CNT_INITIALIZED_DATA = 0x00000040
SCN_CNT_UNINITIALIZED_DATA = 0x00000080
SCN_MEM_EXECUTE = 0x20000000
SCN_MEM_READ = 0x40000000
SCN_MEM_WRITE = 0x80000000

# Per-pack section names are "." followed by seven characters of [a-z0-9]
# (packer/variance.py, _SECTION_ALPHABET).
_DRAWN_NAME = re.compile(r"^\.[a-z0-9]{7}$")
_MAX_SECTIONS = 96
_MAX_MARKER_CANDIDATES = 200_000     # per file
_ENTROPY_SAMPLE = 1 << 20            # bytes of a section looked at

STRUCTURE_CHECKS = (
    "placeholder_sections",
    "drawn_section_names",
    "entry_in_drawn_code_section",
    "ciphertext_section",
)
STRUCTURE_THRESHOLD = 3             # of the four, when no marker block is found
MARKER_MIN_STRUCTURE = 2            # of the four, for a marker block to mean "pack"


class NotPE(ValueError):
    """The file is not a PE image this tool can read."""


def _entropy(blob: bytes) -> float:
    """Bits per byte, over at most the first _ENTROPY_SAMPLE bytes."""
    blob = blob[:_ENTROPY_SAMPLE]
    if not blob:
        return 0.0
    total = len(blob)
    counts = (blob.count(bytes((value,))) for value in range(256))
    return -sum(c / total * math.log2(c / total) for c in counts if c)


def parse_pe(data: bytes) -> dict:
    """The few header facts the checks need. Raises NotPE on anything else."""
    try:
        if data[:2] != b"MZ":
            raise NotPE("no MZ header")
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
            raise NotPE("no PE signature")
        coff = e_lfanew + 4
        machine, nsec = struct.unpack_from("<HH", data, coff)
        opt_size = struct.unpack_from("<H", data, coff + 16)[0]
        opt = coff + 20
        magic = struct.unpack_from("<H", data, opt)[0]
        if magic != 0x20B:
            raise NotPE("not a PE32+ image")
        entry_rva = struct.unpack_from("<I", data, opt + 16)[0]
        if not 0 < nsec <= _MAX_SECTIONS:
            raise NotPE("unreasonable section count")
        table = opt + opt_size
        sections = []
        for i in range(nsec):
            off = table + i * 40
            name = data[off:off + 8].rstrip(b"\0").decode("ascii", "replace")
            vsize, va, rsize, rptr = struct.unpack_from("<IIII", data, off + 8)
            chars = struct.unpack_from("<I", data, off + 36)[0]
            if rsize and rptr + rsize > len(data):
                rsize = max(0, len(data) - rptr)
            sections.append({"name": name, "va": va, "vsize": vsize,
                             "rptr": rptr, "rsize": rsize, "chars": chars})
    except struct.error as exc:
        raise NotPE(f"truncated header: {exc}") from None
    return {"machine": machine, "entry_rva": entry_rva, "sections": sections}


def find_marker_block(data: bytes, sections: list[dict]) -> int | None:
    """File offset of a LetheMarkers block, or None.

    A block is accepted when its ABI word is one this tool knows and the
    CRC-32 of its 35-byte self-test input equals the stored value. The stub's
    tamper monitor checks that input against that CRC when it is enabled. A
    pack whose pair has been broken is left to the layout checks.
    """
    tried = 0
    for sec in sections:
        if not sec["chars"] & SCN_MEM_WRITE or sec["rsize"] < MARKERS_SIZE:
            continue
        blob = data[sec["rptr"]:sec["rptr"] + sec["rsize"]]
        for abi in MARKERS_ABIS:
            needle = struct.pack("<I", abi)
            pos = blob.find(needle)
            while pos >= 0 and tried < _MAX_MARKER_CANDIDATES:
                start = pos - MARKERS_ABI_OFFSET
                if start >= 0 and start + MARKERS_SIZE <= len(blob):
                    tg_input = blob[start + MARKERS_TG_INPUT_OFFSET:
                                    start + MARKERS_TG_KAT_OFFSET]
                    stored = struct.unpack_from(
                        "<I", blob, start + MARKERS_TG_KAT_OFFSET)[0]
                    # tg_kat is the stub's integrity-MAC known answer over
                    # tg_input (key = first 16 bytes, message = the rest);
                    # require a non-trivial input so padding cannot pass.
                    if (len(set(tg_input)) > 4
                            and _tg_kat32(tg_input) == stored):
                        return sec["rptr"] + start
                tried += 1
                pos = blob.find(needle, pos + 1)
    return None


def _entry_section(pe: dict) -> dict | None:
    entry = pe["entry_rva"]
    for sec in pe["sections"]:
        if sec["va"] <= entry < sec["va"] + max(sec["vsize"], sec["rsize"]):
            return sec
    return None


def structure_checks(data: bytes, pe: dict) -> dict[str, bool]:
    """Four layout properties of a Lethe pack (docs/IDENTIFYING_LETHE_OUTPUT.md).

    Most packs have all four. Each can be absent from a real pack, which is
    why the verdict asks for three.
    """
    secs = pe["sections"]
    entry_sec = _entry_section(pe)
    entry_index = secs.index(entry_sec) if entry_sec is not None else len(secs)

    # 1. The original program's sections are kept as empty, writable,
    #    uninitialised placeholders at their original addresses, ahead of the
    #    grafted stub. The stub fills them in at start-up.
    placeholders = any(
        s["rsize"] == 0 and s["vsize"] > 0
        and s["chars"] & SCN_CNT_UNINITIALIZED_DATA and s["chars"] & SCN_MEM_WRITE
        for s in secs[:entry_index])

    # 2. The grafted stub's and the payload's section names are drawn per pack.
    drawn_names = sum(1 for s in secs if _DRAWN_NAME.match(s["name"])) >= 3

    # 3. Execution starts in the grafted stub: a drawn-name executable section.
    entry_in_drawn = bool(entry_sec is not None
                          and _DRAWN_NAME.match(entry_sec["name"])
                          and entry_sec["chars"] & SCN_MEM_EXECUTE
                          and entry_sec["rsize"])

    # 4. The encrypted payload follows the stub: read-only initialised data
    #    that looks random. It is usually the last section.
    ciphertext = False
    for sec in secs[entry_index + 1:]:
        if (sec["rsize"] >= 256 and sec["chars"] & SCN_CNT_INITIALIZED_DATA
                and not sec["chars"] & (SCN_MEM_WRITE | SCN_MEM_EXECUTE)
                and _entropy(data[sec["rptr"]:sec["rptr"] + sec["rsize"]]) > 7.5):
            ciphertext = True
            break

    return {
        "placeholder_sections": placeholders,
        "drawn_section_names": drawn_names,
        "entry_in_drawn_code_section": entry_in_drawn,
        "ciphertext_section": ciphertext,
    }


def _stub_code_section(pe: dict) -> dict | None:
    """The section holding the stub's code: where execution starts in a pack;
    in the stub DLL, which has no entry point, its first code section."""
    sec = _entry_section(pe)
    if sec is not None and sec["rsize"] and sec["chars"] & SCN_MEM_EXECUTE:
        return sec
    if pe["entry_rva"]:
        return None
    return next((s for s in pe["sections"]
                 if s["rsize"] and s["chars"] & SCN_MEM_EXECUTE), None)


def stub_build_id(data: bytes, pe: dict, marker: int | None) -> str | None:
    """SHA-256 of the section holding the stub's code, with the one per-pack
    value in it zeroed.

    The stub's code is the same in every pack made with one stub build, apart
    from the HKDF info the packer writes into it, so this names the stub's
    code and with it the Lethe release. The same value comes out of the stub
    DLL itself, so a pack can be matched to the stub that made it. Only the
    code section is hashed: two stubs that differ only in data share an id.
    Without a marker block the per-pack value cannot be located and no id is
    given.
    """
    if marker is None:
        return None
    codehash = data[marker + MARKERS_CODEHASH_OFFSET:
                    marker + MARKERS_CODEHASH_OFFSET + MARKERS_CODEHASH_LEN]
    per_pack = bytes(b ^ DERIVE_INFO_XOR for b in codehash)
    sec = _stub_code_section(pe)
    if sec is None:
        return None
    size = min(sec["vsize"] or sec["rsize"], sec["rsize"])
    code = data[sec["rptr"]:sec["rptr"] + size]
    return hashlib.sha256(code.replace(per_pack, bytes(len(per_pack)))).hexdigest()


def identify(data: bytes) -> dict:
    """Classify one file's bytes. Never raises on malformed input."""
    result = {"verdict": "not-lethe", "pe": False, "artifact": None,
              "marker_block_offset": None, "structure": {}, "structure_score": 0,
              "stub_build_id": None, "identity_record": None, "reason": ""}
    try:
        pe = parse_pe(data)
    except NotPE as exc:
        result["reason"] = str(exc)
        return result
    result["pe"] = True
    marker = find_marker_block(data, pe["sections"])
    record = parse_identity_record(data)
    structure = structure_checks(data, pe)
    score = sum(structure.values())
    total = len(STRUCTURE_CHECKS)
    result.update(marker_block_offset=marker, structure=structure,
                  structure_score=score, identity_record=record)
    if marker is not None and data[marker:marker + len(MARKERS_SENTINEL)] == MARKERS_SENTINEL:
        result["verdict"] = "lethe"
        result["artifact"] = "stub-image"
        result["reason"] = ("an unpacked Lethe marker block (the packer's sentinel is "
                            "still in it): the stub DLL, or a program built from the "
                            "stub's sources")
    elif record is not None and score >= MARKER_MIN_STRUCTURE:
        result["verdict"] = "lethe"
        result["artifact"] = "pack"
        evidence = f"{score} of {total} layout checks"
        if marker is not None:
            evidence = "a marker block and " + evidence
        result["reason"] = (f"Lethe identity record (packer {record['packer_version']}, "
                            f"{record['kind']}, container format {record['container_format']}) "
                            f"backed by {evidence}")
    elif marker is not None and score >= MARKER_MIN_STRUCTURE:
        result["verdict"] = "lethe"
        result["artifact"] = "pack"
        result["reason"] = (f"marker block with a valid self-check; {score} of {total} layout "
                            "checks (no identity record: a pack from before record version 1, "
                            "or one whose header was rewritten)")
    elif score >= STRUCTURE_THRESHOLD:
        result["verdict"] = "likely-lethe"
        result["artifact"] = "pack"
        result["reason"] = (f"{score} of {total} layout checks, no marker block "
                            "(damaged or altered pack?)")
    elif record is not None:
        result["reason"] = (f"a Lethe identity record is present, but only {score} of {total} "
                            "layout checks hold: the record was copied into a file Lethe did "
                            "not pack")
    elif marker is not None:
        result["reason"] = (f"a marker block is present, but only {score} of {total} "
                            "layout checks hold: not a pack")
    else:
        result["reason"] = f"no marker block; {score} of {total} layout checks"
    if result["artifact"] is not None:
        result["stub_build_id"] = stub_build_id(data, pe, marker)
    return result


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("files", nargs="+", help="PE files to check")
    ap.add_argument("--json", action="store_true", help="one JSON object per line")
    args = ap.parse_args(argv)

    all_lethe = True
    unreadable = False
    for path in args.files:
        try:
            with open(path, "rb") as handle:
                data = handle.read()
        except OSError as exc:
            print(f"{path}: cannot read: {exc}", file=sys.stderr)
            unreadable = True
            continue
        result = identify(data)
        all_lethe = all_lethe and result["verdict"] != "not-lethe"
        if args.json:
            print(json.dumps({"file": path, **result}, sort_keys=True))
            continue
        line = f"{path}: {result['verdict']} ({result['reason']})"
        if result["stub_build_id"]:
            line += f"; stub build {result['stub_build_id'][:16]}"
        print(line)
    if unreadable:
        return 2
    return 0 if all_lethe else 1


if __name__ == "__main__":
    sys.exit(main())
