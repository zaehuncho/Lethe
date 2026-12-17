#!/usr/bin/env python3
"""Check that a packed file does not give away the program it protects.

Given the original program and its packed output, this looks for the
original's own content in the packed file, read as an attacker without the
key would read it:

  content (always a failure)
    - bytes of the original's sections stored in the clear;
    - the original's strings (ASCII and UTF-16) in the clear;
    - an overlay, such as a COFF symbol table, appended unchanged.

  public by design (reported, never a failure)
    Data Windows has to read before the stub runs, which the packer therefore
    keeps readable:
    - the Control Flow Guard tables, the volatile metadata tables and the
      dynamic value relocation table named by the load config;
    - a DLL's export directory;
    - import names that the packed file's own import table carries (a packed
      DLL keeps the original's static imports so the loader can resolve them).

  metadata (reported; a failure only with --strict)
    - the original's link timestamp copied into the packed header;
    - the original's section names kept in the packed section table;
    - the original's linker version copied into the packed header.

The metadata items are the header half of red-team findings RR-23 and RR-26.
They are known to be present today, which is why they fail only with --strict.

    python tools/payload_leak_audit.py original.exe packed.exe --stub lethe_stub_x64.dll
    python tools/payload_leak_audit.py original.exe packed.exe --stub ... --strict --json

Exit status: 0 clean, 1 content leak, 3 metadata leak (with --strict only),
2 on a usage or read error.

Pass --stub. A program and the stub usually share compiler runtime; anything
also present in the stub is not counted. A string that is exactly the name of
one of the packed file's own imports is not counted either.

Not counted, on purpose: the resource section (stored readable so that
Explorer and the loader can use icons, version info and the manifest), and
header values the loader needs unchanged.

Limits are listed in docs/IDENTIFYING_LETHE_OUTPUT.md. The check is sampled,
and its run time grows with (number of searches) x (size of the packed file).
"""
from __future__ import annotations

import argparse
import json
import re
import struct
import sys

WINDOW = 24                 # bytes of original content searched for at a time
MAX_WINDOWS = 4096          # per section; spread evenly over the section
MIN_DISTINCT = 12           # skip windows that are padding or fill
MIN_STRING = 10             # characters
MIN_OVERLAY = 8             # bytes; a shorter overlay is searched for whole
OVERLAY_HEAD = 4096         # bytes of an overlay searched for whole
# Header values every MSVC/clang-cl image has unless the program sets them.
DEFAULT_HEADER = {"image_version": (0, 0), "win32_version": 0,
                  "os_version": (6, 0), "subsystem_version": (6, 0),
                  "stack": (0x100000, 0x1000), "heap": (0x100000, 0x1000)}
MAX_SEARCHES = 20000        # windows plus strings, over the whole file
MAX_WINDOW_SEARCHES = 12000 # of those, at most this many are windows
DIR_EXPORT = 0
DIR_IMPORT = 1
DIR_RESOURCE = 2
DIR_LOAD_CONFIG = 10

# IMAGE_LOAD_CONFIG_DIRECTORY64 (the same offsets packer/cfg_preservation.py
# uses). Each guard table entry is a 4-byte RVA plus the number of metadata
# bytes held in the top nibble of GuardFlags.
_LCFG_GUARD_FLAGS = 0x90
_LCFG_GUARD_TABLES = (
    (0x80, 0x88, "GuardCF function table"),
    (0xA0, 0xA8, "GuardCF address-taken IAT table"),
    (0xB0, 0xB8, "GuardCF long-jump target table"),
    (0x108, 0x110, "GuardEH continuation table"),
)
_LCFG_DVRT_OFFSET = 0xE0            # u32 offset within a section
_LCFG_DVRT_SECTION = 0xE4           # u16, 1-based section index
_LCFG_VOLATILE_METADATA = 0x100     # VA of IMAGE_VOLATILE_METADATA

_ASCII = re.compile(rb"[\x20-\x7e]{%d,}" % MIN_STRING)
_UTF16 = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % MIN_STRING)


class NotPE(ValueError):
    pass


def parse_pe(data: bytes) -> dict:
    try:
        if data[:2] != b"MZ":
            raise NotPE("no MZ header")
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
            raise NotPE("no PE signature")
        coff = e_lfanew + 4
        nsec = struct.unpack_from("<H", data, coff + 2)[0]
        timestamp = struct.unpack_from("<I", data, coff + 4)[0]
        opt_size = struct.unpack_from("<H", data, coff + 16)[0]
        opt = coff + 20
        magic = struct.unpack_from("<H", data, opt)[0]
        if magic not in (0x10B, 0x20B):
            raise NotPE("unknown optional-header magic")
        pe32plus = magic == 0x20B
        linker = (data[opt + 2], data[opt + 3])
        header = {}
        if pe32plus:
            header = {
                "os_version": struct.unpack_from("<HH", data, opt + 0x28),
                "image_version": struct.unpack_from("<HH", data, opt + 0x2C),
                "subsystem_version": struct.unpack_from("<HH", data, opt + 0x30),
                "win32_version": struct.unpack_from("<I", data, opt + 0x34)[0],
                "stack": struct.unpack_from("<QQ", data, opt + 0x48),
                "heap": struct.unpack_from("<QQ", data, opt + 0x58),
            }
        image_base = (struct.unpack_from("<Q", data, opt + 24)[0] if pe32plus
                      else struct.unpack_from("<I", data, opt + 28)[0])
        dir_base = opt + (112 if pe32plus else 96)
        ndirs = struct.unpack_from("<I", data, dir_base - 4)[0]
        dirs = [struct.unpack_from("<II", data, dir_base + i * 8)
                for i in range(min(ndirs, 16))]
        if not 0 < nsec <= 96:
            raise NotPE("unreasonable section count")
        table = opt + opt_size
        sections = []
        end_of_image = table + nsec * 40
        for i in range(nsec):
            off = table + i * 40
            name = data[off:off + 8].rstrip(b"\0").decode("ascii", "replace")
            vsize, va, rsize, rptr = struct.unpack_from("<IIII", data, off + 8)
            if rptr >= len(data):
                rsize = 0
            elif rptr + rsize > len(data):
                rsize = len(data) - rptr
            sections.append({"name": name, "va": va, "vsize": vsize,
                             "rptr": rptr, "rsize": rsize})
            if rsize:
                end_of_image = max(end_of_image, rptr + rsize)
    except (struct.error, IndexError) as exc:
        raise NotPE(f"truncated header: {exc}") from None
    return {"timestamp": timestamp, "linker": linker, "header": header, "dirs": dirs,
            "sections": sections, "overlay_offset": end_of_image,
            "pe32plus": pe32plus, "image_base": image_base}


def _distinctive_header(header: dict) -> dict:
    """Header fields whose value is not the toolchain default, formatted."""
    found = {}
    for field, value in header.items():
        if value == DEFAULT_HEADER.get(field) or not any(
                value if isinstance(value, tuple) else (value,)):
            continue
        if isinstance(value, tuple) and field.endswith("version"):
            found[field] = f"{value[0]}.{value[1]}"
        elif isinstance(value, tuple):
            found[field] = f"reserve {value[0]:#x} commit {value[1]:#x}"
        else:
            found[field] = f"{value:#x}"
    return found


def _rva_to_offset(pe: dict, rva: int) -> int | None:
    for sec in pe["sections"]:
        if sec["rsize"] and sec["va"] <= rva < sec["va"] + sec["rsize"]:
            return sec["rptr"] + (rva - sec["va"])
    return None


def _u32(data: bytes, off: int | None) -> int | None:
    if off is None or off < 0 or off + 4 > len(data):
        return None
    return struct.unpack_from("<I", data, off)[0]


def _u64(data: bytes, off: int | None) -> int | None:
    if off is None or off < 0 or off + 8 > len(data):
        return None
    return struct.unpack_from("<Q", data, off)[0]


def _cstr_span(data: bytes, off: int | None, limit: int = 512) -> tuple[int, int] | None:
    if off is None or not 0 <= off < len(data):
        return None
    end = data.find(b"\0", off, off + limit)
    return off, (end if end >= 0 else min(off + limit, len(data)))


def import_table(data: bytes, pe: dict) -> tuple[set[bytes], list[tuple[int, int]]]:
    """Names in a PE's own import table, and the file ranges the table occupies.

    The walk is bounded: at most 512 descriptors and 8192 entries each.
    """
    names: set[bytes] = set()
    spans: list[tuple[int, int]] = []
    if len(pe["dirs"]) <= DIR_IMPORT or not pe["dirs"][DIR_IMPORT][0]:
        return names, spans
    off = _rva_to_offset(pe, pe["dirs"][DIR_IMPORT][0])
    for _ in range(512):
        if off is None or off + 20 > len(data):
            break
        ilt, _ts, _fwd, name_rva, iat = struct.unpack_from("<IIIII", data, off)
        if not (ilt or name_rva or iat):
            break
        spans.append((off, off + 20))
        span = _cstr_span(data, _rva_to_offset(pe, name_rva))
        if span:
            names.add(data[span[0]:span[1]])
            spans.append((span[0], span[1] + 1))
        iat_off = _rva_to_offset(pe, iat) if iat else None
        thunk = _rva_to_offset(pe, ilt or iat)
        first = thunk
        for _ in range(8192):
            value = _u64(data, thunk)
            if not value:
                break
            if not value >> 63:
                hint = _rva_to_offset(pe, value & 0x7FFFFFFF)
                span = _cstr_span(data, None if hint is None else hint + 2)
                if span:
                    names.add(data[span[0]:span[1]])
                    spans.append((span[0] - 2, span[1] + 1))
            thunk += 8
        if first is not None and thunk is not None:
            spans.append((first, thunk + 8))
            if iat_off is not None and iat_off != first:
                spans.append((iat_off, iat_off + (thunk + 8 - first)))
        off += 20
    names.discard(b"")
    # Entries sit next to each other with a byte or two of padding between
    # them; treat runs of them as one range.
    merged: list[tuple[int, int]] = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1] + 8:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return names, merged


def public_regions(data: bytes, pe: dict) -> list[tuple[int, int, str]]:
    """(rva, size, label) of the original's data that a pack keeps readable."""
    regions: list[tuple[int, int, str]] = []
    dirs = pe["dirs"]
    if len(dirs) > DIR_EXPORT and dirs[DIR_EXPORT][0] and dirs[DIR_EXPORT][1]:
        regions.append((dirs[DIR_EXPORT][0], dirs[DIR_EXPORT][1], "export directory"))
    if not pe["pe32plus"] or len(dirs) <= DIR_LOAD_CONFIG or not dirs[DIR_LOAD_CONFIG][0]:
        return regions
    lcfg = _rva_to_offset(pe, dirs[DIR_LOAD_CONFIG][0])
    size = _u32(data, lcfg)
    if lcfg is None or size is None or lcfg + size > len(data):
        return regions
    base = pe["image_base"]

    def field64(offset: int) -> int | None:
        return _u64(data, lcfg + offset) if offset + 8 <= size else None

    flags = _u32(data, lcfg + _LCFG_GUARD_FLAGS) if _LCFG_GUARD_FLAGS + 4 <= size else None
    if flags is not None:
        entry = 4 + (flags >> 28)
        for va_off, count_off, label in _LCFG_GUARD_TABLES:
            va, count = field64(va_off), field64(count_off)
            if va and count and va > base and count < 1 << 24:
                regions.append((va - base, count * entry, label))

    volatile = field64(_LCFG_VOLATILE_METADATA)
    if volatile and volatile > base:
        rva = volatile - base
        off = _rva_to_offset(pe, rva)
        if off is not None and off + 24 <= len(data):
            (vsize, _min, _max, access_rva, access_size,
             ranges_rva, ranges_size) = struct.unpack_from("<IHHIIII", data, off)
            regions.append((rva, max(vsize, 24), "volatile metadata"))
            if access_rva and 0 < access_size < 1 << 26:
                regions.append((access_rva, access_size, "volatile metadata access table"))
            if ranges_rva and 0 < ranges_size < 1 << 26:
                regions.append((ranges_rva, ranges_size, "volatile metadata range table"))

    if _LCFG_DVRT_SECTION + 2 <= size:
        dvrt_offset = _u32(data, lcfg + _LCFG_DVRT_OFFSET)
        index = struct.unpack_from("<H", data, lcfg + _LCFG_DVRT_SECTION)[0]
        if index and index <= len(pe["sections"]) and dvrt_offset is not None:
            rva = pe["sections"][index - 1]["va"] + dvrt_offset
            body = _u32(data, None if _rva_to_offset(pe, rva) is None
                        else _rva_to_offset(pe, rva) + 4)
            if body is not None and body < 1 << 26:
                regions.append((rva, 8 + body, "dynamic value relocation table"))
    return regions


def _resource_section(pe: dict) -> dict | None:
    if len(pe["dirs"]) <= DIR_RESOURCE:
        return None
    rva = pe["dirs"][DIR_RESOURCE][0]
    if not rva:
        return None
    for sec in pe["sections"]:
        if sec["va"] <= rva < sec["va"] + max(sec["vsize"], sec["rsize"]):
            return sec
    return None


def _windows(blob: bytes):
    """At most MAX_WINDOWS evenly spaced, non-trivial windows of a blob."""
    last = len(blob) - WINDOW
    if last < 0:
        return
    step = max(8, -(-(last + 1) // MAX_WINDOWS))
    for off in range(0, last + 1, step):
        window = blob[off:off + WINDOW]
        if len(set(window)) >= MIN_DISTINCT:
            yield off, window


def _strings(blob: bytes):
    """(offset, bytes) of every ASCII and UTF-16 string of MIN_STRING or more."""
    for pattern in (_ASCII, _UTF16):
        for match in pattern.finditer(blob):
            yield match.start(), match.group()


_SPAN_SLACK = 8             # a window may overhang an import range by this much


def _find_outside(haystack: bytes, needle: bytes, spans: list[tuple[int, int]]) -> tuple[bool, bool]:
    """(found anywhere, found somewhere outside the given file ranges)."""
    pos = haystack.find(needle)
    found = pos >= 0
    for _ in range(64):
        if pos < 0:
            return found, False
        if not any(start - _SPAN_SLACK <= pos and pos + len(needle) <= end + _SPAN_SLACK
                   for start, end in spans):
            return True, True
        pos = haystack.find(needle, pos + 1)
    return found, False


def audit(original: bytes, packed: bytes, stub: bytes | None = None) -> dict:
    """Compare a packed file with its original. Raises NotPE on bad input."""
    orig = parse_pe(original)
    pack = parse_pe(packed)
    try:
        regions = public_regions(original, orig)
        pack_import_names, pack_import_spans = import_table(packed, pack)
    except (struct.error, IndexError) as exc:
        raise NotPE(f"inconsistent header: {exc}") from None
    rsrc = _resource_section(orig)

    def region_at(rva: int, length: int) -> str | None:
        for start, size, label in regions:
            if rva < start + size and start < rva + length:
                return label
        return None

    content: list[dict] = []
    skipped: list[str] = []
    public: dict[str, int] = {}
    searches = 0
    candidates: list[tuple[bytes, int, str]] = []      # (string, rva, section)
    per_section: dict[str, dict] = {}

    for sec in orig["sections"]:
        if not sec["rsize"]:
            continue
        if rsrc is not None and sec is rsrc:
            skipped.append(f"{sec['name']} (resources are stored readable by design)")
            continue
        blob = original[sec["rptr"]:sec["rptr"] + sec["rsize"]]
        info = per_section.setdefault(sec["name"], {"windows": 0, "first": None, "strings": []})
        for off, window in _windows(blob):
            if searches >= MAX_WINDOW_SEARCHES:
                break
            if stub is not None and window in stub:
                continue
            searches += 1
            found, outside = _find_outside(packed, window, pack_import_spans)
            if not found:
                continue
            label = region_at(sec["va"] + off, WINDOW)
            if label is None and not outside:
                label = "import names in the packed file's own import table"
            if label is not None:
                public[label] = public.get(label, 0) + 1
                continue
            info["windows"] += 1
            if info["first"] is None:
                info["first"] = off
        seen: set[bytes] = set()
        for off, text in _strings(blob):
            if text not in seen:
                seen.add(text)
                candidates.append((text, sec["va"] + off, sec["name"]))

    windows_checked = searches
    candidates.sort(key=lambda item: len(item[0]), reverse=True)
    strings_total = len(candidates)
    strings_checked = 0
    for text, rva, name in candidates:
        if searches >= MAX_SEARCHES:
            break
        searches += 1
        strings_checked += 1
        if packed.find(text) < 0:
            continue
        plain = text.replace(b"\0", b"") if text[1:2] == b"\0" else text
        if stub is not None and (text in stub or plain in stub):
            continue
        if plain in pack_import_names:
            continue
        label = region_at(rva, len(text))
        if label is not None:
            public[label] = public.get(label, 0) + 1
            continue
        per_section[name]["strings"].append(plain)

    for name, info in per_section.items():
        if info["windows"]:
            content.append({"kind": "section-bytes", "section": name,
                            "windows_found": info["windows"],
                            "first_offset_in_section": info["first"]})
        if info["strings"]:
            content.append({"kind": "strings", "section": name,
                            "count": len(info["strings"]),
                            "examples": [t.decode("ascii", "replace")[:60]
                                         for t in info["strings"][:5]]})

    overlay = original[orig["overlay_offset"]:]
    hits = 0
    if len(overlay) >= WINDOW:
        for _off, window in _windows(overlay):
            if stub is not None and window in stub:
                continue
            if packed.find(window) >= 0:
                hits += 1
    # Windows skip short and low-alphabet data (padding); an overlay kept
    # unchanged is found whole however short or plain it is (red-team R3-S-3).
    head = overlay[:OVERLAY_HEAD]
    if not hits and len(overlay) >= MIN_OVERLAY and head.strip(b"\0") \
            and (stub is None or head not in stub) and packed.find(head) >= 0:
        hits = 1
    if hits:
        content.append({"kind": "overlay", "bytes": len(overlay),
                        "windows_found": hits})

    metadata = []
    if orig["timestamp"] and orig["timestamp"] == pack["timestamp"]:
        metadata.append({"kind": "timestamp",
                         "detail": f"link timestamp {orig['timestamp']:#010x} copied"})
    orig_names = [s["name"] for s in orig["sections"]]
    pack_names = {s["name"] for s in pack["sections"]}
    kept = [n for n in orig_names if n and n in pack_names]
    if kept:
        metadata.append({"kind": "section-names",
                         "detail": f"{len(kept)} of {len(orig_names)} original section "
                                   f"names kept: {', '.join(kept[:8])}"})
    if orig["linker"] != (0, 0) and orig["linker"] == pack["linker"]:
        metadata.append({"kind": "linker-version",
                         "detail": f"linker version {orig['linker'][0]}.{orig['linker'][1]} copied"})
    # The packer copies these because the loader acts on them; they are
    # reported only where they say something about the program beyond the
    # toolchain's defaults (red-team R3-S-3).
    for field, value in _distinctive_header(orig.get("header", {})).items():
        if pack.get("header", {}).get(field) == orig["header"][field]:
            metadata.append({"kind": "header-field", "detail": f"{field} {value} copied"})

    return {"content": content, "metadata": metadata, "skipped": skipped,
            "public_by_design": [{"what": label, "found": n}
                                 for label, n in sorted(public.items())],
            "stub_given": stub is not None,
            "searches": searches,
            "windows_checked": windows_checked,
            "strings_checked": strings_checked,
            "strings_not_checked": strings_total - strings_checked}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("original", help="the program before packing")
    ap.add_argument("packed", help="the packed output")
    ap.add_argument("--stub", help="the stub DLL the pack was made with; anything "
                                   "also present in it is not counted as a leak")
    ap.add_argument("--strict", action="store_true",
                    help="also fail on metadata leaks (RR-23, RR-26)")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    try:
        with open(args.original, "rb") as handle:
            original = handle.read()
        with open(args.packed, "rb") as handle:
            packed = handle.read()
        stub = None
        if args.stub:
            with open(args.stub, "rb") as handle:
                stub = handle.read()
        report = audit(original, packed, stub)
    except OSError as exc:
        print(f"cannot read: {exc}", file=sys.stderr)
        return 2
    except NotPE as exc:
        print(f"not a PE file: {exc}", file=sys.stderr)
        return 2

    status = 1 if report["content"] else (3 if args.strict and report["metadata"] else 0)
    if args.json:
        print(json.dumps({"original": args.original, "packed": args.packed,
                          "status": status, **report}, sort_keys=True))
        return status

    print(f"{report['searches']} searches of {args.packed} for content of {args.original}")
    if report["strings_not_checked"]:
        print(f"  note: the search budget ran out; {report['strings_not_checked']} "
              "shorter strings were not checked")
    for note in report["skipped"]:
        print(f"  skipped: {note}")
    if report["content"]:
        print("CONTENT LEAKS:")
        for item in report["content"]:
            rest = {k: v for k, v in item.items() if k != "kind"}
            print(f"  {item['kind']}: {rest}")
        if not report["stub_given"]:
            print("  note: no --stub given. Compiler runtime that the program and the stub "
                  "share shows up here; pass --stub to rule it out.")
    else:
        print("content: clean")
    for item in report["public_by_design"]:
        print(f"public by design: {item['what']} ({item['found']} found)")
    if report["metadata"]:
        label = ("METADATA LEAKS" if args.strict
                 else "metadata (known, RR-23/RR-26; --strict fails on these)")
        print(f"{label}:")
        for item in report["metadata"]:
            print(f"  {item['kind']}: {item['detail']}")
    else:
        print("metadata: clean")
    return status


if __name__ == "__main__":
    sys.exit(main())
