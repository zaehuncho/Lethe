"""Generated hostile-but-loader-valid inputs for the R3-FUZZ regression tests.

Each builder takes the bytes of a real x64 sample (``tests/build/sample_exe.exe``
or ``LETHE_NATIVE_SAMPLE_EXE``) and returns edited bytes, the way the red-team
harness's ``make_pocs.py`` / ``craft.py`` derive their PoCs. Nothing here is
committed as a binary.
"""
from __future__ import annotations

import os
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

ROOT = Path(__file__).resolve().parents[1]

DIR_IMPORT, DIR_RESOURCE, DIR_EXCEPTION, DIR_RELOC, DIR_TLS = 1, 2, 3, 5, 9
SCN_R, SCN_W, SCN_IDATA = 0x40000000, 0x80000000, 0x40


def sample_path(name: str = "sample_exe.exe") -> Optional[Path]:
    """The named ``tests/build`` sample, or ``LETHE_NATIVE_SAMPLE_EXE``'s folder."""
    candidates = [ROOT / "tests" / "build" / name]
    configured = os.environ.get("LETHE_NATIVE_SAMPLE_EXE", "")
    if configured:
        candidates.insert(0, Path(configured).resolve().parent / name)
        if name == "sample_exe.exe":
            candidates.insert(0, Path(configured).resolve())
    return next((path for path in candidates if path.is_file()), None)


def _align(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


@dataclass
class Sec:
    index: int
    hdr: int
    name: bytes
    vsize: int
    va: int
    rsize: int
    rptr: int
    chars: int


class PE:
    """Minimal PE32+ header reader/editor (no LIEF)."""

    def __init__(self, data: bytes):
        self.buf = bytearray(data)
        self.e_lfanew = self.u32(0x3C)
        self.fh = self.e_lfanew + 4
        self.nsec = self.u16(self.fh + 2)
        self.opt = self.fh + 20
        self.dirs = self.opt + 112
        self.sec_table = self.opt + self.u16(self.fh + 16)

    def u16(self, off): return struct.unpack_from("<H", self.buf, off)[0]
    def u32(self, off): return struct.unpack_from("<I", self.buf, off)[0]
    def u64(self, off): return struct.unpack_from("<Q", self.buf, off)[0]
    def w16(self, off, v): struct.pack_into("<H", self.buf, off, v & 0xFFFF)
    def w32(self, off, v): struct.pack_into("<I", self.buf, off, v & 0xFFFFFFFF)
    def w64(self, off, v): struct.pack_into("<Q", self.buf, off, v & (1 << 64) - 1)

    @property
    def image_base(self) -> int:
        return self.u64(self.opt + 24)

    @property
    def size_of_image(self) -> int:
        return self.u32(self.opt + 56)

    def sections(self) -> list[Sec]:
        out = []
        for index in range(self.nsec):
            hdr = self.sec_table + 40 * index
            vsize, va, rsize, rptr = struct.unpack_from("<IIII", self.buf, hdr + 8)
            out.append(Sec(index, hdr, bytes(self.buf[hdr:hdr + 8]).rstrip(b"\0"),
                           vsize, va, rsize, rptr, self.u32(hdr + 36)))
        return out

    def section(self, name: bytes) -> Sec:
        found = next((s for s in self.sections() if s.name == name), None)
        if found is None:
            raise KeyError(name)
        return found

    def set_name(self, sec: Sec, name: bytes) -> None:
        self.buf[sec.hdr:sec.hdr + 8] = name.ljust(8, b"\0")[:8]

    def dir(self, index: int) -> tuple[int, int]:
        return struct.unpack_from("<II", self.buf, self.dirs + 8 * index)

    def set_dir(self, index: int, rva: int, size: int) -> None:
        struct.pack_into("<II", self.buf, self.dirs + 8 * index, rva, size)

    def rva_to_off(self, rva: int) -> int:
        for sec in self.sections():
            if sec.va <= rva < sec.va + sec.rsize:
                return sec.rptr + rva - sec.va
        raise ValueError(f"RVA 0x{rva:X} is not file-backed")

    def bytes(self) -> bytes:
        return bytes(self.buf)


def append_section(data: bytes, name: bytes, payload: bytes,
                   chars: int = SCN_R | SCN_IDATA) -> tuple[bytes, int]:
    """Append one section after the last; returns ``(new bytes, section RVA)``."""
    pe = PE(data)
    secs = pe.sections()
    last = max(secs, key=lambda s: s.va)
    salign, falign = pe.u32(pe.opt + 32), pe.u32(pe.opt + 36)
    hdr = pe.sec_table + 40 * pe.nsec
    if hdr + 40 > pe.u32(pe.opt + 60) or any(pe.buf[hdr:hdr + 40]):
        raise ValueError("no free section header slot")
    rva = _align(last.va + max(last.vsize, last.rsize), salign)
    rptr = _align(max(max(s.rptr + s.rsize for s in secs), len(pe.buf)), falign)
    raw = payload + bytes(_align(len(payload), falign) - len(payload))
    pe.buf[len(pe.buf):] = bytes(rptr - len(pe.buf))
    pe.buf[rptr:rptr + len(raw)] = raw
    struct.pack_into("<8sIIIIIIHHI", pe.buf, hdr, name.ljust(8, b"\0"), len(payload),
                     rva, len(raw), rptr, 0, 0, 0, 0, chars)
    pe.w16(pe.fh + 2, pe.nsec + 1)
    pe.w32(pe.opt + 56, _align(rva + len(payload), salign))
    return pe.bytes(), rva


def unwind_chain_bomb(seed: bytes, entries: int, depth: int) -> bytes:
    """``entries`` RUNTIME_FUNCTIONs that all start one ``depth``-long
    UNW_FLAG_CHAININFO chain, appended after the seed's own exception table."""
    pe = PE(seed)
    last = max(pe.sections(), key=lambda s: s.va)
    rva0 = _align(last.va + max(last.vsize, last.rsize), pe.u32(pe.opt + 32))
    blob = bytearray()
    for index in range(depth):
        terminal = index == depth - 1
        blob += bytes((1 | ((0 if terminal else 0x4) << 3), 0, 0, 0))
        blob += (bytes(12) if terminal else
                 struct.pack("<III", rva0 + 0x10, rva0 + 0x11, rva0 + 16 * (index + 1)))
    pdata_rva = rva0 + len(blob)
    orig_rva, orig_size = pe.dir(DIR_EXCEPTION)
    orig_off = pe.rva_to_off(orig_rva)
    blob += pe.buf[orig_off:orig_off + orig_size]
    for k in range(entries):
        blob += struct.pack("<III", rva0 + 2 * k, rva0 + 2 * k + 1, rva0)
    out, rva = append_section(seed, b".xbomb", bytes(blob))
    assert rva == rva0
    pe = PE(out)
    pe.set_dir(DIR_EXCEPTION, pdata_rva, orig_size + 12 * entries)
    return pe.bytes()


def tls_callback_flood(seed: bytes, count: int) -> bytes:
    """Point AddressOfCallBacks at ``count`` copies of the seed's first callback.

    The new array carries absolute pointers without base relocations, so the
    result has ASLR turned off (as the red-team PoC does)."""
    pe = PE(seed)
    tls_rva, _ = pe.dir(DIR_TLS)
    tls_off = pe.rva_to_off(tls_rva)
    first = pe.u64(pe.rva_to_off(pe.u64(tls_off + 24) - pe.image_base))
    out, rva = append_section(seed, b".tlscb", struct.pack("<Q", first) * count + bytes(8))
    pe = PE(out)
    pe.w64(tls_off + 24, pe.image_base + rva)
    pe.w16(pe.opt + 70, pe.u16(pe.opt + 70) & ~0x60)    # no DYNAMIC_BASE / HIGH_ENTROPY_VA
    return pe.bytes()


def import_descriptors(pe: PE) -> list[tuple[int, tuple[int, int, int, int, int]]]:
    """``[(file offset, (OFT, stamp, forwarder, name, FirstThunk))]`` up to the null one."""
    rva, _ = pe.dir(DIR_IMPORT)
    off = pe.rva_to_off(rva)
    out = []
    while True:
        fields = struct.unpack_from("<IIIII", pe.buf, off)
        if not any(fields):
            return out
        out.append((off, fields))
        off += 20


def import_dir_size_one(seed: bytes) -> bytes:
    """Import directory Size 1: the loader ignores Size, LIEF stops early."""
    pe = PE(seed)
    rva, _ = pe.dir(DIR_IMPORT)
    pe.set_dir(DIR_IMPORT, rva, 1)
    return pe.bytes()


def first_thunk(seed: bytes, index: int, value: int) -> bytes:
    """Set descriptor ``index``'s FirstThunk."""
    pe = PE(seed)
    off, _ = import_descriptors(pe)[index]
    pe.w32(off + 16, value)
    return pe.bytes()


def iat_terminator_garbage(seed: bytes, index: int) -> bytes:
    """Put a nonzero byte in descriptor ``index``'s on-disk IAT terminator
    (the lookup table, which the loader reads, is untouched)."""
    pe = PE(seed)
    _, (oft, _s, _f, _n, ft) = import_descriptors(pe)[index]
    assert oft, "needs an import lookup table"
    count = 0
    while pe.u64(pe.rva_to_off(oft + 8 * count)):
        count += 1
    pe.buf[pe.rva_to_off(ft + 8 * count)] = 0x41
    return pe.bytes()


def reloc_on_iat_slot(seed: bytes) -> bytes:
    """Append a base-relocation block whose one DIR64 entry targets the first
    IAT slot (in the .reloc section's raw padding)."""
    pe = PE(seed)
    _, (_oft, _s, _f, _n, ft) = import_descriptors(pe)[0]
    reloc_rva, reloc_size = pe.dir(DIR_RELOC)
    sec = next(s for s in pe.sections() if s.va <= reloc_rva < s.va + s.rsize)
    block = struct.pack("<IIHH", ft & ~0xFFF, 12, (10 << 12) | (ft & 0xFFF), 0)
    end = reloc_rva + reloc_size
    assert end + len(block) <= sec.va + sec.rsize
    off = pe.rva_to_off(end)
    pe.buf[off:off + len(block)] = block
    pe.set_dir(DIR_RELOC, reloc_rva, reloc_size + len(block))
    pe.w32(sec.hdr + 8, max(sec.vsize, end + len(block) - sec.va))
    return pe.bytes()


def set_size_of_image(seed: bytes, value: int) -> bytes:
    pe = PE(seed)
    pe.w32(pe.opt + 56, value)
    return pe.bytes()


def section_field(seed: bytes, name: bytes, field: str, value: int) -> bytes:
    """Set one section-header field: ``vsize``, ``rptr`` or ``rsize``."""
    pe = PE(seed)
    sec = pe.section(name)
    pe.w32(sec.hdr + {"vsize": 8, "rsize": 16, "rptr": 20}[field], value)
    return pe.bytes()


def rename_section(seed: bytes, old: bytes, new: bytes) -> bytes:
    pe = PE(seed)
    pe.set_name(pe.section(old), new)
    return pe.bytes()


def add_resource_section(seed: bytes, name: bytes = b".res") -> bytes:
    """Append a minimal resource section (one empty root directory) under
    ``name`` and point the resource directory at it."""
    out, rva = append_section(seed, name, bytes(16))
    pe = PE(out)
    pe.set_dir(DIR_RESOURCE, rva, 16)
    return pe.bytes()


def replace_once(seed: bytes, old: bytes, new: bytes) -> bytes:
    """Replace the one occurrence of ``old`` with the same-length ``new``."""
    assert len(old) == len(new) and seed.count(old) == 1, old
    return seed.replace(old, new)


# --- R3-C (compatibility) inputs --------------------------------------------

DIR_EXPORT, DIR_SECURITY, DIR_DEBUG = 0, 4, 6


def add_exports(seed: bytes, names: tuple[str, ...]) -> bytes:
    """Give the EXE an export directory naming ``names`` (each exported at
    the entry point, which is all a lookup needs to find)."""
    pe = PE(seed)
    entry = pe.u32(pe.opt + 16)
    names = tuple(sorted(names))
    count = len(names)
    # Layout: header | functions | name pointers | ordinals | strings.
    functions = 40
    pointers = functions + 4 * count
    ordinals = pointers + 4 * count
    strings = ordinals + 2 * count
    blob = bytearray(strings)
    text = [b"host.exe\0"] + [name.encode() + b"\0" for name in names]
    offsets = []
    for item in text:
        offsets.append(len(blob))
        blob += item
    out, rva = append_section(seed, b".edata", bytes(blob))
    pe = PE(out)
    off = pe.rva_to_off(rva)
    struct.pack_into("<IIHHIIIIIII", pe.buf, off, 0, 0, 0, 0, rva + offsets[0],
                     1, count, count, rva + functions, rva + pointers, rva + ordinals)
    for index in range(count):
        pe.w32(off + functions + 4 * index, entry)
        pe.w32(off + pointers + 4 * index, rva + offsets[index + 1])
        pe.w16(off + ordinals + 2 * index, index)
    pe.set_dir(DIR_EXPORT, rva, len(blob))
    return pe.bytes()


def add_extended_dll_characteristics(seed: bytes, bits: int) -> bytes:
    """Add an IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS (20) entry carrying
    ``bits`` after the existing debug entries (what /CETCOMPAT or
    /HOTPATCHCOMPATIBLE make the linker emit)."""
    pe = PE(seed)
    debug_rva, debug_size = pe.dir(DIR_DEBUG)
    old = bytes(pe.buf[pe.rva_to_off(debug_rva):pe.rva_to_off(debug_rva) + debug_size])
    payload = old + bytes(28) + struct.pack("<I", bits)
    out, rva = append_section(seed, b".dbgx", payload)
    pe = PE(out)
    entry = pe.rva_to_off(rva) + len(old)
    struct.pack_into("<IIHHIIII", pe.buf, entry, 0, 0, 0, 0, 20, 4,
                     rva + len(old) + 28, pe.rva_to_off(rva + len(old) + 28))
    pe.set_dir(DIR_DEBUG, rva, len(old) + 28)
    return pe.bytes()


def add_certificate(seed: bytes) -> bytes:
    """Append a (dummy) WIN_CERTIFICATE where Authenticode puts one: at the
    8-aligned end of the file, named by the security directory."""
    data = bytearray(seed)
    data += bytes(-len(data) % 8)
    body = bytes(64)
    cert = struct.pack("<IHH", 8 + len(body), 0x0200, 0x0002) + body
    offset = len(data)
    data += cert
    pe = PE(bytes(data))
    pe.set_dir(DIR_SECURITY, offset, len(cert))
    return pe.bytes()
