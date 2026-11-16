"""Dump-resistance probe for Lethe's OWN packed fixtures (test-only tooling).

Models the classic "let it run, suspend, dump the image, rebuild the PE"
workflow from a SEPARATE process and turns it into numbers:

  (a) code pages: how many of the original input's executable-section pages are
      byte-identical plaintext in the live image vs still protected (unreadable
      or ciphertext);
  (b) imports: whether the live IAT slots still resolve to named exports of the
      modules loaded in the target (what an import rebuilder such as Scylla
      reconstructs), and whether the PE header still advertises the import
      directory;
  (c) secrets: whether known key material (the pack master key, its HKDF
      section subkeys) or whole decrypted / decompressed payload windows appear
      contiguously anywhere in the target's readable memory OTHER than the
      in-place image pages, plus a naive search for the memory guard's per-page
      cipher keys in stub-owned guard-page-flanked regions.

The probe only reads (and, with ``force_read``, briefly reprotects NOACCESS
pages to READONLY while the target is suspended, then restores them). It is a
measurement harness for our own first-party fixture processes; it is not
shipped and it is not a general-purpose dumper.

Windows-only (ctypes over kernel32/ntdll/psapi exports).
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import struct
import zlib
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

PAGE = 0x1000

# ---------------------------------------------------------------------------
# Minimal PE32+ parser (file bytes)
# ---------------------------------------------------------------------------

IMAGE_SCN_MEM_EXECUTE = 0x20000000


@dataclass(frozen=True)
class Section:
    name: str
    rva: int
    virtual_size: int
    raw_offset: int
    raw_size: int
    characteristics: int

    @property
    def executable(self) -> bool:
        return bool(self.characteristics & IMAGE_SCN_MEM_EXECUTE)


@dataclass(frozen=True)
class ImportThunk:
    dll: str
    name: str          # "#<ordinal>" for ordinal imports
    iat_rva: int


@dataclass
class PeImage:
    image_base: int
    size_of_image: int
    sections: List[Section]
    imports: List[ImportThunk]
    blob: bytes

    def rva_to_off(self, rva: int) -> Optional[int]:
        for s in self.sections:
            if s.rva <= rva < s.rva + max(s.virtual_size, s.raw_size):
                delta = rva - s.rva
                if delta < s.raw_size:
                    return s.raw_offset + delta
                return None
        return None

    def section_image_bytes(self, s: Section) -> bytes:
        """Bytes the section occupies once mapped (raw data, zero-filled)."""
        raw = self.blob[s.raw_offset:s.raw_offset + min(s.raw_size, s.virtual_size)]
        size = max(s.virtual_size, 1)
        return raw + b"\0" * (size - len(raw))

    def section_raw(self, s: Section) -> bytes:
        return self.blob[s.raw_offset:s.raw_offset + s.raw_size]


def _cstr(blob: bytes, off: Optional[int]) -> str:
    if off is None or off >= len(blob):
        return ""
    end = blob.find(b"\0", off)
    if end < 0:
        end = len(blob)
    return blob[off:end].decode("latin-1")


def parse_pe(blob: bytes) -> PeImage:
    if blob[:2] != b"MZ":
        raise ValueError("not an MZ image")
    pe = struct.unpack_from("<I", blob, 0x3C)[0]
    if blob[pe:pe + 4] != b"PE\0\0":
        raise ValueError("no PE signature")
    nsec = struct.unpack_from("<H", blob, pe + 6)[0]
    opt_size = struct.unpack_from("<H", blob, pe + 20)[0]
    opt = pe + 24
    if struct.unpack_from("<H", blob, opt)[0] != 0x20B:
        raise ValueError("PE32+ only")
    image_base = struct.unpack_from("<Q", blob, opt + 24)[0]
    size_of_image = struct.unpack_from("<I", blob, opt + 56)[0]
    ndirs = struct.unpack_from("<I", blob, opt + 108)[0]
    dirs = [struct.unpack_from("<II", blob, opt + 112 + 8 * i) for i in range(min(ndirs, 16))]
    sections: List[Section] = []
    st = opt + opt_size
    for i in range(nsec):
        o = st + 40 * i
        name = blob[o:o + 8].split(b"\0", 1)[0].decode("latin-1")
        vsize, rva, rsize, roff = struct.unpack_from("<IIII", blob, o + 8)
        chars = struct.unpack_from("<I", blob, o + 36)[0]
        sections.append(Section(name, rva, vsize, roff, rsize, chars))
    img = PeImage(image_base, size_of_image, sections, [], blob)
    imports: List[ImportThunk] = []
    if len(dirs) > 1 and dirs[1][0]:
        off = img.rva_to_off(dirs[1][0])
        while off is not None and off + 20 <= len(blob):
            oft, _ts, _fc, name_rva, ft = struct.unpack_from("<IIIII", blob, off)
            if not (oft or name_rva or ft):
                break
            dll = _cstr(blob, img.rva_to_off(name_rva)).lower()
            lookup = oft or ft
            idx = 0
            while True:
                toff = img.rva_to_off(lookup + 8 * idx)
                if toff is None:
                    break
                entry = struct.unpack_from("<Q", blob, toff)[0]
                if entry == 0:
                    break
                if entry & (1 << 63):
                    fname = f"#{entry & 0xFFFF}"
                else:
                    fname = _cstr(blob, (img.rva_to_off(entry & 0x7FFFFFFF) or 0) + 2)
                imports.append(ImportThunk(dll, fname, ft + 8 * idx))
                idx += 1
            off += 20
    img.imports = imports
    return img


# ---------------------------------------------------------------------------
# Reference ChaCha (canonical sigma) for the naive per-page-key search
# ---------------------------------------------------------------------------

def _rotl(v: int, c: int) -> int:
    return ((v << c) | (v >> (32 - c))) & 0xFFFFFFFF


def chacha_block(key: bytes, counter: int = 0, nonce: bytes = b"\0" * 12,
                 rounds: int = 12) -> bytes:
    st = list(struct.unpack("<4I", b"expand 32-byte k")) + list(
        struct.unpack("<8I", key)) + [counter] + list(struct.unpack("<3I", nonce))
    x = st[:]

    def qr(a: int, b: int, c: int, d: int) -> None:
        x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] = _rotl(x[d] ^ x[a], 16)
        x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] = _rotl(x[b] ^ x[c], 12)
        x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] = _rotl(x[d] ^ x[a], 8)
        x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] = _rotl(x[b] ^ x[c], 7)

    for _ in range(rounds // 2):
        qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15)
        qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14)
    return struct.pack("<16I", *[(x[i] + st[i]) & 0xFFFFFFFF for i in range(16)])


# ---------------------------------------------------------------------------
# Remote process access (Windows)
# ---------------------------------------------------------------------------

PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
PROCESS_VM_OPERATION = 0x0008
PROCESS_SUSPEND_RESUME = 0x0800
MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
MEM_IMAGE = 0x1000000
MEM_MAPPED = 0x40000
MEM_PRIVATE = 0x20000
PAGE_NOACCESS = 0x01
PAGE_READONLY = 0x02
PAGE_GUARD = 0x100


class MEMORY_BASIC_INFORMATION64(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_ulonglong),
        ("AllocationBase", ctypes.c_ulonglong),
        ("AllocationProtect", wt.DWORD),
        ("PartitionId", wt.WORD),
        ("_pad0", wt.WORD),
        ("RegionSize", ctypes.c_ulonglong),
        ("State", wt.DWORD),
        ("Protect", wt.DWORD),
        ("Type", wt.DWORD),
        ("_pad1", wt.DWORD),
    ]


@dataclass(frozen=True)
class Region:
    base: int
    size: int
    alloc_base: int
    state: int
    protect: int
    type: int

    @property
    def readable(self) -> bool:
        p = self.protect & 0xFF
        return (self.state == MEM_COMMIT and p not in (0, PAGE_NOACCESS)
                and not (self.protect & PAGE_GUARD))


class RemoteProcess:
    def __init__(self, pid: int, *, write_protect: bool = False) -> None:
        self._k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._nt = ctypes.WinDLL("ntdll")
        access = PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_SUSPEND_RESUME
        if write_protect:
            access |= PROCESS_VM_OPERATION
        k = self._k32
        k.OpenProcess.restype = wt.HANDLE
        k.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
        k.ReadProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                        ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        k.ReadProcessMemory.restype = wt.BOOL
        k.VirtualQueryEx.argtypes = [wt.HANDLE, ctypes.c_void_p,
                                     ctypes.POINTER(MEMORY_BASIC_INFORMATION64), ctypes.c_size_t]
        k.VirtualQueryEx.restype = ctypes.c_size_t
        k.VirtualProtectEx.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_size_t,
                                       wt.DWORD, ctypes.POINTER(wt.DWORD)]
        k.VirtualProtectEx.restype = wt.BOOL
        k.K32EnumProcessModulesEx.argtypes = [wt.HANDLE, ctypes.POINTER(ctypes.c_void_p),
                                              wt.DWORD, ctypes.POINTER(wt.DWORD), wt.DWORD]
        k.K32EnumProcessModulesEx.restype = wt.BOOL
        k.K32GetModuleBaseNameW.argtypes = [wt.HANDLE, ctypes.c_void_p, wt.LPWSTR, wt.DWORD]
        k.K32GetModuleBaseNameW.restype = wt.DWORD
        k.CloseHandle.argtypes = [wt.HANDLE]
        self._nt.NtSuspendProcess.argtypes = [wt.HANDLE]
        self._nt.NtResumeProcess.argtypes = [wt.HANDLE]
        self.handle = k.OpenProcess(access, False, pid)
        if not self.handle:
            raise OSError(ctypes.get_last_error(), "OpenProcess failed")
        self.suspended = False

    def close(self) -> None:
        if self.suspended:
            self.resume()
        if self.handle:
            self._k32.CloseHandle(self.handle)
            self.handle = None

    def __enter__(self) -> "RemoteProcess":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def suspend(self) -> None:
        if self._nt.NtSuspendProcess(self.handle) < 0:
            raise OSError("NtSuspendProcess failed")
        self.suspended = True

    def resume(self) -> None:
        self._nt.NtResumeProcess(self.handle)
        self.suspended = False

    def read(self, address: int, size: int) -> Optional[bytes]:
        buf = ctypes.create_string_buffer(size)
        got = ctypes.c_size_t(0)
        ok = self._k32.ReadProcessMemory(self.handle, ctypes.c_void_p(address), buf,
                                         size, ctypes.byref(got))
        if not ok or got.value != size:
            return None
        return buf.raw

    def query(self, address: int) -> Optional[Region]:
        mbi = MEMORY_BASIC_INFORMATION64()
        if not self._k32.VirtualQueryEx(self.handle, ctypes.c_void_p(address),
                                        ctypes.byref(mbi), ctypes.sizeof(mbi)):
            return None
        return Region(mbi.BaseAddress, mbi.RegionSize, mbi.AllocationBase or 0,
                      mbi.State, mbi.Protect, mbi.Type)

    def regions(self) -> Iterable[Region]:
        address = 0x10000
        while address < 0x7FFFFFFF0000:
            r = self.query(address)
            if r is None or r.size == 0:
                break
            yield r
            address = r.base + r.size

    def protect(self, address: int, size: int, prot: int) -> Optional[int]:
        old = wt.DWORD(0)
        if not self._k32.VirtualProtectEx(self.handle, ctypes.c_void_p(address), size,
                                          prot, ctypes.byref(old)):
            return None
        return old.value

    def modules(self) -> List[Tuple[int, str]]:
        arr = (ctypes.c_void_p * 1024)()
        need = wt.DWORD(0)
        if not self._k32.K32EnumProcessModulesEx(self.handle, arr, ctypes.sizeof(arr),
                                                 ctypes.byref(need), 0x02):
            return []
        out = []
        for i in range(min(need.value // ctypes.sizeof(ctypes.c_void_p), 1024)):
            base = arr[i] or 0
            name = ctypes.create_unicode_buffer(260)
            self._k32.K32GetModuleBaseNameW(self.handle, ctypes.c_void_p(base), name, 260)
            out.append((base, name.value.lower()))
        return out


def remote_exports(proc: RemoteProcess, base: int, dll: str) -> Dict[int, str]:
    hdr = proc.read(base, PAGE)
    if not hdr or hdr[:2] != b"MZ":
        return {}
    pe = struct.unpack_from("<I", hdr, 0x3C)[0]
    if pe + 0x90 > len(hdr):
        return {}
    opt = pe + 24
    exp_rva, exp_size = struct.unpack_from("<II", hdr, opt + 112)
    if not exp_rva:
        return {}
    ed = proc.read(base + exp_rva, 40)
    if not ed:
        return {}
    nfuncs, nnames, a_funcs, a_names, a_ords = struct.unpack_from("<IIIII", ed, 20)
    funcs = proc.read(base + a_funcs, 4 * nfuncs) or b""
    names = proc.read(base + a_names, 4 * nnames) or b""
    ords = proc.read(base + a_ords, 2 * nnames) or b""
    by_index: Dict[int, str] = {}
    for i in range(min(nnames, len(names) // 4, len(ords) // 2)):
        nrva = struct.unpack_from("<I", names, 4 * i)[0]
        raw = proc.read(base + nrva, 96) or b""
        by_index[struct.unpack_from("<H", ords, 2 * i)[0]] = raw.split(b"\0", 1)[0].decode("latin-1")
    out: Dict[int, str] = {}
    for i in range(len(funcs) // 4):
        frva = struct.unpack_from("<I", funcs, 4 * i)[0]
        if not frva or exp_rva <= frva < exp_rva + exp_size:
            continue    # forwarder strings are never IAT targets
        out[base + frva] = f"{dll}!{by_index.get(i, '#%d' % i)}"
    return out


# ---------------------------------------------------------------------------
# The probe
# ---------------------------------------------------------------------------

# Relocated plaintext keeps >85 % of its bytes even at one fixup per 64 bytes;
# ciphertext matches ~1/256 of bytes by chance.
PLAINTEXT_MATCH = 0.50


@dataclass
class ProbeReport:
    label: str
    code_pages: int = 0
    plaintext_pages: int = 0
    unreadable_pages: int = 0
    ciphertext_pages: int = 0
    force_read_plaintext: int = 0
    import_thunks: int = 0
    import_resolvable: int = 0
    import_exact: int = 0
    header_import_dir: bool = False
    header_iat_dir: bool = False
    scanned_resolvable_pointers: int = 0
    secret_hits: Dict[str, List[str]] = field(default_factory=dict)
    payload_copies_outside_image: int = 0
    page_keys_found: int = 0
    page_keys_tested: int = 0
    notes: List[str] = field(default_factory=list)

    @property
    def plaintext_fraction(self) -> float:
        return self.plaintext_pages / self.code_pages if self.code_pages else 0.0

    def row(self) -> Dict[str, object]:
        return {
            "label": self.label,
            "code_pages": self.code_pages,
            "plaintext": self.plaintext_pages,
            "plaintext_pct": round(100.0 * self.plaintext_fraction, 1),
            "unreadable": self.unreadable_pages,
            "ciphertext": self.ciphertext_pages,
            "force_read_plaintext": self.force_read_plaintext,
            "iat_resolvable": f"{self.import_resolvable}/{self.import_thunks}",
            "iat_exact": f"{self.import_exact}/{self.import_thunks}",
            "hdr_import_dir": self.header_import_dir,
            "hdr_iat_dir": self.header_iat_dir,
            "scan_resolvable_ptrs": self.scanned_resolvable_pointers,
            "secret_hits": {k: len(v) for k, v in self.secret_hits.items()},
            "payload_copies_outside_image": self.payload_copies_outside_image,
            "page_keys_found": f"{self.page_keys_found}/{self.page_keys_tested}",
        }


def _match_ratio(a: bytes, b: bytes) -> float:
    if not a:
        return 0.0
    same = sum(1 for x, y in zip(a, b) if x == y)
    return same / len(a)


def _payload_windows(original: PeImage, width: int = 48) -> Dict[str, bytes]:
    """Distinctive plaintext + compressed-plaintext windows per exec section."""
    needles: Dict[str, bytes] = {}
    for s in original.sections:
        if not s.executable or s.raw_size < 4 * width:
            continue
        raw = original.section_raw(s)
        for tag, off in (("head", 0x40), ("mid", len(raw) // 2), ("tail", len(raw) - 3 * width)):
            w = raw[off:off + width]
            if len(set(w)) > 8:
                needles[f"plain:{s.name}:{tag}:{off:#x}"] = w
        comp = zlib.compress(raw, 9)
        for tag, off in (("zhead", 16), ("zmid", len(comp) // 2)):
            w = comp[off:off + width]
            if len(w) == width:
                needles[f"zlib:{s.name}:{tag}:{off:#x}"] = w
    return needles


def _guard_flanked_regions(proc: RemoteProcess, regions: Sequence[Region]) -> List[Region]:
    """Committed RW private regions whose allocation is [reserved][commit][reserved]
    -- the "guard the guard" layout memguard/tamperguard use for their contexts."""
    out: List[Region] = []
    for i in range(1, len(regions) - 1):
        r = regions[i]
        if r.type != MEM_PRIVATE or r.state != MEM_COMMIT or (r.protect & 0xFF) != 0x04:
            continue
        lo, hi = regions[i - 1], regions[i + 1]
        if (lo.alloc_base == r.alloc_base and lo.state == MEM_RESERVE and lo.size == PAGE
                and hi.alloc_base == r.alloc_base and hi.state == MEM_RESERVE and hi.size == PAGE):
            out.append(r)
    return out


def probe(pid: int, original: PeImage, *, label: str = "",
          secrets: Optional[Dict[str, bytes]] = None,
          suspend: bool = True, force_read: bool = False,
          page_key_samples: int = 4, max_scan_bytes: int = 256 << 20) -> ProbeReport:
    report = ProbeReport(label=label)
    with RemoteProcess(pid, write_protect=force_read) as proc:
        if suspend:
            proc.suspend()
        mods = proc.modules()
        if not mods:
            raise RuntimeError("cannot enumerate target modules")
        base = mods[0][0]
        if base != original.image_base:
            report.notes.append(f"image rebased: {base:#x} (preferred {original.image_base:#x})")

        # ---- (a) code pages ------------------------------------------------
        ciphertext_pages: List[Tuple[int, bytes, bytes]] = []
        for s in original.sections:
            if not s.executable:
                continue
            ref = original.section_image_bytes(s)
            for off in range(0, len(ref), PAGE):
                want = ref[off:off + PAGE]
                va = base + s.rva + off
                report.code_pages += 1
                got = proc.read(va, len(want))
                if got is None:
                    report.unreadable_pages += 1
                    if force_read and suspend:
                        old = proc.protect(va, PAGE, PAGE_READONLY)
                        if old is not None:
                            forced = proc.read(va, len(want))
                            proc.protect(va, PAGE, old)
                            if forced is not None:
                                if _match_ratio(want, forced) >= PLAINTEXT_MATCH:
                                    report.force_read_plaintext += 1
                                else:
                                    ciphertext_pages.append((va, want, forced))
                    continue
                if _match_ratio(want, got) >= PLAINTEXT_MATCH:
                    report.plaintext_pages += 1
                else:
                    report.ciphertext_pages += 1
                    ciphertext_pages.append((va, want, got))

        # ---- (b) imports ---------------------------------------------------
        exports: Dict[int, str] = {}
        for mbase, mname in mods[1:]:
            exports.update(remote_exports(proc, mbase, mname))
        hdr = proc.read(base, PAGE) or b""
        if hdr[:2] == b"MZ":
            pe = struct.unpack_from("<I", hdr, 0x3C)[0]
            if pe + 0x108 <= len(hdr) and hdr[pe:pe + 4] == b"PE\0\0":
                opt = pe + 24
                report.header_import_dir = struct.unpack_from("<I", hdr, opt + 112 + 8)[0] != 0
                report.header_iat_dir = struct.unpack_from("<I", hdr, opt + 112 + 8 * 12)[0] != 0
        for thunk in original.imports:
            report.import_thunks += 1
            raw = proc.read(base + thunk.iat_rva, 8)
            if raw is None:
                continue
            target = struct.unpack("<Q", raw)[0]
            name = exports.get(target)
            if name:
                report.import_resolvable += 1
                if name.split("!", 1)[1] == thunk.name:
                    report.import_exact += 1
        # Scylla-style: count image qwords (non-exec sections) that resolve.
        for s in original.sections:
            if s.executable:
                continue
            blob = proc.read(base + s.rva, (s.virtual_size + PAGE - 1) & ~(PAGE - 1))
            if blob is None:
                continue
            for i in range(0, len(blob) - 7, 8):
                if struct.unpack_from("<Q", blob, i)[0] in exports:
                    report.scanned_resolvable_pointers += 1

        # ---- (c) secrets / payload copies -----------------------------------
        needles: Dict[str, bytes] = dict(secrets or {})
        windows = _payload_windows(original)
        needles.update(windows)
        image_lo, image_hi = base, base + original.size_of_image + (64 << 20)
        image_range = None
        for r in proc.regions():
            if r.alloc_base == base:
                image_range = (base, max(r.base + r.size, image_range[1] if image_range else 0))
        if image_range:
            image_lo, image_hi = image_range
        regions = list(proc.regions())
        scanned = 0
        for r in regions:
            if not r.readable or r.size > (64 << 20):
                continue
            if r.type == MEM_IMAGE and not (image_lo <= r.base < image_hi):
                continue    # other modules' images (system DLLs)
            if scanned > max_scan_bytes:
                report.notes.append("scan budget exhausted")
                break
            data = proc.read(r.base, r.size)
            if data is None:
                continue
            scanned += len(data)
            for key, needle in needles.items():
                start = 0
                while True:
                    hit = data.find(needle, start)
                    if hit < 0:
                        break
                    va = r.base + hit
                    where = "image" if image_lo <= va < image_hi else (
                        "private" if r.type == MEM_PRIVATE else "mapped")
                    # In-place plaintext pages of the image itself are part of
                    # metric (a), not a "copy".
                    expected = False
                    if key.startswith("plain:") and where == "image":
                        _, sname, _tag, off = key.split(":")
                        sec = next(x for x in original.sections if x.name == sname)
                        expected = va == base + sec.rva + int(off, 16)
                    if not expected:
                        report.secret_hits.setdefault(key, []).append(f"{where}@{va:#x}")
                        if key.startswith(("plain:", "zlib:")) and where != "image":
                            report.payload_copies_outside_image += 1
                    start = hit + 1

        # Naive per-page key search: keystream = ciphertext ^ plaintext for a
        # few dumped ciphertext pages; try every 8-aligned 32-byte window of
        # each guard-flanked stub region as a ChaCha12 key.
        flanked = _guard_flanked_regions(proc, regions)
        samples = [c for c in ciphertext_pages if len(c[1]) >= 64][:page_key_samples]
        if samples and flanked:
            blobs = [proc.read(r.base, r.size) or b"" for r in flanked]
            for _va, want, got in samples:
                report.page_keys_tested += 1
                ks = bytes(a ^ b for a, b in zip(want[:64], got[:64]))
                found = False
                for blob in blobs:
                    for i in range(0, len(blob) - 31, 8):
                        cand = blob[i:i + 32]
                        if cand == b"\0" * 32:
                            continue
                        # repeating-XOR pad fallback build: keystream repeats key
                        if ks[:32] == cand or chacha_block(cand)[:16] == ks[:16]:
                            found = True
                            break
                    if found:
                        break
                if found:
                    report.page_keys_found += 1
        if suspend:
            proc.resume()
    return report


def format_table(rows: Sequence[Dict[str, object]]) -> str:
    if not rows:
        return ""
    cols = list(rows[0].keys())
    widths = {c: max(len(c), *(len(str(r[c])) for r in rows)) for c in cols}
    line = " | ".join(c.ljust(widths[c]) for c in cols)
    sep = "-+-".join("-" * widths[c] for c in cols)
    body = [" | ".join(str(r[c]).ljust(widths[c]) for c in cols) for r in rows]
    return "\n".join([line, sep, *body])
