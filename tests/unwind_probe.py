"""Black-box probe of ntdll!RtlVirtualUnwind on a synthetic image (Windows only).

The image is a private allocation, never executed: page 0 holds RUNTIME_FUNCTION
and UNWIND_INFO records, page 1 holds code, page 2 is PAGE_NOACCESS (so a code
read past the end of page 1 is observable), pages 4-5 are a fake stack and
page 6 holds the CONTEXT record. Tests ask the real unwinder what it would do
at a control PC and compare that with lifter/unwind_epilogue.py and with the
bytes the packer leaves in a protected image.
"""
from __future__ import annotations

import ctypes
import re
import struct
from dataclasses import dataclass

PAGE = 0x1000
CODE_PAGE = 1 * PAGE
GUARD_PAGE = 2 * PAGE
STACK_PAGE = 4 * PAGE
CONTEXT_PAGE = 6 * PAGE
IMAGE_PAGES = 8

UNW_FLAG_EHANDLER = 0x1
UNW_FLAG_UHANDLER = 0x2
UNW_FLAG_CHAININFO = 0x4

HANDLER_RVA = 0x0F00
TABLE_RVA = 0x0100
UNWIND_RVA = 0x0200

_CONTEXT_SIZE = 0x4D0
_CONTEXT_FLAGS = 0x30
_GPR = {"rax": 0x78, "rcx": 0x80, "rdx": 0x88, "rbx": 0x90, "rsp": 0x98,
        "rbp": 0xA0, "rsi": 0xA8, "rdi": 0xB0, "r8": 0xB8, "r9": 0xC0,
        "r10": 0xC8, "r11": 0xD0, "r12": 0xD8, "r13": 0xE0, "r14": 0xE8,
        "r15": 0xF0, "rip": 0xF8}
_GPR_ORDER = ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8",
              "r9", "r10", "r11", "r12", "r13", "r14", "r15")
_XMM0 = 0x1A0
NONVOLATILE = ("rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15")

# push rbx; sub rsp, 20h -- with the two unwind codes that describe it.
PROLOG = bytes.fromhex("53" "4883EC20")
PROLOG_CODES = bytes([5, 0x32, 1, 0x30])
PROLOG_FRAME_BYTES = 0x28

_AV = re.compile(r"access violation (?:reading|writing) 0x([0-9A-Fa-f]+)")


class CodeOverread(Exception):
    """The unwinder read a code byte in the guard page after the code."""


class StackFault(Exception):
    """The unwinder faulted outside the guard page (a simulated epilogue
    moved RSP out of the fake stack)."""


@dataclass(frozen=True)
class Unwound:
    handler_rva: int | None
    establisher: int            # relative to the fake stack page
    rip: int
    rsp: int                    # relative to the fake stack page
    nonvolatile: tuple[int, ...]
    xmm: tuple[bytes, ...]      # XMM6..XMM15

    @property
    def in_epilogue(self) -> bool:
        """With a handler declared and the PC past the prolog, the unwinder
        withholds the handler exactly when it took the epilogue path."""
        return self.handler_rva is None


def unwind_info(*, flags: int = UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER,
                version: int = 1, prolog: int = len(PROLOG),
                codes: bytes = PROLOG_CODES, frame_register: int = 0,
                frame_offset: int = 0, chain: tuple[int, int, int] | None = None,
                handler_rva: int = HANDLER_RVA) -> bytes:
    count = len(codes) // 2
    blob = bytes([version | (flags << 3), prolog, count,
                  frame_register | (frame_offset << 4)]) + codes
    if count & 1:
        blob += b"\0\0"
    if flags & UNW_FLAG_CHAININFO:
        assert chain is not None
        blob += struct.pack("<III", *chain)
    elif flags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER):
        blob += struct.pack("<II", handler_rva, 0)
    return blob


class SyntheticImage:
    def __init__(self) -> None:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._ntdll = ctypes.WinDLL("ntdll")
        kernel32.VirtualAlloc.restype = ctypes.c_void_p
        kernel32.VirtualAlloc.argtypes = (
            ctypes.c_void_p, ctypes.c_size_t, ctypes.c_ulong, ctypes.c_ulong)
        kernel32.VirtualProtect.argtypes = (
            ctypes.c_void_p, ctypes.c_size_t, ctypes.c_ulong,
            ctypes.POINTER(ctypes.c_ulong))
        kernel32.VirtualFree.argtypes = (
            ctypes.c_void_p, ctypes.c_size_t, ctypes.c_ulong)
        self._kernel32 = kernel32
        self.base = kernel32.VirtualAlloc(
            None, IMAGE_PAGES * PAGE, 0x3000, 0x04)      # commit, read-write
        if not self.base:
            raise OSError(ctypes.get_last_error(), "VirtualAlloc failed")
        old = ctypes.c_ulong()
        if not kernel32.VirtualProtect(
                self.base + GUARD_PAGE, PAGE, 0x01, ctypes.byref(old)):
            raise OSError(ctypes.get_last_error(), "VirtualProtect failed")
        unwind = self._ntdll.RtlVirtualUnwind
        unwind.restype = ctypes.c_void_p
        unwind.argtypes = (
            ctypes.c_ulong, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_void_p,
            ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_uint64), ctypes.c_void_p)
        self._unwind = unwind
        self._ntdll.RtlAddFunctionTable.restype = ctypes.c_ubyte
        self._ntdll.RtlAddFunctionTable.argtypes = (
            ctypes.c_void_p, ctypes.c_ulong, ctypes.c_uint64)
        self._ntdll.RtlDeleteFunctionTable.restype = ctypes.c_ubyte
        self._ntdll.RtlDeleteFunctionTable.argtypes = (ctypes.c_void_p,)
        self._registered: int | None = None
        self._records = 0

    # -- lifetime ---------------------------------------------------------
    def close(self) -> None:
        self.unregister()
        if self.base:
            self._kernel32.VirtualFree(self.base, 0, 0x8000)
            self.base = 0

    def __enter__(self) -> "SyntheticImage":
        return self

    def __exit__(self, *_exc) -> None:
        self.close()

    # -- contents ---------------------------------------------------------
    def write(self, rva: int, data: bytes) -> None:
        assert 0 <= rva and rva + len(data) <= IMAGE_PAGES * PAGE
        assert not (rva < GUARD_PAGE + PAGE and GUARD_PAGE < rva + len(data))
        ctypes.memmove(self.base + rva, bytes(data), len(data))

    def read(self, rva: int, size: int) -> bytes:
        return ctypes.string_at(self.base + rva, size)

    def set_records(self, records) -> None:
        """`records` are (begin RVA, end RVA, UNWIND_INFO bytes or RVA), sorted by
        begin. An int names the UNWIND_INFO of an earlier record by index."""
        self.unregister()
        cursor = UNWIND_RVA
        placed = []
        for begin, end, info in records:
            if isinstance(info, int):
                placed.append((begin, end, placed[info][2]))
                continue
            cursor = (cursor + 3) & ~3
            self.write(cursor, info)
            placed.append((begin, end, cursor))
            cursor += len(info)
        assert cursor <= HANDLER_RVA
        table = b"".join(struct.pack("<III", *item) for item in placed)
        assert TABLE_RVA + len(table) <= UNWIND_RVA
        self.write(TABLE_RVA, table)
        self._records = len(placed)
        self.placed = tuple(placed)

    def record_rva(self, index: int) -> int:
        return TABLE_RVA + 12 * index

    def register(self) -> None:
        """Make the records visible to RtlLookupFunctionEntry (the unwinder
        consults it for jump targets outside the current record)."""
        self.unregister()
        table = self.base + TABLE_RVA
        if not self._ntdll.RtlAddFunctionTable(table, self._records, self.base):
            raise OSError("RtlAddFunctionTable failed")
        self._registered = table

    def unregister(self) -> None:
        if self._registered is not None:
            self._ntdll.RtlDeleteFunctionTable(self._registered)
            self._registered = None

    def place_code_at_page_end(self, code: bytes) -> int:
        """Write `code` so its last byte is the last byte before the guard
        page; returns its RVA."""
        rva = GUARD_PAGE - len(code)
        assert rva >= CODE_PAGE
        self.write(rva, code)
        return rva

    # -- the probe --------------------------------------------------------
    def unwind(self, pc_rva: int, record_index: int = 0, *,
               stack: bytes | None = None, rsp: int = 0x800,
               registers: dict[str, int] | None = None,
               handler_type: int = UNW_FLAG_EHANDLER) -> Unwound:
        """RtlVirtualUnwind at `pc_rva` with RSP at fake-stack offset `rsp`.
        Every GPR not named in `registers` points at the same stack offset, so
        any frame register yields a readable frame."""
        if stack is None:
            stack = b"".join(
                struct.pack("<Q", 0x5AC0000000000000 | index)
                for index in range(2 * PAGE // 8))
        assert len(stack) == 2 * PAGE
        self.write(STACK_PAGE, stack)
        context = bytearray(_CONTEXT_SIZE)
        struct.pack_into("<I", context, _CONTEXT_FLAGS, 0x10000B)
        stack_va = self.base + STACK_PAGE
        for name in _GPR_ORDER:
            struct.pack_into("<Q", context, _GPR[name], stack_va + rsp)
        for name, value in (registers or {}).items():
            struct.pack_into("<Q", context, _GPR[name], value)
        struct.pack_into("<Q", context, _GPR["rip"], self.base + pc_rva)
        for index in range(16):
            context[_XMM0 + 16 * index:_XMM0 + 16 * index + 16] = bytes(
                [0xA0 | index] * 16)
        self.write(CONTEXT_PAGE, bytes(context))
        handler_data = ctypes.c_void_p()
        establisher = ctypes.c_uint64()
        try:
            handler = self._unwind(
                handler_type, self.base, self.base + pc_rva,
                self.base + self.record_rva(record_index),
                self.base + CONTEXT_PAGE, ctypes.byref(handler_data),
                ctypes.byref(establisher), None)
        except OSError as exc:
            match = _AV.search(str(exc))
            if match is None:
                raise
            address = int(match.group(1), 16)
            if self.base + GUARD_PAGE <= address < self.base + GUARD_PAGE + PAGE:
                raise CodeOverread(hex(address - self.base)) from None
            raise StackFault(hex(address)) from None
        after = self.read(CONTEXT_PAGE, _CONTEXT_SIZE)

        def reg(name: str) -> int:
            return struct.unpack_from("<Q", after, _GPR[name])[0]

        return Unwound(
            handler_rva=None if not handler else handler - self.base,
            establisher=establisher.value - stack_va,
            rip=reg("rip"),
            rsp=reg("rsp") - stack_va,
            nonvolatile=tuple(reg(name) for name in NONVOLATILE),
            xmm=tuple(after[_XMM0 + 16 * index:_XMM0 + 16 * index + 16]
                      for index in range(6, 16)),
        )


def ntdll_version() -> str:
    """File version of the ntdll the probe ran against, for failure messages."""
    try:
        version = ctypes.WinDLL("version")
        path = ctypes.create_unicode_buffer(260)
        ctypes.WinDLL("kernel32").GetSystemDirectoryW(path, 260)
        name = path.value + "\\ntdll.dll"
        size = version.GetFileVersionInfoSizeW(name, None)
        blob = ctypes.create_string_buffer(size)
        version.GetFileVersionInfoW(name, 0, size, blob)
        info = ctypes.c_void_p()
        length = ctypes.c_uint()
        version.VerQueryValueW(blob, "\\", ctypes.byref(info), ctypes.byref(length))
        most, least = struct.unpack_from("<II", ctypes.string_at(info, 16), 8)
        return f"{most >> 16}.{most & 0xFFFF}.{least >> 16}.{least & 0xFFFF}"
    except (OSError, struct.error, ValueError):
        return "unknown"
