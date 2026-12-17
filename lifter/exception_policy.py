"""Which exception-bearing source functions the VM can virtualize (Tier 1).

A virtualized function's original bytes are tombstoned (`E9 rel32` + INT3), but
its source RUNTIME_FUNCTION is retained and the runtime presents its frame to
the unwinder at the exact native IP (native call-outs: the call's return
address; faults inside the interpreter: the faulting instruction). The original
language handler therefore runs exactly as natively -- C++ destructor funclets,
`__finally` funclets and GS cookie checks all execute against the real guest
frame. What the VM cannot do is *resume* inside the function: a `catch` or
`__except` continuation, `_local_unwind`, `setjmp`/`longjmp`, or
`RtlUnwindEx` targeting the function's own frame would transfer control into
tombstoned code.

`classify_unwind` accepts a handler only when it is proven never to resume:

* `__CxxFrameHandler4` / `__GSHandlerCheck_EH4`: FuncInfo4 has no try-block map
  and is not a catch funclet (destructor-only unwind).
* `__CxxFrameHandler3`: FuncInfo has zero try blocks.
* `__C_specific_handler`: every scope entry is a termination handler
  (JumpTarget == 0, i.e. `__finally` only).
* `__GSHandlerCheck`: cookie check only.

Import handlers are identified through their IAT slot names. The static-CRT GS
helpers are identified by exact machine-code fingerprints of the VS2022 CRT
(`__GSHandlerCheck`, `__GSHandlerCheckCommon`, `__security_check_cookie`,
`__GSHandlerCheck_EH4`) with only relocated fields masked; any other build of
those helpers is rejected, as is every other handler, UNWIND_INFO version 3 and
CHAININFO.

`native_call_hazard` rejects native calls (for every selected function, with or
without a handler) to imports that capture or target the caller's frame.

`tier1_decision` then examines every PC the runtime can present for a
handler-bearing function. The unwinder decodes the code bytes at the PC: if
they form an epilogue it treats the frame as already exiting, does not call
the language handler and unwinds by simulating them. INT3 is never an
epilogue, so a tombstoned PC is exact only where the original bytes were not
one either. Both the byte model of that test
(lifter/unwind_epilogue.py, which sees what the unwinder sees, mis-parses
included) and the instruction decode (`starts_epilogue`) must agree:

* neither sees an epilogue: the site is tombstoned like the rest;
* a native call returns to exactly `add rsp, imm; pop ...; ret` with
  `imm >= 0x20`, in a version-1 range, in a function that never names
  XMM6-XMM15: the function is accepted and those bytes are reported as a
  `PreservedEpilogue`, which the planner keeps native so the unwinder decodes
  what it decodes in the source image (the pops and the return address are
  then read above the callee's home space, where the guest stack is the
  native stack);
* anything else (jump-terminated or frame-register epilogues, `ret imm16`,
  an epilogue without the leading add, a fault presented at an epilogue, the
  two views disagreeing) is refused with the reason.

The return address of an in-extent (internal) call is such a PC too: the
lifted CALL writes it to the guest stack, so the unwinder reaches it once it
has unwound the subroutine's part of the frame, and looks the function up
again there. It must not start an epilogue, and a kept epilogue must end in
the function's top-level return so that simulating it leaves the function.

The function's first five bytes are not INT3 either: they hold the tombstone's
`E9 rel32`. The unwinder runs its epilogue test inside the prolog as well and
takes that jump for a tail call, so a PC at the first byte is exact only where
the source image gives the same result (`_PresentedPcs.entry_patch`). A call
may not return anywhere else inside those five bytes; a fault published there
is judged by the planner once the displacement bytes are known.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Callable, Mapping

from iced_x86 import Decoder, FlowControl, Mnemonic, OpKind, Register

try:  # package import
    from . import unwind_epilogue
except ImportError:  # standalone tests/tools put lifter/ on sys.path
    import unwind_epilogue  # type: ignore

UNW_FLAG_EHANDLER = 0x1
UNW_FLAG_UHANDLER = 0x2
UNW_FLAG_CHAININFO = 0x4

Reader = Callable[[int, int], bytes]

# Fingerprints: hex with ".." for bytes the linker relocates (rel32 / disp32).
_GS_HANDLER_CHECK = (
    "4883ec28" "4d8b4138" "488bca" "498bd1" "e8........" "b801000000"
    "4883c428" "c3"
)
_GS_HANDLER_CHECK_COMMON = (
    "4053" "458b18" "488bda" "4183e3f8" "4c8bc9" "41f60004" "4c8bd1" "7413"
    "418b4008" "4d635004" "f7d8" "4c03d1" "4863c8" "4c23d1" "4963c3"
    "4a8b1410" "488b4310" "8b4808" "488b4308" "f64401030f" "7410"
    "0fb6440103" "b9f0ffffff" "4823c1" "4c03c8" "4c33ca" "498bc9" "5b"
    "e9........"
)
_SECURITY_CHECK_COOKIE = (
    "483b0d........" "7510" "48c1c110" "66f7c1ffff" "7501" "c3" "48c1c910"
    "e9........"
)
_GS_HANDLER_CHECK_EH4 = (
    "488bc4" "48895808" "48896810" "48897018" "48897820" "4156" "4883ec20"
    "498b5938" "488bf2" "4d8bf0" "488be9" "498bd1" "488bce" "498bf9"
    "4c8d4304" "e8........" "8b4504" "2466" "f6d8" "b801000000" "451bc9"
    "41f7d9" "4403c8" "44854b04" "7411" "4c8bcf" "4d8bc6" "488bd6" "488bcd"
    "e8........" "488b5c2430" "488b6c2438" "488b742440" "488b7c2448"
    "4883c420" "415e" "c3"
)

# Imports whose callers' frames are captured or targeted: through a call-out
# those would see the call-out frame (setjmp/context capture) or try to resume
# inside the tombstoned function (local unwind).
FRAME_HAZARD_IMPORTS = frozenset({
    "_setjmp", "_setjmpex", "setjmp", "__intrinsic_setjmp",
    "__intrinsic_setjmpex", "_local_unwind", "RtlUnwind", "RtlUnwindEx",
    "RtlCaptureContext", "RtlCaptureContext2", "RtlRestoreContext",
    "RtlVirtualUnwind",
})

_RESUME_FREE = "resume-free"


@dataclass(frozen=True)
class HandlerVerdict:
    flags: int
    handler: str
    accepted: bool
    reason: str
    prolog_size: int = 0


def _matches(blob: bytes, pattern: str) -> bool:
    if len(blob) * 2 < len(pattern):
        return False
    for index in range(0, len(pattern), 2):
        want = pattern[index:index + 2]
        if want != ".." and blob[index // 2] != int(want, 16):
            return False
    return True


def _rel32_target(rva: int, blob: bytes, offset: int) -> int:
    disp, = struct.unpack_from("<i", blob, offset)
    return rva + offset + 4 + disp


class _Identifier:
    def __init__(self, read: Reader, import_names: Mapping[int, str]) -> None:
        self.read = read
        self.import_names = import_names
        self.cache: dict[int, str] = {}

    def _safe_read(self, rva: int, size: int) -> bytes | None:
        try:
            blob = bytes(self.read(rva, size))
        except (ValueError, KeyError, IndexError):
            return None
        return blob if len(blob) == size else None

    def import_thunk(self, rva: int) -> str | None:
        """Name of the import a `jmp qword ptr [rip+slot]` thunk forwards to."""
        blob = self._safe_read(rva, 16)
        if blob is None:
            return None
        instruction = next(iter(Decoder(64, blob, ip=rva)))
        if (instruction.mnemonic == Mnemonic.JMP
                and instruction.op_kind(0) == OpKind.MEMORY
                and instruction.memory_base == Register.RIP):
            return self.import_names.get(instruction.memory_displacement)
        return None

    def identify(self, rva: int) -> str:
        if rva in self.cache:
            return self.cache[rva]
        name = self.import_thunk(rva) or self._local(rva) or f"unknown@0x{rva:X}"
        self.cache[rva] = name
        return name

    def _local(self, rva: int) -> str | None:
        blob = self._safe_read(rva, len(_GS_HANDLER_CHECK_EH4) // 2)
        if blob is None:
            blob = self._safe_read(rva, len(_GS_HANDLER_CHECK) // 2)
            if blob is None:
                return None
        if _matches(blob, _GS_HANDLER_CHECK):
            common = _rel32_target(rva, blob, 15)
            if self._is_gs_common(common):
                return "__GSHandlerCheck"
        if _matches(blob, _GS_HANDLER_CHECK_EH4):
            common = _rel32_target(rva, blob, 0x34)
            frame_handler = _rel32_target(rva, blob, 0x60)
            if (self._is_gs_common(common)
                    and self.import_thunk(frame_handler) == "__CxxFrameHandler4"):
                return "__GSHandlerCheck_EH4"
        return None

    def _is_gs_common(self, rva: int) -> bool:
        blob = self._safe_read(rva, len(_GS_HANDLER_CHECK_COMMON) // 2)
        if blob is None or not _matches(blob, _GS_HANDLER_CHECK_COMMON):
            return False
        check = _rel32_target(rva, blob, len(blob) - 4)
        cookie = self._safe_read(check, len(_SECURITY_CHECK_COOKIE) // 2)
        return cookie is not None and _matches(cookie, _SECURITY_CHECK_COOKIE)


def _fh4_resume_free(read: Reader, funcinfo_rva: int) -> tuple[bool, str]:
    header = read(funcinfo_rva, 1)[0]
    if header & 0x01:
        return False, "FuncInfo4 describes a catch funclet"
    if header & 0x10:
        return False, "FuncInfo4 has a try-block map (catch resumes in the function)"
    return True, _RESUME_FREE


def _fh3_resume_free(read: Reader, funcinfo_rva: int) -> tuple[bool, str]:
    magic, _max_state, _unwind_map, try_blocks = struct.unpack(
        "<IIII", read(funcinfo_rva, 16))
    if magic not in (0x19930520, 0x19930521, 0x19930522):
        return False, "FuncInfo has an unknown magic number"
    if try_blocks:
        return False, "FuncInfo has try blocks (catch resumes in the function)"
    return True, _RESUME_FREE


def _seh_resume_free(read: Reader, scope_rva: int) -> tuple[bool, str]:
    count, = struct.unpack("<I", read(scope_rva, 4))
    if count > 4096:
        return False, "scope table is implausibly large"
    for index in range(count):
        _begin, _end, _handler, jump = struct.unpack(
            "<IIII", read(scope_rva + 4 + 16 * index, 16))
        if jump:
            return False, "scope table has an __except handler (resumes in the function)"
    return True, _RESUME_FREE


def classify_unwind(read: Reader, unwind_info_rva: int,
                    import_names: Mapping[int, str],
                    identifier: _Identifier | None = None) -> HandlerVerdict:
    """Classify one source UNWIND_INFO for Tier-1 virtualization."""
    try:
        head = bytes(read(unwind_info_rva, 4))
    except (ValueError, KeyError, IndexError) as exc:
        return HandlerVerdict(0, "-", False, f"unreadable UNWIND_INFO: {exc}")
    version = head[0] & 7
    flags = head[0] >> 3
    prolog = head[1]
    current_rva = unwind_info_rva
    if flags & UNW_FLAG_CHAININFO:
        # A chained fragment carries no handler itself. Its UNWIND_INFO tail
        # embeds the parent RUNTIME_FUNCTION; follow that bounded, acyclic
        # chain and classify the terminal fragment's unwind data. Version 3
        # has a different payload alignment and remains outside Tier 1.
        seen = {unwind_info_rva}
        current_rva = unwind_info_rva
        for _depth in range(64):
            if version not in (1, 2):
                return HandlerVerdict(
                    flags, "-", False,
                    f"UNWIND_INFO version {version}", prolog,
                )
            if flags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER):
                return HandlerVerdict(
                    flags, "-", False,
                    "CHAININFO fragment illegally carries a handler", prolog,
                )
            tail = current_rva + 4 + 2 * ((head[2] + 1) & ~1)
            try:
                _cbegin, _cend, parent_rva = struct.unpack(
                    "<III", read(tail, 12)
                )
            except (ValueError, KeyError, IndexError, struct.error) as exc:
                return HandlerVerdict(
                    flags, "-", False,
                    f"unreadable chained RUNTIME_FUNCTION: {exc}", prolog,
                )
            if not parent_rva or parent_rva & 3 or parent_rva in seen:
                return HandlerVerdict(
                    flags, "-", False,
                    "malformed or cyclic chained RUNTIME_FUNCTION", prolog,
                )
            seen.add(parent_rva)
            try:
                head = bytes(read(parent_rva, 4))
            except (ValueError, KeyError, IndexError) as exc:
                return HandlerVerdict(
                    flags, "-", False,
                    f"unreadable chained UNWIND_INFO: {exc}", prolog,
                )
            current_rva = parent_rva
            version = head[0] & 7
            flags = head[0] >> 3
            prolog = head[1]
            if not flags & UNW_FLAG_CHAININFO:
                break
        else:
            return HandlerVerdict(
                flags, "-", False, "CHAININFO chain exceeds the depth bound", prolog
            )
    if not flags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER | UNW_FLAG_CHAININFO):
        return HandlerVerdict(flags, "none", True, "no language handler", prolog)
    if version not in (1, 2):
        return HandlerVerdict(flags, "-", False, f"UNWIND_INFO version {version}", prolog)
    tail = current_rva + 4 + 2 * ((head[2] + 1) & ~1)
    identifier = identifier or _Identifier(read, import_names)
    try:
        handler_rva, = struct.unpack("<I", read(tail, 4))
        data = tail + 4
        name = identifier.identify(handler_rva)
        if name == "__CxxFrameHandler4":
            funcinfo, = struct.unpack("<I", read(data, 4))
            ok, why = _fh4_resume_free(read, funcinfo)
        elif name == "__GSHandlerCheck_EH4":
            funcinfo, = struct.unpack("<I", read(data, 4))
            ok, why = _fh4_resume_free(read, funcinfo)
        elif name == "__CxxFrameHandler3":
            funcinfo, = struct.unpack("<I", read(data, 4))
            ok, why = _fh3_resume_free(read, funcinfo)
        elif name == "__C_specific_handler":
            ok, why = _seh_resume_free(read, data)
        elif name == "__GSHandlerCheck":
            ok, why = True, _RESUME_FREE
        else:
            ok, why = False, f"language handler {name} is not proven resume-free"
    except (ValueError, KeyError, IndexError, struct.error) as exc:
        return HandlerVerdict(flags, "-", False, f"unreadable handler data: {exc}", prolog)
    return HandlerVerdict(flags, name, ok, why, prolog)


def native_call_hazard(sites, read: Reader, import_names: Mapping[int, str],
                       identifier: _Identifier | None = None) -> str | None:
    """Reason a native call-out would capture or target the caller's frame."""
    identifier = identifier or _Identifier(read, import_names)
    for site in sites:
        if site.kind == "rip_memory":
            name = import_names.get(site.target_rva)
        else:
            name = identifier.import_thunk(site.target_rva)
        if name in FRAME_HAZARD_IMPORTS:
            return (f"native call at 0x{site.rva:X} to {name} captures or targets "
                    "the caller's frame")
    return None


def starts_epilogue(instructions, rva: int, *, ranges=None,
                    entry_rva: int | None = None) -> bool:
    """True when the x64 unwinder's byte-pattern epilogue test (UNWIND_INFO
    version 1) would classify `rva` as inside an epilogue: an optional leading
    `add rsp, imm` / `lea rsp, [reg+disp]`, any number of register pops, then
    `ret` / `rep ret`, a direct `jmp` leaving the function, or any indirect
    `jmp`.

    A direct `jmp` leaves the function when its target is outside every range
    of the function (gaps between ranges included) or is the function's first
    byte (a recursive tail call); a jump to the first byte of the chained
    fragment holding it does not. `ranges` are the function's `(rva, size)`
    ranges and `entry_rva` its first byte; by default the instructions are one
    contiguous range.

    On instruction boundaries this over-approximates the unwinder (any add or
    lea to RSP, any register pop and any indirect jump count), which only
    rejects more. It cannot see the unwinder's own mis-parses; the byte model
    in lifter/unwind_epilogue.py does, and `tier1_decision` consults both."""
    if not instructions:
        return False
    begin = instructions[0].ip
    end = instructions[-1].ip + instructions[-1].len
    bounds = tuple(
        (range_rva, range_rva + size) for range_rva, size in ranges
    ) if ranges else ((begin, end),)
    if entry_rva is None:
        entry_rva = begin
    own = next((item for item in bounds if item[0] <= rva < item[1]), None)
    by_ip = {instruction.ip: instruction for instruction in instructions}
    cursor = rva
    instruction = by_ip.get(cursor)
    first = True
    while instruction is not None:
        mnemonic = instruction.mnemonic
        if (first and mnemonic in (Mnemonic.ADD, Mnemonic.LEA)
                and instruction.op_count == 2
                and instruction.op_kind(0) == OpKind.REGISTER
                and instruction.op_register(0) == Register.RSP):
            pass
        elif mnemonic == Mnemonic.POP and instruction.op_kind(0) == OpKind.REGISTER:
            pass
        elif mnemonic == Mnemonic.RET:
            return True
        elif mnemonic == Mnemonic.JMP:
            if instruction.op_kind(0) == OpKind.NEAR_BRANCH64:
                target = instruction.near_branch_target
                if own is not None and own[0] <= target < own[1]:
                    return target == own[0] == entry_rva
                if any(low <= target < high for low, high in bounds):
                    return target == entry_rva
                return True
            return True
        else:
            return False
        first = False
        cursor += instruction.len
        instruction = by_ip.get(cursor)
    return False


def return_starts_epilogue(instructions, sites) -> int | None:
    """RVA of a native call whose return address begins an epilogue, else
    None. Natively the unwinder would treat that frame as already exited and
    skip its language handler; on the tombstoned bytes (INT3) it would not."""
    instructions = tuple(instructions)
    for site in sites:
        if starts_epilogue(instructions, site.return_rva):
            return site.rva
    return None


#: Size of the `E9 rel32` jump the tombstone puts at a function's first byte.
ENTRY_PATCH_SIZE = 5

# UNWIND_CODE slots per prolog operation. UWOP_ALLOC_LARGE (1) takes two or
# three by its OpInfo; UWOP_EPILOG (6) exists in version 2 only.
_UNWIND_OP_SLOTS = {0: 1, 2: 1, 3: 1, 4: 2, 5: 3, 8: 2, 9: 3, 10: 1}
_UWOP_SET_FPREG = 3


def _prolog_operations(
        codes: bytes, version: int) -> tuple[tuple[int, int], ...] | None:
    """`(CodeOffset, operation)` of every prolog operation in an UNWIND_INFO
    code array, or None when the array cannot be walked."""
    count = len(codes) // 2
    operations = []
    index = 0
    while index < count:
        offset, packed = codes[2 * index], codes[2 * index + 1]
        operation, op_info = packed & 0xF, packed >> 4
        if operation == 1:
            slots = {0: 2, 1: 3}.get(op_info)
        elif operation == 6 and version == 2:
            slots = 1
        else:
            slots = _UNWIND_OP_SLOTS.get(operation)
        if slots is None or index + slots > count:
            return None
        if operation != 6:
            operations.append((offset, operation))
        index += slots
    return tuple(operations)


def _prolog_code_offsets(codes: bytes, version: int) -> tuple[int, ...] | None:
    """`CodeOffset` of every prolog operation in an UNWIND_INFO code array, or
    None when the array cannot be walked."""
    operations = _prolog_operations(codes, version)
    return None if operations is None else tuple(
        offset for offset, _operation in operations)


@dataclass(frozen=True)
class PreservedEpilogue:
    """Original epilogue bytes `[rva, rva + size)` that stay in the protected
    image because the native call at `call_rva` returns to `rva`."""

    rva: int
    size: int
    call_rva: int


@dataclass(frozen=True)
class Tier1Decision:
    """`reason` is the rejection, or None when the function may be virtualized
    with its source RUNTIME_FUNCTION retained and `preserved` kept native."""

    reason: str | None
    preserved: tuple[PreservedEpilogue, ...] = ()


_XMM_NONVOLATILE = frozenset(
    getattr(Register, f"{prefix}{index}")
    for prefix in ("XMM", "YMM", "ZMM") for index in range(6, 16)
)


def _names_nonvolatile_xmm(instructions) -> bool:
    for instruction in instructions:
        for operand in range(instruction.op_count):
            if (instruction.op_kind(operand) == OpKind.REGISTER
                    and instruction.op_register(operand) in _XMM_NONVOLATILE):
                return True
        if (instruction.memory_base in _XMM_NONVOLATILE
                or instruction.memory_index in _XMM_NONVOLATILE):
            return True
    return False


def _decode_matches(by_ip, rva: int, epilogue) -> bool:
    """The instruction decode at `rva` is exactly the `add rsp, imm`, register
    pops and `ret` the byte grammar parsed, on the same boundaries."""
    cursor = rva
    last = len(epilogue.instruction_lengths) - 1
    for index, length in enumerate(epilogue.instruction_lengths):
        instruction = by_ip.get(cursor)
        if instruction is None or instruction.len != length:
            return False
        if index == 0:
            ok = (instruction.mnemonic == Mnemonic.ADD
                  and instruction.op_count == 2
                  and instruction.op_kind(0) == OpKind.REGISTER
                  and instruction.op_register(0) == Register.RSP
                  and instruction.op_kind(1) != OpKind.REGISTER
                  and instruction.op_kind(1) != OpKind.MEMORY
                  and instruction.immediate(1) == epilogue.stack_adjust)
        elif index == last:
            ok = instruction.mnemonic == Mnemonic.RET and instruction.op_count == 0
        else:
            ok = (instruction.mnemonic == Mnemonic.POP
                  and instruction.op_count == 1
                  and instruction.op_kind(0) == OpKind.REGISTER
                  and instruction.op_register(0)
                  == Register.RAX + epilogue.pops[index - 1])
        if not ok:
            return False
        cursor += length
    return True


class _PresentedPcs:
    """What the unwinder decides at the PCs the runtime presents for one
    handler-bearing function: per-range unwind headers, the byte model and the
    instruction decode."""

    def __init__(self, read: Reader, entry_rva: int, instructions,
                 range_records) -> None:
        self.read = read
        self.entry_rva = entry_rva
        self.instructions = tuple(instructions)
        self.by_ip = {item.ip: item for item in self.instructions}
        self.records = tuple(sorted(range_records))
        self.ranges = tuple(
            (begin, end - begin) for begin, end, _info in self.records)
        self._headers: dict[int, tuple[int, int, int] | None] = {}
        self._code: dict[int, bytes | None] = {}

    def record_of(self, rva: int):
        return next(
            (item for item in self.records if item[0] <= rva < item[1]), None)

    def header(self, record) -> tuple[int, int, int, int, int] | None:
        """(version, flags, frame register, prolog size, unwind code count) of
        a range's own UNWIND_INFO."""
        info_rva = record[2]
        if info_rva not in self._headers:
            try:
                head = bytes(self.read(info_rva, 4)) if info_rva else b""
            except (ValueError, KeyError, IndexError):
                head = b""
            self._headers[info_rva] = (
                (head[0] & 7, head[0] >> 3, head[3] & 0xF, head[1], head[2])
                if len(head) == 4 else None)
        return self._headers[info_rva]

    def code(self, record) -> bytes | None:
        begin, end, _info = record
        if begin not in self._code:
            try:
                blob = bytes(self.read(begin, end - begin))
            except (ValueError, KeyError, IndexError):
                blob = b""
            self._code[begin] = blob if len(blob) == end - begin else None
        return self._code[begin]

    def entry_patch(self, rva: int, record, *, fault: bool) -> str | None:
        """Why a PC that is plain code in the source image is not exact inside
        the tombstone's `E9 rel32`; None when it is, or `rva` is elsewhere.

        At the function's first byte the unwinder takes the jump for a
        tail-call epilogue, in the prolog too: no handler, no unwind code, the
        return address at [RSP]. The source image gives that only inside a
        nonempty prolog none of whose operations applies at offset 0. Past
        the first byte it would decode displacement bytes, which are not known
        before the thunk is placed: no call may return there, and a fault
        published there is left to the planner, which scans the real bytes
        (`virtualization_plan._audit_entry_patch`)."""
        offset = rva - self.entry_rva
        if not 0 <= offset < ENTRY_PATCH_SIZE:
            return None
        if offset:
            return None if fault else (
                "which is inside the tombstone's five-byte entry jump, where "
                "the unwinder would decode displacement bytes")
        version, flags, frame_register, prolog_size, code_count = self.header(record)
        why = ("which is the function's first byte: the unwinder takes the "
               "tombstone's entry jump for a tail-call epilogue, but ")
        if record[0] != rva or flags & UNW_FLAG_CHAININFO:
            return why + "the range holding it is not a primary range starting there"
        if not prolog_size:
            return why + ("with an empty prolog the source image has the "
                          "handler called there")
        try:
            codes = bytes(self.read(record[2] + 4, 2 * code_count))
        except (ValueError, KeyError, IndexError):
            codes = b""
        operations = (_prolog_operations(codes, version)
                      if len(codes) == 2 * code_count else None)
        if operations is None:
            return why + "the range's unwind codes cannot be walked"
        if not all(offset for offset, _operation in operations):
            return why + "an unwind code of the source image applies at offset 0"
        if frame_register and all(
                operation != _UWOP_SET_FPREG for _offset, operation in operations):
            # The unwinder then reports the frame register's value as the
            # establisher frame for the source bytes and RSP for the jump.
            return why + ("the header names a frame register that no unwind "
                          "code establishes")
        return None

    def classify(self, rva: int, *, fault: bool = False):
        """("plain", None): the unwinder sees no epilogue at `rva`, natively or
        on the tombstone. ("epilogue", StrictEpilogue): the bytes may be kept.
        ("invalid", why): `rva` cannot be judged, or the tombstone's entry
        jump is not exact there. ("refuse", why): it is an epilogue, or may be
        one, that cannot be kept. `fault`: `rva` is a published fault RVA, not
        a call's return address."""
        record = self.record_of(rva)
        if record is None or rva not in self.by_ip:
            return "invalid", "which is not an instruction of the function"
        header = self.header(record)
        code = self.code(record)
        if header is None or code is None:
            return "invalid", "whose range has unreadable unwind data"
        version, flags, frame_register, _prolog_size, _code_count = header
        if version not in (1, 2):
            return "invalid", f"whose range uses UNWIND_INFO version {version}"
        begin = record[0]

        def leaves_function(target_offset: int) -> bool:
            target = begin + target_offset
            if any(low <= target < high for low, high, _info in self.records):
                return target == self.entry_rva
            return True

        scanned = unwind_epilogue.scan(
            code, rva - begin, frame_register=frame_register,
            chained=bool(flags & UNW_FLAG_CHAININFO),
            leaves_function=leaves_function)
        decoded = starts_epilogue(
            self.instructions, rva, ranges=self.ranges, entry_rva=self.entry_rva)
        if scanned.in_epilogue is None:
            return "refuse", ("the unwinder's epilogue scan runs past the end "
                              "of the function's range")
        if not scanned.in_epilogue and not decoded:
            patched = self.entry_patch(rva, record, fault=fault)
            return ("invalid", patched) if patched else ("plain", None)
        if version != 1:
            # Version 2 finds epilogues through UWOP_EPILOG codes and never
            # reads code bytes, so INT3 there is probably exact already; that
            # rests on a synthetic probe only, so it stays refused.
            return "refuse", (f"UNWIND_INFO version {version} epilogue "
                              "descriptors are not modeled")
        if scanned.in_epilogue != decoded:
            return "refuse", ("the instruction decode and the unwinder's byte "
                              "scan disagree about the epilogue")
        parsed = unwind_epilogue.parse_strict_ret_epilogue(code, rva - begin)
        if isinstance(parsed, str):
            return "refuse", parsed
        if not _decode_matches(self.by_ip, rva, parsed):
            return "refuse", ("the instruction decode and the unwinder's byte "
                              "scan disagree about the epilogue")
        return "epilogue", parsed


def tier1_decision(read: Reader, import_names: Mapping[int, str],
                   identifier: _Identifier, entry_rva: int,
                   unwind_info_rva: int, unwind_flags: int, call_analysis,
                   instructions, range_records=None) -> Tier1Decision:
    """The single Tier-1 acceptance rule shared by discovery and the planner.

    `range_records` are the function's `(begin_rva, end_rva, unwind_info_rva)`
    RUNTIME_FUNCTION records, the primary and every CHAININFO fragment, each
    with its own UNWIND_INFO. Only a single contiguous range may omit them; it
    is then described by `unwind_info_rva`."""
    hazard = native_call_hazard(
        call_analysis.external_calls, read, import_names, identifier)
    if hazard:
        return Tier1Decision(hazard)
    if not unwind_flags:
        return Tier1Decision(None)
    flag_names = "|".join(
        name for bit, name in (
            (UNW_FLAG_EHANDLER, "EHANDLER"),
            (UNW_FLAG_UHANDLER, "UHANDLER"),
            (UNW_FLAG_CHAININFO, "CHAININFO"),
        ) if unwind_flags & bit
    )
    if not unwind_info_rva:
        return Tier1Decision(
            f"source runtime-function uses unsupported unwind flags {flag_names}")
    verdict = classify_unwind(read, unwind_info_rva, import_names, identifier)
    if not verdict.accepted:
        return Tier1Decision(
            f"source runtime-function uses unsupported unwind flags {flag_names}: "
            f"{verdict.reason}"
        )
    instructions = tuple(instructions)
    if range_records is None:
        if any(item.ip != previous.ip + previous.len
               for previous, item in zip(instructions, instructions[1:])):
            return Tier1Decision(
                "a handler-bearing function with several ranges needs the "
                "unwind record of each range")
        range_records = ((
            instructions[0].ip,
            instructions[-1].ip + instructions[-1].len,
            unwind_info_rva,
        ),) if instructions else ()
    presented = _PresentedPcs(read, entry_rva, instructions, range_records)
    top_level_returns = frozenset(call_analysis.top_level_return_rvas)
    for call_rva in call_analysis.internal_call_rvas:
        call = presented.by_ip.get(call_rva)
        return_rva = call_rva + (call.len if call is not None else 0)
        kind, detail = presented.classify(return_rva)
        if kind == "plain":
            continue
        if kind == "invalid":
            return Tier1Decision(
                f"internal call at 0x{call_rva:X} of a handler-bearing function "
                f"returns to 0x{return_rva:X}, {detail}")
        return Tier1Decision(
            f"internal call at 0x{call_rva:X} returns into an epilogue of a "
            "handler-bearing function: the unwinder reaches that return "
            "address on the guest stack and would decode the tombstone")
    preserved: dict[int, PreservedEpilogue] = {}
    for site in call_analysis.external_calls:
        kind, detail = presented.classify(site.return_rva)
        if kind == "plain":
            continue
        if kind == "invalid":
            return Tier1Decision(
                f"native call at 0x{site.rva:X} of a handler-bearing function "
                f"returns to 0x{site.return_rva:X}, {detail}")
        prefix = (f"native call at 0x{site.rva:X} returns into an epilogue of a "
                  "handler-bearing function")
        if kind == "refuse":
            return Tier1Decision(f"{prefix}: {detail}")
        if _names_nonvolatile_xmm(instructions):
            return Tier1Decision(
                f"{prefix}: the function uses XMM6-XMM15, which a call-out "
                "does not present to the unwinder")
        end = site.return_rva + detail.size
        if end - 1 not in top_level_returns:
            return Tier1Decision(
                f"{prefix}: the epilogue ends in an internal return, after "
                "which the unwinder continues inside the function")
        if site.return_rva < entry_rva + ENTRY_PATCH_SIZE and entry_rva < end:
            return Tier1Decision(
                f"{prefix}: the epilogue overlaps the five-byte entry patch")
        preserved.setdefault(site.return_rva, PreservedEpilogue(
            site.return_rva, detail.size, site.rva))
    for fault_rva in call_analysis.published_fault_rvas:
        kind, detail = presented.classify(fault_rva, fault=True)
        if kind == "invalid":
            return Tier1Decision(
                f"a fault of a handler-bearing function would be presented at "
                f"0x{fault_rva:X}, {detail}")
        if kind != "plain":
            return Tier1Decision(
                f"a fault at 0x{fault_rva:X} would be presented at the start of "
                "an epilogue of a handler-bearing function")
    return Tier1Decision(
        None, tuple(preserved[rva] for rva in sorted(preserved)))


def tier1_rejection(read: Reader, import_names: Mapping[int, str],
                    identifier: _Identifier, entry_rva: int,
                    unwind_info_rva: int, unwind_flags: int, call_analysis,
                    instructions, range_records=None) -> str | None:
    """`tier1_decision(...).reason`: the rejection reason, or None."""
    return tier1_decision(
        read, import_names, identifier, entry_rva, unwind_info_rva,
        unwind_flags, call_analysis, instructions, range_records).reason


def image_reader(sections) -> Reader:
    """A strict mapped-image reader over ParsedPE-style sections."""
    ordered = sorted(sections, key=lambda item: item.rva)

    def read(rva: int, size: int) -> bytes:
        output = bytearray()
        cursor = rva
        end = rva + size
        while cursor < end:
            owner = next(
                (item for item in ordered
                 if item.rva <= cursor < item.rva + len(item.raw)), None)
            if owner is None:
                raise ValueError(f"RVA 0x{cursor:X} is not file-backed")
            take = min(end - cursor, owner.rva + len(owner.raw) - cursor)
            offset = cursor - owner.rva
            output += bytes(owner.raw[offset:offset + take])
            cursor += take
        return bytes(output)

    return read


def import_names_of(parsed) -> dict[int, str]:
    names = {}
    for dll in getattr(parsed, "imports", ()) or ():
        for function in getattr(dll, "funcs", ()) or ():
            if getattr(function, "name", ""):
                names[function.iat_rva] = function.name
    return names


def identifier_for(read: Reader, import_names: Mapping[int, str]) -> _Identifier:
    return _Identifier(read, import_names)


__all__ = [
    "ENTRY_PATCH_SIZE",
    "FRAME_HAZARD_IMPORTS",
    "HandlerVerdict",
    "PreservedEpilogue",
    "Tier1Decision",
    "UNW_FLAG_CHAININFO",
    "UNW_FLAG_EHANDLER",
    "UNW_FLAG_UHANDLER",
    "classify_unwind",
    "identifier_for",
    "image_reader",
    "import_names_of",
    "native_call_hazard",
    "return_starts_epilogue",
    "starts_epilogue",
    "tier1_decision",
    "tier1_rejection",
]
