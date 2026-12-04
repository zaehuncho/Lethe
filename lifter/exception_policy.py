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
`return_starts_epilogue` rejects, for handler-bearing functions, a native call
whose return address begins an epilogue: natively the unwinder would treat that
frame as already exited and skip its handler, but on tombstoned bytes it would
not detect the epilogue.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Callable, Mapping

from iced_x86 import Decoder, FlowControl, Mnemonic, OpKind, Register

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


def starts_epilogue(instructions, rva: int) -> bool:
    """True when the x64 unwinder's byte-pattern epilogue test (UNWIND_INFO
    version 1) would classify `rva` as inside an epilogue: an optional leading
    `add rsp, imm` / `lea rsp, [reg+disp]`, any number of register pops, then
    `ret` / `rep ret`, a direct `jmp` leaving the function, or any indirect
    `jmp`. Over-approximates the unwinder (any such shape counts), which only
    rejects more."""
    if not instructions:
        return False
    begin = instructions[0].ip
    end = instructions[-1].ip + instructions[-1].len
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
                return not begin <= target < end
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


def entry_fault_hazard(unwind_prolog_size: int, entry_rva: int,
                       published_fault_rvas) -> bool:
    """A fault presented at the function entry sees the tombstone's `E9 rel32`
    there, which the unwinder takes for a tail-jump epilogue (no handler call).
    Natively that matches only when the entry is inside a nonempty prolog
    (no handler call either); with a zero-size prolog the native unwinder
    would call the handler, so such a function is rejected."""
    return unwind_prolog_size == 0 and entry_rva in tuple(published_fault_rvas)


def tier1_rejection(read: Reader, import_names: Mapping[int, str],
                    identifier: _Identifier, entry_rva: int,
                    unwind_info_rva: int, unwind_flags: int, call_analysis,
                    instructions) -> str | None:
    """The single Tier-1 acceptance rule shared by discovery and the planner.

    Returns a rejection reason, or None when the function may be virtualized
    with its source RUNTIME_FUNCTION retained."""
    hazard = native_call_hazard(
        call_analysis.external_calls, read, import_names, identifier)
    if hazard:
        return hazard
    if not unwind_flags:
        return None
    flag_names = "|".join(
        name for bit, name in (
            (UNW_FLAG_EHANDLER, "EHANDLER"),
            (UNW_FLAG_UHANDLER, "UHANDLER"),
            (UNW_FLAG_CHAININFO, "CHAININFO"),
        ) if unwind_flags & bit
    )
    if not unwind_info_rva:
        return f"source runtime-function uses unsupported unwind flags {flag_names}"
    verdict = classify_unwind(read, unwind_info_rva, import_names, identifier)
    if not verdict.accepted:
        return (
            f"source runtime-function uses unsupported unwind flags {flag_names}: "
            f"{verdict.reason}"
        )
    call = return_starts_epilogue(instructions, call_analysis.external_calls)
    if call is not None:
        return (
            f"native call at 0x{call:X} returns into an epilogue of a "
            "handler-bearing function"
        )
    if entry_fault_hazard(verdict.prolog_size, entry_rva,
                          call_analysis.published_fault_rvas):
        return (
            "a fault at the entry of a handler-bearing function with an empty "
            "prolog cannot be presented exactly"
        )
    return None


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
    "FRAME_HAZARD_IMPORTS",
    "HandlerVerdict",
    "UNW_FLAG_CHAININFO",
    "UNW_FLAG_EHANDLER",
    "UNW_FLAG_UHANDLER",
    "classify_unwind",
    "identifier_for",
    "image_reader",
    "import_names_of",
    "entry_fault_hazard",
    "native_call_hazard",
    "return_starts_epilogue",
    "starts_epilogue",
    "tier1_rejection",
]
