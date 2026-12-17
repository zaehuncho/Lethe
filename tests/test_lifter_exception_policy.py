"""Tier-1 exception policy: which language handlers may stay on a virtualized
function (lifter/exception_policy.py).

The native proof that accepted handlers behave exactly as natively is
tests/test_native_virtualization_eh_corpus.py; these tests pin the static
classification, including every rejection.
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

pytest.importorskip("iced_x86")
pytest.importorskip("keystone")

from iced_x86 import Decoder  # noqa: E402
from keystone import KS_ARCH_X86, KS_MODE_64, Ks  # noqa: E402

from lifter import exception_policy as policy  # noqa: E402
from lifter import unwind_epilogue  # noqa: E402
from lifter import virtualization_plan as plan  # noqa: E402
from lifter import x64_lifter  # noqa: E402
from lifter.x64_lifter import ExternalCallSite  # noqa: E402

_KS = Ks(KS_ARCH_X86, KS_MODE_64)

# Layout of the synthetic image.
UNWIND = 0x3000
FUNCINFO = 0x3400
HANDLER_THUNK = 0x2000         # jmp [rip -> FH4_SLOT]
OTHER_THUNK = 0x2010           # jmp [rip -> OTHER_SLOT]
CSH_THUNK = 0x2020             # jmp [rip -> CSH_SLOT]
FH3_THUNK = 0x2030             # jmp [rip -> FH3_SLOT]
GS_CHECK = 0x2100
GS_COMMON = 0x2200
GS_COOKIE = 0x2300
GS_EH4 = 0x2400
FH4_SLOT = 0x5000
OTHER_SLOT = 0x5008
CSH_SLOT = 0x5010
FH3_SLOT = 0x5018
SETJMP_SLOT = 0x5020
CAPTURE_SLOT = 0x5028
NAMES = {
    FH4_SLOT: "__CxxFrameHandler4",
    OTHER_SLOT: "_except_handler4_common",
    CSH_SLOT: "__C_specific_handler",
    FH3_SLOT: "__CxxFrameHandler3",
    SETJMP_SLOT: "_setjmp",
    CAPTURE_SLOT: "RtlCaptureContext",
}


def _jmp_slot(rva: int, slot: int) -> bytes:
    return b"\xFF\x25" + struct.pack("<i", slot - (rva + 6))


def _fill(pattern: str, fields: dict[int, bytes]) -> bytearray:
    blob = bytearray()
    for index in range(0, len(pattern), 2):
        pair = pattern[index:index + 2]
        blob.append(0 if pair == ".." else int(pair, 16))
    for offset, value in fields.items():
        blob[offset:offset + len(value)] = value
    return blob


def _rel32(at_rva: int, offset: int, target: int) -> bytes:
    return struct.pack("<i", target - (at_rva + offset + 4))


class _Image:
    def __init__(self) -> None:
        self.memory = bytearray(0x6000)
        self.put(HANDLER_THUNK, _jmp_slot(HANDLER_THUNK, FH4_SLOT))
        self.put(OTHER_THUNK, _jmp_slot(OTHER_THUNK, OTHER_SLOT))
        self.put(CSH_THUNK, _jmp_slot(CSH_THUNK, CSH_SLOT))
        self.put(FH3_THUNK, _jmp_slot(FH3_THUNK, FH3_SLOT))
        self.put(GS_CHECK, _fill(policy._GS_HANDLER_CHECK, {
            15: _rel32(GS_CHECK, 15, GS_COMMON)}))
        common = _fill(policy._GS_HANDLER_CHECK_COMMON, {})
        common[-4:] = _rel32(GS_COMMON, len(common) - 4, GS_COOKIE)
        self.put(GS_COMMON, common)
        self.put(GS_COOKIE, _fill(policy._SECURITY_CHECK_COOKIE, {
            3: struct.pack("<I", 0x100)}))
        self.put(GS_EH4, _fill(policy._GS_HANDLER_CHECK_EH4, {
            0x34: _rel32(GS_EH4, 0x34, GS_COMMON),
            0x60: _rel32(GS_EH4, 0x60, HANDLER_THUNK)}))

    def put(self, rva: int, data: bytes) -> None:
        self.memory[rva:rva + len(data)] = data

    def read(self, rva: int, size: int) -> bytes:
        if rva < 0 or rva + size > len(self.memory):
            raise ValueError("outside image")
        return bytes(self.memory[rva:rva + size])

    def unwind(self, flags: int, handler: int, data: bytes, *,
               version: int = 1, prolog: int = 4, codes: int = 1,
               raw_codes: bytes | None = None, frame_register: int = 0) -> int:
        if raw_codes is None:
            raw_codes = b"\x04\x42" * codes
        codes = len(raw_codes) // 2
        info = bytes([version | (flags << 3), prolog, codes, frame_register])
        info += raw_codes + (b"\0\0" if codes & 1 else b"")
        info += struct.pack("<I", handler) + data
        self.put(UNWIND, info)
        return UNWIND

    def classify(self, flags: int, handler: int, data: bytes, **kwargs):
        rva = self.unwind(flags, handler, data, **kwargs)
        return policy.classify_unwind(self.read, rva, NAMES)


EH = policy.UNW_FLAG_EHANDLER
UH = policy.UNW_FLAG_UHANDLER


@pytest.mark.parametrize(
    ("header", "accepted", "reason"),
    [
        (0x08, True, "resume-free"),                 # unwind map only
        (0x00, True, "resume-free"),
        (0x48, True, "resume-free"),                 # noexcept + unwind map
        (0x18, False, "try-block map"),
        (0x38, False, "try-block map"),
        (0x09, False, "catch funclet"),
    ],
)
def test_frame_handler4_accepts_only_destructor_only_funcinfo(header, accepted, reason):
    image = _Image()
    image.put(FUNCINFO, bytes([header]))
    for handler in (HANDLER_THUNK, GS_EH4):
        verdict = image.classify(EH | UH, handler, struct.pack("<I", FUNCINFO))
        assert verdict.accepted is accepted
        assert reason in verdict.reason
    assert image.classify(UH, HANDLER_THUNK, struct.pack("<I", FUNCINFO)).handler == (
        "__CxxFrameHandler4")
    assert image.classify(UH, GS_EH4, struct.pack("<I", FUNCINFO)).handler == (
        "__GSHandlerCheck_EH4")


def test_gs_handler_check_fingerprint_is_exact():
    image = _Image()
    verdict = image.classify(EH | UH, GS_CHECK, struct.pack("<I", 0x40))
    assert (verdict.accepted, verdict.handler) == (True, "__GSHandlerCheck")

    for rva, offset in ((GS_CHECK, 1), (GS_COMMON, 9), (GS_COOKIE, 8)):
        mutated = _Image()
        mutated.memory[rva + offset] ^= 0x01
        verdict = mutated.classify(EH | UH, GS_CHECK, struct.pack("<I", 0x40))
        assert not verdict.accepted
        assert "not proven resume-free" in verdict.reason


def test_gs_eh4_requires_its_frame_handler_call_to_reach_fh4():
    image = _Image()
    image.put(FUNCINFO, b"\x08")
    image.put(GS_EH4 + 0x60, _rel32(GS_EH4, 0x60, OTHER_THUNK))
    verdict = image.classify(EH | UH, GS_EH4, struct.pack("<I", FUNCINFO))
    assert not verdict.accepted and verdict.handler.startswith("unknown@")


@pytest.mark.parametrize(
    ("jumps", "accepted"),
    [((0, 0), True), ((0,), True), ((), True), ((0, 0x1234), False)],
)
def test_c_specific_handler_accepts_only_finally_scopes(jumps, accepted):
    image = _Image()
    table = struct.pack("<I", len(jumps))
    for jump in jumps:
        table += struct.pack("<IIII", 0x1000, 0x1010, 0x1100, jump)
    verdict = image.classify(EH | UH, CSH_THUNK, table)
    assert verdict.accepted is accepted
    if not accepted:
        assert "__except" in verdict.reason


@pytest.mark.parametrize(
    ("magic", "try_blocks", "accepted"),
    [(0x19930522, 0, True), (0x19930520, 0, True), (0x19930522, 1, False),
     (0x12345678, 0, False)],
)
def test_frame_handler3_requires_no_try_blocks(magic, try_blocks, accepted):
    image = _Image()
    image.put(FUNCINFO, struct.pack("<IIII", magic, 2, 0x3500, try_blocks))
    verdict = image.classify(EH | UH, FH3_THUNK, struct.pack("<I", FUNCINFO))
    assert verdict.accepted is accepted


def test_unknown_handlers_chained_and_new_versions_are_rejected():
    image = _Image()
    verdict = image.classify(EH | UH, OTHER_THUNK, b"\0" * 8)
    assert not verdict.accepted and "_except_handler4_common" in verdict.reason
    verdict = image.classify(EH, 0x1F00, b"\0" * 8)     # zero bytes: unknown
    assert not verdict.accepted and verdict.handler.startswith("unknown@")
    verdict = image.classify(policy.UNW_FLAG_CHAININFO, 0, b"\0" * 12)
    assert not verdict.accepted and "chained RUNTIME_FUNCTION" in verdict.reason
    image.put(FUNCINFO, b"\x08")
    verdict = image.classify(UH, HANDLER_THUNK, struct.pack("<I", FUNCINFO), version=3)
    assert not verdict.accepted and "version 3" in verdict.reason
    verdict = image.classify(0, 0, b"")
    assert verdict.accepted and verdict.handler == "none"


def test_chaininfo_walks_to_the_terminal_handler() -> None:
    image = _Image()
    image.put(FUNCINFO, b"\x08")
    parent = UNWIND + 0x80
    parent_info = bytes([1 | (EH << 3), 4, 1, 0]) + b"\x04\x42\0\0"
    parent_info += struct.pack("<I", HANDLER_THUNK) + struct.pack("<I", FUNCINFO)
    image.put(parent, parent_info)
    child_info = bytes([1 | (policy.UNW_FLAG_CHAININFO << 3), 0, 1, 0])
    child_info += b"\x04\x42\0\0" + struct.pack("<III", 0x2000, 0x2010, parent)
    image.put(UNWIND, child_info)

    verdict = policy.classify_unwind(image.read, UNWIND, NAMES)

    assert verdict.accepted
    assert verdict.handler == "__CxxFrameHandler4"
    assert verdict.flags == EH
    assert verdict.prolog_size == 4


def test_handler_data_pointing_outside_the_image_is_rejected():
    image = _Image()
    verdict = image.classify(UH, HANDLER_THUNK, struct.pack("<I", 0x7FFFFFF0))
    assert not verdict.accepted and "unreadable" in verdict.reason


def test_odd_unwind_code_counts_find_the_handler_after_padding():
    image = _Image()
    image.put(FUNCINFO, b"\x08")
    for codes in (1, 2, 3, 4):
        verdict = image.classify(
            UH, HANDLER_THUNK, struct.pack("<I", FUNCINFO), codes=codes)
        assert verdict.accepted and verdict.handler == "__CxxFrameHandler4", codes


def _decode(source: str, rva: int = 0x1000):
    encoded, _ = _KS.asm(source, addr=rva)
    return tuple(Decoder(64, bytes(encoded), ip=rva))


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("call 0x9000; add rsp, 0x28; ret", True),
        ("call 0x9000; add rsp, 0x28; pop rbx; pop rsi; ret", True),
        ("call 0x9000; pop rbx; ret", True),
        ("call 0x9000; ret", True),
        ("call 0x9000; lea rsp, [rbp+0x10]; pop rbp; ret", True),
        ("call 0x9000; add rsp, 0x28; jmp 0x9000", True),        # tail call
        ("call 0x9000; add rsp, 0x28; jmp qword ptr [rip+0x100]", True),
        ("call 0x9000; mov rbx, [rsp+0x30]; add rsp, 0x20; ret", False),
        ("call 0x9000; nop; add rsp, 0x28; ret", False),
        ("call 0x9000; pop rbx; add rsp, 8; ret", False),
        ("call 0x9000; mov eax, 1; ret", False),
    ],
)
def test_return_into_epilogue_matches_the_unwinder_shape(source, expected):
    instructions = _decode(source)
    call = instructions[0]
    site = ExternalCallSite(call.ip, call.ip + call.len, "direct", 0x9000, 4)
    found = policy.return_starts_epilogue(instructions, (site,))
    assert (found == call.ip) is expected


def test_jump_inside_the_function_is_not_an_epilogue():
    instructions = _decode("call 0x9000; jmp done; nop; done: ret")
    call = instructions[0]
    site = ExternalCallSite(call.ip, call.ip + call.len, "direct", 0x9000, 4)
    assert policy.return_starts_epilogue(instructions, (site,)) is None


def test_a_jump_to_the_functions_own_entry_is_an_epilogue():
    # A recursive tail call: the unwinder treats it as leaving the function.
    instructions = _decode("sub rsp, 0x28; call 0x9000; add rsp, 0x28; jmp 0x1000")
    call = instructions[1]
    assert policy.starts_epilogue(instructions, call.ip + call.len)
    assert not policy.starts_epilogue(
        _decode("sub rsp, 0x28; call 0x9000; add rsp, 0x28; jmp 0x1004"),
        call.ip + call.len)


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        (0x1000, True),      # the function's first byte
        (0x1004, False),     # the primary's interior
        (0x1100, False),     # the chained fragment's own first byte
        (0x10C0, True),      # the gap between the ranges
        (0x9000, True),      # another function
    ],
)
def test_direct_jumps_follow_the_unwinder_across_ranges(target, expected):
    primary = _decode("sub rsp, 0x28; nop; add rsp, 0x28; ret")
    fragment = _decode(f"call 0x9000; jmp {target:#x}", 0x1100)
    ranges = tuple(
        (part[0].ip, part[-1].ip + part[-1].len - part[0].ip)
        for part in (primary, fragment))
    call = fragment[0]
    assert policy.starts_epilogue(
        primary + fragment, call.ip + call.len, ranges=ranges,
        entry_rva=0x1000) is expected


@pytest.mark.parametrize(
    ("version", "codes", "expected"),
    [
        (1, "", ()),
        (1, "0532 0130", (5, 1)),                # alloc small, push rbx
        (1, "0403 0150", (4, 1)),                # set frame register, push rbp
        (1, "0701 0000 0130", (7, 1)),           # alloc large: the size slot is data
        (1, "0711 0000 0000 0130", (7, 1)),
        (1, "0934 0000 0130", (9, 1)),           # save nonvolatile
        (1, "0935 0000 0000 0130", (9, 1)),
        (1, "0E68 0000 0442", (14, 4)),          # save xmm128
        (1, "0E69 0000 0000 0442", (14, 4)),
        (1, "000A", (0,)),                       # machine frame
        (1, "0721 0000", None),                  # alloc large with an unknown size form
        (1, "0407", None),                       # unassigned operation
        (1, "0416 0006", None),                  # UWOP_EPILOG is version 2 only
        (2, "0416 0006 0532 0130", (5, 1)),      # epilogue descriptors are skipped
        (1, "0934", None),                       # cut off by the end of the array
        (1, "0130 0711 0000", None),
    ],
)
def test_prolog_code_offsets_walk_the_unwind_code_array(version, codes, expected):
    assert policy._prolog_code_offsets(bytes.fromhex(codes), version) == expected


def test_the_entry_patch_size_is_the_planners():
    assert policy.ENTRY_PATCH_SIZE == plan.TARGET_ENTRY_PATCH_SIZE == 5


_FIRST_BYTE = ("which is the function's first byte: the unwinder takes the "
               "tombstone's entry jump for a tail-call epilogue, but ")
_EMPTY_PROLOG = "with an empty prolog the source image has the handler called there"
_CODE_AT_ZERO = "an unwind code of the source image applies at offset 0"
_FRAGMENT_BELOW = 0x1000 - 5
_ENTRY_UNWIND = 0x3200


def _first_byte_decision(kind: str, *, prolog: int, codes: str, version: int = 1,
                         frame_register: int = 0):
    """The decision for a handler-bearing function at 0x1000 whose first byte
    the unwinder reaches as `kind`: a published fault, the return address of a
    native call, or the return address of an internal call. Both calls are the
    last instruction of a CHAININFO fragment that ends where the primary
    begins."""
    image = _Image()
    image.put(FUNCINFO, b"")
    rva = image.unwind(UH, HANDLER_THUNK, struct.pack("<I", FUNCINFO),
                       version=version, prolog=prolog,
                       raw_codes=bytes.fromhex(codes), frame_register=frame_register)
    identifier = policy.identifier_for(image.read, NAMES)
    if kind == "fault":
        instructions, analysis = _function(
            image, "mov rax, [rcx]; sub rsp, 0x28; nop; add rsp, 0x28; ret",
            faults=(0x1000,))
        return policy.tier1_decision(
            image.read, NAMES, identifier, 0x1000, rva, UH, analysis, instructions)
    if kind == "native return":
        # The lifter itself refuses this layout (the call would run at the
        # entry's stack depth); the policy must not depend on that.
        primary, _ = _function(image, "sub rsp, 0x28; nop; add rsp, 0x28; ret")
        fragment, analysis = _function(image, "call 0x9000", _FRAGMENT_BELOW)
        analysis.top_level_return_rvas = (primary[-1].ip,)
    else:
        source = (f"sub rsp, 0x28; dec ecx; jz out; add rsp, 0x28; "
                  f"jmp {_FRAGMENT_BELOW:#x}; out: add rsp, 0x28; ret; "
                  "inner: sub rsp, 0x28; mov rax, [rdx]; nop; add rsp, 0x28; ret")
        encoded, _ = _KS.asm(source, addr=0x1000)
        inner = 0x1000 + bytes(encoded).rindex(bytes.fromhex("4883EC28"))
        primary, _ = _function(image, source)
        fragment, _ = _function(image, f"call {inner:#x}", _FRAGMENT_BELOW)
        ranges = tuple((part[0].ip, part[-1].ip + part[-1].len - part[0].ip)
                       for part in (fragment, primary))
        analysis = x64_lifter.analyze_internal_calls(
            b"".join(image.read(*item) for item in ranges), base=0x1000,
            ranges=ranges)
        assert analysis.internal_call_rvas == (_FRAGMENT_BELOW,)
    assert fragment[-1].ip + fragment[-1].len == 0x1000
    primary_end = primary[-1].ip + primary[-1].len
    image.put(CHAIN_UNWIND, bytes([1 | (policy.UNW_FLAG_CHAININFO << 3), 0, 0, 0])
              + struct.pack("<III", 0x1000, primary_end, rva))
    records = ((0x1000, primary_end, rva), (_FRAGMENT_BELOW, 0x1000, CHAIN_UNWIND))
    return policy.tier1_decision(
        image.read, NAMES, identifier, 0x1000, rva, UH, analysis,
        primary + fragment, records)


_FIRST_BYTE_KINDS = {
    "fault": "a fault of a handler-bearing function would be presented at 0x1000, ",
    "native return": (f"native call at 0x{_FRAGMENT_BELOW:X} of a handler-bearing "
                      "function returns to 0x1000, "),
    "internal return": (f"internal call at 0x{_FRAGMENT_BELOW:X} of a handler-bearing "
                        "function returns to 0x1000, "),
}


@pytest.mark.parametrize("kind", sorted(_FIRST_BYTE_KINDS))
@pytest.mark.parametrize(
    ("prolog", "codes", "version", "why"),
    [
        # Inside a nonempty prolog, before any of its operations: natively no
        # handler and no unwind code either, like the jump's "epilogue".
        (4, "0442", 1, None),
        (5, "0532 0130", 1, None),
        (4, "", 1, None),
        (9, "0901 0000 0130", 1, None),          # a zero data slot is not an offset
        (4, "0416 0006 0442", 2, None),
        # Past the (empty) prolog the handler would be called natively.
        (0, "0042", 1, _EMPTY_PROLOG),
        (0, "", 1, _EMPTY_PROLOG),
        # An operation already in effect at offset 0 is undone natively.
        (4, "0042", 1, _CODE_AT_ZERO),
        (4, "0442 000A", 1, _CODE_AT_ZERO),      # .pushframe
        (4, "0407", 1, "the range's unwind codes cannot be walked"),
    ],
)
def test_a_pc_at_the_first_byte_meets_the_entry_jump(kind, prolog, codes, version, why):
    decision = _first_byte_decision(kind, prolog=prolog, codes=codes, version=version)
    if why is None:
        assert decision == policy.Tier1Decision(None, ())
    else:
        assert decision == policy.Tier1Decision(
            _FIRST_BYTE_KINDS[kind] + _FIRST_BYTE + why)


@pytest.mark.parametrize("kind", sorted(_FIRST_BYTE_KINDS))
@pytest.mark.parametrize(
    ("codes", "frame_register", "why"),
    [
        # rbx named as the frame register and never established: ntdll reports
        # rbx as the establisher frame for the source bytes, RSP for the jump.
        ("0742", 3, "the header names a frame register that no unwind code establishes"),
        ("0730 0442", 5, "the header names a frame register that no unwind code establishes"),
        # A save slot whose data word reads like SET_FPREG does not count.
        ("0734 0003", 3, "the header names a frame register that no unwind code establishes"),
        ("0703 0450", 5, None),                  # push rbp; SET_FPREG
        ("0742", 0, None),
    ],
)
def test_a_first_byte_frame_register_needs_its_unwind_code(
        kind, codes, frame_register, why):
    decision = _first_byte_decision(
        kind, prolog=7, codes=codes, frame_register=frame_register)
    if why is None:
        assert decision == policy.Tier1Decision(None, ())
    else:
        assert decision == policy.Tier1Decision(
            _FIRST_BYTE_KINDS[kind] + _FIRST_BYTE + why)


def test_the_first_byte_must_start_a_primary_range():
    # The handler is reached through a chain, so the range holding the first
    # byte is itself a fragment: natively its parent's codes and handler apply.
    image = _Image()
    image.put(FUNCINFO, b"\x08")
    parent = image.unwind(UH, HANDLER_THUNK, struct.pack("<I", FUNCINFO))
    instructions, analysis = _function(
        image, "mov rax, [rcx]; sub rsp, 0x28; nop; add rsp, 0x28; ret",
        faults=(0x1000,))
    end = instructions[-1].ip + instructions[-1].len
    image.put(_ENTRY_UNWIND, bytes([1 | (policy.UNW_FLAG_CHAININFO << 3), 4, 0, 0])
              + struct.pack("<III", 0x2000, 0x2010, parent))
    identifier = policy.identifier_for(image.read, NAMES)
    why = _FIRST_BYTE + "the range holding it is not a primary range starting there"
    assert policy.tier1_rejection(
        image.read, NAMES, identifier, 0x1000, _ENTRY_UNWIND,
        policy.UNW_FLAG_CHAININFO, analysis, instructions,
        ((0x1000, end, _ENTRY_UNWIND),)) == _FIRST_BYTE_KINDS["fault"] + why
    # A record that begins before the function's first byte puts that byte
    # past offset 0 of the unwinder's prolog arithmetic.
    lead = _decode("nop; nop; nop; nop", 0x1000 - 4)
    image.put(0x1000 - 4, b"\x90" * 4)
    assert policy.tier1_rejection(
        image.read, NAMES, identifier, 0x1000, parent, UH, analysis,
        lead + instructions, ((0x1000 - 4, end, parent),)
    ) == _FIRST_BYTE_KINDS["fault"] + why
    assert policy.tier1_decision(
        image.read, NAMES, identifier, 0x1000, parent, UH, analysis,
        instructions, ((0x1000, end, parent),)) == policy.Tier1Decision(None, ())


def test_no_call_may_return_inside_the_entry_jump():
    # Past the first byte the tombstone holds rel32 displacement bytes.
    inside = ("which is inside the tombstone's five-byte entry jump, where the "
              "unwinder would decode displacement bytes")
    for source, length in (("call rax", 2), ("call qword ptr [rcx+8]", 3),
                           ("call qword ptr [rsp+8]", 4)):
        decision, _ = _decide(source + "; nop; nop; nop; add rsp, 0x28; ret")
        assert decision == policy.Tier1Decision(
            f"native call at 0x1000 of a handler-bearing function returns to "
            f"0x{0x1000 + length:X}, " + inside)
    # The first byte after the jump is INT3 like the rest.
    assert _decide("call 0x9000; nop; add rsp, 0x28; ret")[0] == (
        policy.Tier1Decision(None, ()))
    # An in-extent call is judged the same way.
    image = _Image()
    image.put(FUNCINFO, b"\x08")
    rva = image.unwind(UH, HANDLER_THUNK, struct.pack("<I", FUNCINFO))
    instructions, analysis = _function(
        image, "call rax; nop; nop; nop; add rsp, 0x28; ret")
    analysis.external_calls = ()
    analysis.internal_call_rvas = (0x1000,)
    assert policy.tier1_rejection(
        image.read, NAMES, policy.identifier_for(image.read, NAMES), 0x1000,
        rva, UH, analysis, instructions) == (
        "internal call at 0x1000 of a handler-bearing function returns to "
        "0x1002, " + inside)


def test_a_fault_inside_the_entry_jump_is_left_to_the_planner():
    # The displacement bytes the unwinder would decode there are not known
    # before the thunk is placed (virtualization_plan._audit_entry_patch).
    for offset in (1, 2, 3, 4):
        decision, _ = _decide(
            "nop; " * offset + "mov eax, [rcx]; nop; nop; nop; nop; ret",
            faults=(0x1000 + offset,))
        assert decision == policy.Tier1Decision(None, ())


def test_frame_capturing_imports_are_hazards_through_iat_and_thunks():
    image = _Image()
    image.put(0x2040, _jmp_slot(0x2040, CAPTURE_SLOT))
    sites = (ExternalCallSite(0x1000, 0x1006, "rip_memory", SETJMP_SLOT, 4),)
    assert "_setjmp" in policy.native_call_hazard(sites, image.read, NAMES)
    sites = (ExternalCallSite(0x1000, 0x1005, "direct", 0x2040, 4),)
    assert "RtlCaptureContext" in policy.native_call_hazard(sites, image.read, NAMES)
    sites = (ExternalCallSite(0x1000, 0x1005, "direct", HANDLER_THUNK, 4),
             ExternalCallSite(0x1010, 0x1016, "rip_memory", FH4_SLOT, 4))
    assert policy.native_call_hazard(sites, image.read, NAMES) is None


def test_tier1_rejection_combines_every_rule():
    image = _Image()
    image.put(FUNCINFO, b"\x08")
    rva = image.unwind(UH, HANDLER_THUNK, struct.pack("<I", FUNCINFO), prolog=4)
    instructions, analysis = _function(
        image, "sub rsp, 0x28; call 0x9000; nop; add rsp, 0x28; ret")
    identifier = policy.identifier_for(image.read, NAMES)
    decision = policy.tier1_decision(
        image.read, NAMES, identifier, 0x1000, rva, UH, analysis, instructions)
    assert decision == policy.Tier1Decision(None, ())

    tight, analysis = _function(
        image, "sub rsp, 0x28; call 0x9000; add rsp, 0x28; ret")
    call = tight[1]
    decision = policy.tier1_decision(
        image.read, NAMES, identifier, 0x1000, rva, UH, analysis, tight)
    assert decision.reason is None
    assert decision.preserved == (
        policy.PreservedEpilogue(call.ip + call.len, 5, call.ip),)
    # Without a handler nothing is kept: no handler can be skipped.
    assert policy.tier1_decision(
        image.read, NAMES, identifier, 0x1000, 0, 0, analysis, tight
    ) == policy.Tier1Decision(None, ())

    rva = image.unwind(UH, HANDLER_THUNK, struct.pack("<I", FUNCINFO), prolog=0, codes=0)
    analysis = _analysis(instructions, faults=(0x1000,))
    assert policy.tier1_rejection(
        image.read, NAMES, identifier, 0x1000, rva, UH, analysis, instructions
    ) == _FIRST_BYTE_KINDS["fault"] + _FIRST_BYTE + _EMPTY_PROLOG

    image.put(FUNCINFO, b"\x18")
    rva = image.unwind(EH | UH, HANDLER_THUNK, struct.pack("<I", FUNCINFO))
    analysis = _analysis(instructions)
    assert "try-block map" in policy.tier1_rejection(
        image.read, NAMES, identifier, 0x1000, rva, EH | UH, analysis, instructions)


def _analysis(instructions, sites=(), *, faults=()):
    """The call-analysis fields the policy reads, for a function without
    internal calls: every RET is the function's top-level return."""
    return SimpleNamespace(
        external_calls=tuple(sites), published_fault_rvas=tuple(faults),
        internal_call_rvas=(),
        top_level_return_rvas=tuple(
            item.ip for item in instructions if str(item) == "ret"))


def _function(image: _Image, source: str, rva: int = 0x1000, *, faults=()):
    """Assemble `source` into the image; every CALL is a native call site."""
    encoded, _ = _KS.asm(source, addr=rva)
    image.put(rva, bytes(encoded))
    instructions = tuple(Decoder(64, bytes(encoded), ip=rva))
    sites = tuple(
        ExternalCallSite(item.ip, item.ip + item.len, "direct", 0x9000, 4)
        for item in instructions if str(item).startswith("call"))
    return instructions, _analysis(instructions, sites, faults=faults)


def _decide(source: str, *, frame_register: int = 0, version: int = 1,
            faults=(), image: _Image | None = None):
    image = image or _Image()
    image.put(FUNCINFO, b"\x08")
    rva = image.unwind(UH, HANDLER_THUNK, struct.pack("<I", FUNCINFO),
                       version=version)
    image.memory[rva + 3] = frame_register
    instructions, analysis = _function(image, source, faults=faults)
    decision = policy.tier1_decision(
        image.read, NAMES, policy.identifier_for(image.read, NAMES), 0x1000,
        rva, UH, analysis, instructions)
    return decision, instructions


_EPILOGUE_PREFIX = "returns into an epilogue of a handler-bearing function: "


@pytest.mark.parametrize(
    ("source", "kept"),
    [
        ("sub rsp, 0x28; call 0x9000; add rsp, 0x28; ret", 5),
        ("sub rsp, 0x20; nop; nop; nop; nop; call 0x9000; add rsp, 0x20; ret", 5),
        ("push rbx; push rsi; sub rsp, 0x28; call 0x9000; add rsp, 0x28; "
         "pop rsi; pop rbx; ret", 7),
        ("push r12; push r15; sub rsp, 0x28; call 0x9000; add rsp, 0x28; "
         "pop r15; pop r12; ret", 9),
        ("sub rsp, 0x128; call 0x9000; add rsp, 0x128; ret", 8),
    ],
)
def test_canonical_return_site_epilogues_are_kept(source, kept):
    decision, instructions = _decide(source)
    call = next(item for item in instructions if str(item).startswith("call"))
    assert decision == policy.Tier1Decision(
        None, (policy.PreservedEpilogue(call.ip + call.len, kept, call.ip),))


def test_every_return_site_gets_its_own_kept_range():
    decision, instructions = _decide(
        "sub rsp, 0x28; test rcx, rcx; jz other; call 0x9000; add rsp, 0x28; ret; "
        "other: call 0x9000; nop; call 0x9000; add rsp, 0x28; ret")
    calls = [item for item in instructions if str(item).startswith("call")]
    assert decision.reason is None
    # The middle call returns to a NOP: its site stays tombstoned.
    assert decision.preserved == tuple(
        policy.PreservedEpilogue(call.ip + call.len, 5, call.ip)
        for call in (calls[0], calls[2]))


@pytest.mark.parametrize(
    ("source", "frame_register", "why"),
    [
        ("call 0x9000; pop rbx; ret", 0,
         "the epilogue reads stack slots inside the callee's home space "
         "(no add rsp before its pops or ret)"),
        ("call 0x9000; ret", 0,
         "the epilogue reads stack slots inside the callee's home space "
         "(no add rsp before its pops or ret)"),
        ("call 0x9000; add rsp, 0x18; pop rbx; ret", 0,
         "the epilogue reads stack slots inside the callee's home space "
         "(add rsp, 0x18)"),
        ("call 0x9000; add rsp, 0x28; jmp 0x9000", 0,
         "the epilogue ends in a jump, whose classification depends on the "
         "function table"),
        ("call 0x9000; add rsp, 0x28; pop rbx; jmp qword ptr [rip+0x100]", 0,
         "the epilogue ends in a jump, whose classification depends on the "
         "function table"),
        ("call 0x9000; lea rsp, [rbp+0x10]; pop rbp; ret", 5,
         "the epilogue restores RSP through a frame register"),
        ("call 0x9000; add rsp, 0x28; ret 8", 0,
         "the epilogue is not the canonical add rsp / pop / ret sequence"),
        ("call 0x9000; add rsp, 0x28; .byte 0xF3, 0xC3", 0,
         "the epilogue is not the canonical add rsp / pop / ret sequence"),
        ("call 0x9000; add rsp, 0x28; .byte 0xF2, 0xC3", 0,
         "the epilogue is not the canonical add rsp / pop / ret sequence"),
        ("call 0x9000; add rsp, 0x28; pop rsp; ret", 0,
         "the epilogue is not the canonical add rsp / pop / ret sequence"),
        ("call 0x9000; add rsp, 0x28; .byte 0x48, 0x5B; ret", 0,
         "the epilogue is not the canonical add rsp / pop / ret sequence"),
        ("call 0x9000; add rsp, -8; ret", 0,
         "the epilogue is not the canonical add rsp / pop / ret sequence"),
        # The decode sees `lea rsp, [rbp+10h]`; an unwinder without a frame
        # register does not. The two must agree before anything is decided.
        ("call 0x9000; lea rsp, [rbp+0x10]; pop rbp; ret", 0,
         "the instruction decode and the unwinder's byte scan disagree about "
         "the epilogue"),
        ("call 0x9000; add rsp, 0x28; jmp rax", 0,
         "the instruction decode and the unwinder's byte scan disagree about "
         "the epilogue"),
        ("call 0x9000; add rsp, 0x28; pop rbx", 0,
         "the unwinder's epilogue scan runs past the end of the function's range"),
        ("sub rsp, 0x28; movaps xmm6, xmm0; call 0x9000; add rsp, 0x28; ret", 0,
         "the function uses XMM6-XMM15, which a call-out does not present to "
         "the unwinder"),
        ("sub rsp, 0x28; movsd xmm0, qword ptr [rsp+0x20]; addsd xmm0, xmm15; "
         "call 0x9000; add rsp, 0x28; ret", 0,
         "the function uses XMM6-XMM15, which a call-out does not present to "
         "the unwinder"),
        ("call rax; add rsp, 0x28; ret", 0,
         "the epilogue overlaps the five-byte entry patch"),
    ],
)
def test_other_return_site_epilogues_are_refused_precisely(
        source, frame_register, why):
    decision, instructions = _decide(source, frame_register=frame_register)
    call = instructions[0] if str(instructions[0]).startswith("call") else next(
        item for item in instructions if str(item).startswith("call"))
    assert decision.preserved == ()
    assert decision.reason == (
        f"native call at 0x{call.ip:X} " + _EPILOGUE_PREFIX + why)


@pytest.mark.parametrize(
    ("decoded", "image_bytes"),
    [
        ("add rsp, 0x28; ret", "4883C430 C3"),                   # another immediate
        ("add rsp, 0x28; pop rbx; ret", "4883C428 5F C3"),       # another register
        ("add rsp, 0x28; pop r15; ret", "4883C428 58 5F C3"),    # other boundaries
        ("add rsp, 0x28; pop rbx; ret", "4883C428 C3 C3"),       # a pop for the ret
    ],
)
def test_the_decode_must_match_the_kept_bytes_instruction_for_instruction(
        decoded, image_bytes):
    # Both callers decode the instructions from the image, so the two views
    # can only differ like this through a caller's mistake. Each of them alone
    # still calls the site an epilogue; the kept bytes would be the image's.
    image = _Image()
    source = "sub rsp, 0x28; call 0x9000; " + decoded
    decision, instructions = _decide(source, image=image)
    call = instructions[1]
    return_rva = call.ip + call.len
    end = instructions[-1].ip + instructions[-1].len
    assert decision == policy.Tier1Decision(None, (
        policy.PreservedEpilogue(return_rva, end - return_rva, call.ip),))

    replacement = bytes.fromhex(image_bytes)
    assert len(replacement) == end - return_rva
    image.put(return_rva, replacement)
    assert unwind_epilogue.strict_ret_epilogue(
        image.read(0x1000, end - 0x1000), return_rva - 0x1000) is not None
    assert policy.starts_epilogue(instructions, return_rva)
    site = ExternalCallSite(call.ip, return_rva, "direct", 0x9000, 4)
    assert policy.tier1_decision(
        image.read, NAMES, policy.identifier_for(image.read, NAMES), 0x1000,
        UNWIND, UH, _analysis(instructions, (site,)), instructions,
    ) == policy.Tier1Decision(
        f"native call at 0x{call.ip:X} " + _EPILOGUE_PREFIX
        + "the instruction decode and the unwinder's byte scan disagree about "
        "the epilogue")


def test_the_decode_cross_check_compares_every_instruction():
    # The cases above reach `_decode_matches` through the policy, where the
    # epilogue test on the decode has already filtered some of them out.
    epilogue = unwind_epilogue.parse_strict_ret_epilogue(
        bytes.fromhex("4883C428 5B C3"), 0)

    def matches(source: str) -> bool:
        return policy._decode_matches(
            {item.ip: item for item in _decode(source)}, 0x1000, epilogue)

    assert matches("add rsp, 0x28; pop rbx; ret")
    assert matches("nop; add rsp, 0x28; pop rbx; ret") is False
    assert not matches("sub rsp, 0x28; pop rbx; ret")
    assert not matches("add rbx, 0x28; pop rbx; ret")
    assert not matches("add rsp, 0x20; pop rbx; ret")
    assert not matches("add rsp, 0x28; push rbx; ret")     # same size and register
    assert not matches("add rsp, 0x28; pop rdi; ret")
    assert not matches("add rsp, 0x28; pop rbx; nop")
    assert not matches("add rsp, 0x28; pop rbx; .byte 0xF3, 0xC3")   # rep ret
    assert not matches("add rsp, 0x28; pop rbx")


def test_the_frame_register_misparse_is_seen_by_the_byte_model():
    # `lea rsp, [r8+rdx-3Dh]; nop` to a decoder; with r12 as the frame
    # register the unwinder reads `lea rsp, [r12+10h]; ret` (see
    # tests/test_lifter_unwind_epilogue_model.py). INT3 there would not be exact.
    source = "call 0x9000; .byte 0x49, 0x8D, 0x64, 0x10, 0xC3; nop; ret"
    decision, _ = _decide(source, frame_register=12)
    assert decision.reason.endswith(
        "the instruction decode and the unwinder's byte scan disagree about "
        "the epilogue")
    plain, _ = _decide(source, frame_register=0)
    assert plain == policy.Tier1Decision(None, ())


def test_version_2_ranges_refuse_an_epilogue_return_site():
    decision, _ = _decide(
        "sub rsp, 0x28; call 0x9000; add rsp, 0x28; ret", version=2)
    assert decision.reason.endswith(
        _EPILOGUE_PREFIX + "UNWIND_INFO version 2 epilogue descriptors are not modeled")
    assert _decide("sub rsp, 0x28; call 0x9000; nop; add rsp, 0x28; ret",
                   version=2)[0] == policy.Tier1Decision(None, ())


def test_a_fault_presented_at_an_epilogue_start_is_refused():
    source = "sub rsp, 0x28; mov rax, [rcx]; add rsp, 0x28; ret"
    assert _decide(source, faults=(0x1004,))[0] == policy.Tier1Decision(None, ())
    decision, _ = _decide(source, faults=(0x1004, 0x1007))
    assert decision.reason == (
        "a fault at 0x1007 would be presented at the start of an epilogue of a "
        "handler-bearing function")


def test_a_return_address_outside_the_function_is_refused():
    image = _Image()
    image.put(FUNCINFO, b"\x08")
    rva = image.unwind(UH, HANDLER_THUNK, struct.pack("<I", FUNCINFO))
    instructions, _ = _function(image, "sub rsp, 0x28; call 0x9000")
    call = instructions[1]
    site = ExternalCallSite(call.ip, call.ip + call.len, "direct", 0x9000, 4)
    analysis = _analysis(instructions, (site,))
    assert policy.tier1_rejection(
        image.read, NAMES, policy.identifier_for(image.read, NAMES), 0x1000,
        rva, UH, analysis, instructions) == (
        f"native call at 0x{call.ip:X} of a handler-bearing function returns "
        f"to 0x{call.ip + call.len:X}, which is not an instruction of the function")


def test_a_return_address_inside_an_instruction_is_refused():
    image = _Image()
    image.put(FUNCINFO, b"")
    rva = image.unwind(UH, HANDLER_THUNK, struct.pack("<I", FUNCINFO))
    instructions, _ = _function(
        image, "sub rsp, 0x28; call 0x9000; add rsp, 0x28; ret")
    call = instructions[1]
    site = ExternalCallSite(call.ip, call.ip + call.len + 1, "direct", 0x9000, 4)
    analysis = _analysis(instructions, (site,))
    assert "which is not an instruction of the function" in (
        policy.tier1_rejection(
            image.read, NAMES, policy.identifier_for(image.read, NAMES), 0x1000,
            rva, UH, analysis, instructions))


CHAIN_UNWIND = 0x3100
FRAGMENT = 0x1100


def _chained(image: _Image, primary: str, fragment: str, *,
             fragment_version: int = 1):
    """A primary range with the handler and one CHAININFO fragment."""
    image.put(FUNCINFO, b"\x08")
    rva = image.unwind(UH, HANDLER_THUNK, struct.pack("<I", FUNCINFO))
    first, _ = _function(image, primary)
    second, _ = _function(image, fragment, FRAGMENT)
    first_end = first[-1].ip + first[-1].len
    second_end = second[-1].ip + second[-1].len
    image.put(CHAIN_UNWIND, bytes([
        fragment_version | (policy.UNW_FLAG_CHAININFO << 3), 0, 0, 0,
    ]) + struct.pack("<III", 0x1000, first_end, rva))
    instructions = first + second
    sites = tuple(
        ExternalCallSite(item.ip, item.ip + item.len, "direct", 0x9000, 4)
        for item in instructions if str(item).startswith("call"))
    records = ((0x1000, first_end, rva), (FRAGMENT, second_end, CHAIN_UNWIND))
    return instructions, _analysis(instructions, sites), rva, records


def test_a_return_site_in_a_chained_fragment_is_kept():
    image = _Image()
    instructions, analysis, rva, records = _chained(
        image, "sub rsp, 0x28; test rcx, rcx; jz 0x1100; add rsp, 0x28; ret",
        "call 0x9000; add rsp, 0x28; ret")
    call = next(item for item in instructions if str(item).startswith("call"))
    decision = policy.tier1_decision(
        image.read, NAMES, policy.identifier_for(image.read, NAMES), 0x1000,
        rva, UH, analysis, instructions, records)
    assert decision == policy.Tier1Decision(
        None, (policy.PreservedEpilogue(call.ip + call.len, 5, call.ip),))


def test_ranges_with_unreadable_or_unknown_unwind_info_are_refused():
    image = _Image()
    instructions, analysis, rva, records = _chained(
        image, "sub rsp, 0x28; test rcx, rcx; jz 0x1100; add rsp, 0x28; ret",
        "call 0x9000; nop; add rsp, 0x28; ret", fragment_version=3)
    identifier = policy.identifier_for(image.read, NAMES)
    call = next(item for item in instructions if str(item).startswith("call"))
    assert policy.tier1_rejection(
        image.read, NAMES, identifier, 0x1000, rva, UH, analysis, instructions,
        records) == (
        f"native call at 0x{call.ip:X} of a handler-bearing function returns "
        f"to 0x{call.ip + call.len:X}, whose range uses UNWIND_INFO version 3")
    unreadable = (records[0], (*records[1][:2], 0x7FFF0000))
    assert policy.tier1_rejection(
        image.read, NAMES, identifier, 0x1000, rva, UH, analysis, instructions,
        unreadable).endswith("whose range has unreadable unwind data")
    # The same checks guard a fault presented in such a range.
    faults = _analysis(instructions, faults=(0x1105,))
    assert policy.tier1_rejection(
        image.read, NAMES, identifier, 0x1000, rva, UH, faults, instructions,
        records) == (
        "a fault of a handler-bearing function would be presented at 0x1105, "
        "whose range uses UNWIND_INFO version 3")


def test_each_range_is_judged_by_its_own_unwind_info():
    # The fragment's own UNWIND_INFO is version 2; the primary's is version 1.
    image = _Image()
    instructions, analysis, rva, records = _chained(
        image, "sub rsp, 0x28; test rcx, rcx; jz 0x1100; add rsp, 0x28; ret",
        "call 0x9000; add rsp, 0x28; ret", fragment_version=2)
    reason = policy.tier1_rejection(
        image.read, NAMES, policy.identifier_for(image.read, NAMES), 0x1000,
        rva, UH, analysis, instructions, records)
    assert reason.endswith("UNWIND_INFO version 2 epilogue descriptors are not modeled")
    # Without per-range records the fragment's bytes are not even in range.
    assert "not an instruction" not in reason


def test_a_function_with_several_ranges_needs_its_range_records():
    # Without them the default single range would span the gap between the
    # ranges and judge the fragment by the primary's UNWIND_INFO.
    image = _Image()
    instructions, analysis, rva, records = _chained(
        image, "sub rsp, 0x28; test rcx, rcx; jz 0x1100; add rsp, 0x28; ret",
        "call 0x9000; add rsp, 0x28; ret", fragment_version=2)
    image.put(records[0][1], b"\xCC" * (FRAGMENT - records[0][1]))
    identifier = policy.identifier_for(image.read, NAMES)
    assert policy.tier1_rejection(
        image.read, NAMES, identifier, 0x1000, rva, UH, analysis, instructions
    ) == ("a handler-bearing function with several ranges needs the unwind "
          "record of each range")
    # The primary's header in every record is the same mistake, and it is why
    # each caller has to pass each range's own record.
    assert policy.tier1_decision(
        image.read, NAMES, identifier, 0x1000, rva, UH, analysis, instructions,
        tuple((begin, end, rva) for begin, end, _info in records),
    ).preserved != ()


@pytest.mark.parametrize(
    ("fragment", "outcome"),
    [
        # The unwinder does not take a jump to the first byte of the chained
        # fragment holding it for an epilogue (CHAININFO in that range's own
        # header), nor a jump into a sibling range of the same function.
        ("nop; call 0x9000; add rsp, 0x28; jmp 0x1100", None),
        ("nop; call 0x9000; add rsp, 0x28; jmp 0x1004", None),
        # The function's first byte, the gap and another function are.
        ("nop; call 0x9000; add rsp, 0x28; jmp 0x1000", "jump"),
        ("nop; call 0x9000; add rsp, 0x28; jmp 0x10C0", "jump"),
        ("nop; call 0x9000; add rsp, 0x28; jmp 0x9000", "jump"),
    ],
)
def test_jumps_after_a_native_call_in_a_chained_fragment(fragment, outcome):
    image = _Image()
    instructions, analysis, rva, records = _chained(
        image, "sub rsp, 0x28; test rcx, rcx; jz 0x1100; add rsp, 0x28; ret",
        fragment)
    decision = policy.tier1_decision(
        image.read, NAMES, policy.identifier_for(image.read, NAMES), 0x1000,
        rva, UH, analysis, instructions, records)
    if outcome is None:
        assert decision == policy.Tier1Decision(None, ())
    else:
        assert decision.preserved == ()
        assert decision.reason.endswith(
            _EPILOGUE_PREFIX + "the epilogue ends in a jump, whose "
            "classification depends on the function table")


def test_a_jump_from_the_primary_to_a_fragment_is_not_an_epilogue():
    image = _Image()
    instructions, analysis, rva, records = _chained(
        image, "sub rsp, 0x28; call 0x9000; jmp 0x1100",
        "nop; add rsp, 0x28; ret")
    assert policy.tier1_decision(
        image.read, NAMES, policy.identifier_for(image.read, NAMES), 0x1000,
        rva, UH, analysis, instructions, records) == policy.Tier1Decision(None, ())


def test_a_kept_epilogue_is_at_most_forty_bytes():
    # add rsp, imm32 (7) + sixteen REX pops (32) + ret (1) is the longest
    # epilogue the planner admits (unwind_epilogue.MAX_PRESERVED_BYTES).
    assert unwind_epilogue.MAX_PRESERVED_BYTES == 40
    longest = "call 0x9000; add rsp, 0x128; " + "pop r8; " * 16 + "ret"
    decision, instructions = _decide(longest)
    call = instructions[0]
    assert decision == policy.Tier1Decision(
        None, (policy.PreservedEpilogue(call.ip + call.len, 40, call.ip),))
    decision, _ = _decide("call 0x9000; add rsp, 0x128; " + "pop r8; " * 17 + "ret")
    assert decision.preserved == ()
    assert decision.reason.endswith(
        _EPILOGUE_PREFIX + "the epilogue is longer than the 40 bytes that may "
        "stay native")


def _decide_analyzed(source: str, *, flags: int = UH):
    """The decision for `source` with the lifter's own call analysis, so that
    in-extent calls are internal calls with their real return roles."""
    image = _Image()
    image.put(FUNCINFO, b"\x08")
    rva = image.unwind(UH, HANDLER_THUNK, struct.pack("<I", FUNCINFO))
    encoded, _ = _KS.asm(source, addr=0x1000)
    code = bytes(encoded)
    image.put(0x1000, code)
    analysis = x64_lifter.analyze_internal_calls(code, base=0x1000)
    decision = policy.tier1_decision(
        image.read, NAMES, policy.identifier_for(image.read, NAMES), 0x1000,
        rva if flags else 0, flags, analysis, tuple(Decoder(64, code, ip=0x1000)))
    return decision, analysis


_INNER_KEPT = "inner: sub rsp, 0x28; call 0x9000; add rsp, 0x28; ret"
_INNER_PLAIN = "inner: sub rsp, 0x28; call 0x9000; nop; add rsp, 0x28; ret"


def test_a_kept_epilogue_must_end_in_the_top_level_return():
    # The native call sits in an internal subroutine. Simulating its epilogue
    # pops the internal return address, so the unwinder's next frame is this
    # same function at a PC nobody classified.
    decision, analysis = _decide_analyzed(
        "sub rsp, 0x28; call inner; nop; add rsp, 0x28; ret; " + _INNER_KEPT)
    site, = analysis.external_calls
    assert analysis.internal_return_rvas == (site.return_rva + 4,)
    assert decision.preserved == ()
    assert decision.reason == (
        f"native call at 0x{site.rva:X} " + _EPILOGUE_PREFIX
        + "the epilogue ends in an internal return, after which the unwinder "
        "continues inside the function")


@pytest.mark.parametrize(
    "source",
    [
        "sub rsp, 0x28; call inner; add rsp, 0x28; ret; " + _INNER_KEPT,
        "sub rsp, 0x28; call inner; add rsp, 0x28; ret; " + _INNER_PLAIN,
        "push rbx; sub rsp, 0x20; call inner; add rsp, 0x20; pop rbx; ret; "
        + _INNER_PLAIN,
        "sub rsp, 0x28; call inner; add rsp, 0x28; jmp 0x9000; " + _INNER_PLAIN,
    ],
)
def test_an_internal_call_may_not_return_into_an_epilogue(source):
    # The lifted CALL leaves that return address on the guest stack; the
    # unwinder reaches it after the subroutine's frame and would decode INT3
    # where the source image has an epilogue.
    decision, analysis = _decide_analyzed(source)
    call, = analysis.internal_call_rvas
    assert decision.preserved == ()
    assert decision.reason == (
        f"internal call at 0x{call:X} returns into an epilogue of a "
        "handler-bearing function: the unwinder reaches that return address "
        "on the guest stack and would decode the tombstone")
    # Without a language handler there is nothing for the unwinder to skip.
    assert _decide_analyzed(source, flags=0)[0] == policy.Tier1Decision(None, ())


def test_internal_calls_that_return_to_plain_code_are_accepted():
    decision, analysis = _decide_analyzed(
        "sub rsp, 0x28; call inner; nop; call 0x9000; add rsp, 0x28; ret; "
        + _INNER_PLAIN)
    assert len(analysis.internal_call_rvas) == 1
    assert len(analysis.external_calls) == 2
    top_level, = analysis.top_level_return_rvas
    outer = next(site for site in analysis.external_calls
                 if site.return_rva + 4 == top_level)
    # Only the top-level site is kept; the subroutine's call returns to a NOP.
    assert decision == policy.Tier1Decision(
        None, (policy.PreservedEpilogue(outer.return_rva, 5, outer.rva),))
