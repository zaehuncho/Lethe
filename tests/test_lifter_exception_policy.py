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
               version: int = 1, prolog: int = 4, codes: int = 1) -> int:
        info = bytes([version | (flags << 3), prolog, codes, 0])
        info += b"\x04\x42" * codes + (b"\0\0" if codes & 1 else b"")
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


def test_entry_fault_hazard_only_without_a_prolog():
    assert policy.entry_fault_hazard(0, 0x1000, (0x1000,))
    assert not policy.entry_fault_hazard(4, 0x1000, (0x1000,))
    assert not policy.entry_fault_hazard(0, 0x1000, (0x1004,))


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
    instructions = _decode("sub rsp, 0x28; call 0x9000; nop; add rsp, 0x28; ret")
    call = instructions[1]
    site = ExternalCallSite(call.ip, call.ip + call.len, "direct", 0x9000, 4)
    analysis = SimpleNamespace(external_calls=(site,), published_fault_rvas=())
    identifier = policy.identifier_for(image.read, NAMES)
    assert policy.tier1_rejection(
        image.read, NAMES, identifier, 0x1000, rva, UH, analysis, instructions
    ) is None

    tight = _decode("sub rsp, 0x28; call 0x9000; add rsp, 0x28; ret")
    call = tight[1]
    site = ExternalCallSite(call.ip, call.ip + call.len, "direct", 0x9000, 4)
    analysis = SimpleNamespace(external_calls=(site,), published_fault_rvas=())
    assert "epilogue" in policy.tier1_rejection(
        image.read, NAMES, identifier, 0x1000, rva, UH, analysis, tight)
    # Without a handler the same shape is fine: no handler can be skipped.
    assert policy.tier1_rejection(
        image.read, NAMES, identifier, 0x1000, 0, 0, analysis, tight) is None

    rva = image.unwind(UH, HANDLER_THUNK, struct.pack("<I", FUNCINFO), prolog=0, codes=0)
    analysis = SimpleNamespace(external_calls=(), published_fault_rvas=(0x1000,))
    assert "empty prolog" in policy.tier1_rejection(
        image.read, NAMES, identifier, 0x1000, rva, UH, analysis, instructions)

    image.put(FUNCINFO, b"\x18")
    rva = image.unwind(EH | UH, HANDLER_THUNK, struct.pack("<I", FUNCINFO))
    analysis = SimpleNamespace(external_calls=(), published_fault_rvas=())
    assert "try-block map" in policy.tier1_rejection(
        image.read, NAMES, identifier, 0x1000, rva, EH | UH, analysis, instructions)
