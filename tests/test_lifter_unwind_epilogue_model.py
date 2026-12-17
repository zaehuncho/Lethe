"""lifter/unwind_epilogue.py against the running system's RtlVirtualUnwind.

The Tier-1 policy leaves a native call's return site tombstoned only when the
unwinder would not have seen an epilogue there, and keeps the original bytes
only for one narrow epilogue shape. Both decisions rest on a byte-level model
of the unwinder; these tests ask ntdll itself (tests/unwind_probe.py) and
require the model to agree, including on how many code bytes are read.
"""
from __future__ import annotations

import os
import random
import struct
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

pytest.importorskip("iced_x86")
pytest.importorskip("keystone")

from iced_x86 import Decoder  # noqa: E402
from keystone import KS_ARCH_X86, KS_MODE_64, Ks  # noqa: E402

from lifter import exception_policy as policy  # noqa: E402
from lifter import unwind_epilogue as model  # noqa: E402
from lifter import virtualization_plan as plan  # noqa: E402
from lifter import x64_lifter  # noqa: E402

pytestmark = pytest.mark.skipif(
    os.name != "nt", reason="probes ntdll!RtlVirtualUnwind")

if os.name == "nt":
    import unwind_probe as probe  # noqa: E402

_PAD = b"\x90" * 16
# push rbp; mov rbp, rsp -- UWOP_SET_FPREG then UWOP_PUSH_NONVOL(rbp). The
# unwinder never decodes prolog bytes, so the same codes serve any register.
_FRAME_CODES = bytes([4, 0x03, 1, 0x50])
_BODY = len(probe.PROLOG) + 1 if os.name == "nt" else 0


@pytest.fixture(scope="module")
def image():
    with probe.SyntheticImage() as synthetic:
        yield synthetic


def _context() -> str:
    return f"ntdll {probe.ntdll_version()}"


def _place(image, body: bytes, *, frame_register: int = 0, pad: bytes = _PAD,
           flags: int = probe.UNW_FLAG_EHANDLER | probe.UNW_FLAG_UHANDLER):
    """One function `prolog; nop; body; pad` ending at the guard page."""
    code = probe.PROLOG + b"\x90" + body + pad
    rva = image.place_code_at_page_end(code)
    image.set_records([(rva, rva + len(code), probe.unwind_info(
        flags=flags, frame_register=frame_register,
        codes=_FRAME_CODES if frame_register else probe.PROLOG_CODES,
        prolog=4 if frame_register else len(probe.PROLOG)))])
    return rva, code


def _ntdll(image, body: bytes, **kwargs) -> bool | None:
    """True/False: ntdll's epilogue decision. None: it read past the code."""
    rva, _code = _place(image, body, **kwargs)
    try:
        return image.unwind(rva + _BODY).in_epilogue
    except probe.CodeOverread:
        return None
    except probe.StackFault:
        return True       # only a simulated epilogue moves RSP off the stack


def _model(body: bytes, *, frame_register: int = 0, pad: bytes = _PAD):
    code = probe.PROLOG + b"\x90" + body + pad
    return model.scan(code, _BODY, frame_register=frame_register)


_TABLE = [
    # (name, body hex, frame register, in epilogue)
    ("add8 pop pop ret", "4883C428 5F 5B C3", 0, True),
    ("add8 ret", "4883C428 C3", 0, True),
    ("add32 rex pop ret", "4881C428000000 415C C3", 0, True),
    ("bare ret", "C3", 0, True),
    ("pop ret", "5B C3", 0, True),
    ("pop rsp ret", "5C C3", 0, True),
    ("any rex pop", "4883C428 4458 C3", 0, True),
    ("negative add8", "4883C4F8 C3", 0, True),
    ("ret imm16", "C2 0800", 0, True),
    ("rep ret", "F3 C3", 0, True),
    ("repne ret", "F2 C3", 0, True),
    ("repne rep ret", "F2 F3 C3", 0, True),
    ("jmp [rip+d]", "FF25 00000000", 0, True),
    ("rex.w jmp rax", "48 FFE0", 0, True),
    ("rex.wb jmp [r8]", "49 FF20", 0, True),
    ("lea rsp,[rbp+8] with rbp frame", "488D6508 5D C3", 5, True),
    ("lea rsp,[rbp+d32] with rbp frame", "488DA508000000 5D C3", 5, True),
    ("lea rsp,[r12+sib] read as four bytes", "498D6410 C3", 12, True),
    ("int3", "CC", 0, False),
    ("nop first", "90 4883C428 C3", 0, False),
    ("nop before ret", "4883C428 5B 90 C3", 0, False),
    ("mov rsp, rbp", "488BE5 5D C3", 0, False),
    ("mov rsp, r11", "498BE3 5B C3", 0, False),
    ("two adds", "4883C428 4883C408 C3", 0, False),
    ("pop before add", "5B 4883C428 C3", 0, False),
    ("add without rex.w", "83C428 C3", 0, False),
    ("jmp rax without rex.w", "FFE0", 0, False),
    ("rex.w call rax", "48 FFD0", 0, False),
    ("rep without ret", "F3 90", 0, False),
    ("lea rsp,[rsp+8]", "488D642408 C3", 0, False),
    ("lea rsp,[rbp+8] without a frame register", "488D6508 5D C3", 0, False),
    ("lea rsp,[rbp+8] with another frame register", "488D6508 5D C3", 3, False),
    ("mov rbx,[rsp+30h] first", "488B5C2430 4883C420 C3", 0, False),
    # Register 0 (rax) as the lea base is never the frame register: frame
    # register 0 in the header means "none".
    ("lea rsp,[rax+8] without a frame register", "488D6008 C3", 0, False),
    ("lea rsp,[rax+d32] without a frame register", "488DA008000000 C3", 0, False),
    ("lea rsp,[rax+8] pop without a frame register", "488D6008 5B C3", 0, False),
]


@pytest.mark.parametrize(
    ("body", "frame_register", "expected"),
    [pytest.param(bytes.fromhex(body), register, expected, id=name)
     for name, body, register, expected in _TABLE])
def test_epilogue_grammar_table(image, body, frame_register, expected):
    assert _ntdll(image, body, frame_register=frame_register) is expected, _context()
    assert _model(body, frame_register=frame_register).in_epilogue is expected


def _jump(opcode: int, source: int, target: int) -> bytes:
    """A jump placed at function offset `source` reaching offset `target`."""
    if opcode == 0xEB:
        return bytes([0xEB, (target - (source + 2)) & 0xFF])
    return b"\xE9" + struct.pack("<i", target - (source + 5))


@pytest.mark.parametrize("opcode", [0xEB, 0xE9])
@pytest.mark.parametrize(
    ("target", "expected"),
    [(0, True),             # own first byte: a recursive tail call
     (1, False), (6, False),
     (-8, True),            # before the function
     ("end", True),         # one past the function
     ("last", False)])
def test_direct_jump_targets(image, opcode, target, expected):
    length = _BODY + (2 if opcode == 0xEB else 5) + len(_PAD)
    resolved = {"end": length, "last": length - 1}.get(target, target)
    body = _jump(opcode, _BODY, resolved)
    assert _ntdll(image, body) is expected, _context()
    assert _model(body).in_epilogue is expected


@pytest.mark.parametrize(
    ("displacement", "expected"),
    [(0x80, True),      # -128: out of the function, before its first byte
     (0x7F, False),     # +127: inside the pad
     (0xFF, False)])    # -1: the jump's own second byte
def test_short_jump_displacement_is_signed_at_its_boundary(
        image, displacement, expected):
    # Long enough that 0x80 read as +128 would stay inside the function.
    pad = b"\x90" * 216
    body = bytes([0xEB, displacement])
    assert _BODY + 2 + 128 < _BODY + len(body) + len(pad)
    assert _ntdll(image, body, pad=pad) is expected, _context()
    assert _model(body, pad=pad).in_epilogue is expected


def test_a_tombstone_costs_one_byte_and_kept_shapes_are_read_in_full(image):
    # INT3 as the very last byte before the guard page: one read decides.
    assert _ntdll(image, b"\xCC", pad=b"") is False
    assert _model(b"\xCC", pad=b"").examined == _BODY + 1
    for hex_body in ("4883C428 C3", "4883C420 5B C3", "4881C4A8000000 415F 415E 5F C3",
                     "4883C478 415F 415E 415D 415C 5F 5E 5D 5B C3"):
        body = bytes.fromhex(hex_body)
        length = model.strict_ret_epilogue(body, 0)
        assert length == len(body)
        # Nothing after the kept range is read: detection and the simulated
        # epilogue both stay inside it.
        assert _ntdll(image, body, pad=b"") is True, _context()
        scanned = _model(body, pad=b"")
        assert (scanned.in_epilogue, scanned.examined) == (True, _BODY + length)
        # One byte short, the unwinder runs into the guard page.
        assert _ntdll(image, body[:-1], pad=b"") is None
        assert _model(body[:-1], pad=b"").in_epilogue is None


_LEADS = (
    b"", b"", b"\x48\x83\xC4\x28", b"\x48\x83\xC4\x08", b"\x48\x83\xC4\xF0",
    b"\x48\x81\xC4\x28\x00\x00\x00", b"\x48\x81\xC4\xF8\xFF\xFF\xFF",
    b"\x48\x8D\x65\x08", b"\x48\x8D\x63\x10", b"\x49\x8D\x64\x10",
    b"\x49\x8D\x64\x24\x08", b"\x48\x8D\xA5\x10\x00\x00\x00",
    b"\x49\x8D\xA4\x24\x10\x00\x00\x00", b"\x48\x8D\x64\x24\x08",
    b"\x83\xC4\x28", b"\x48\x8B\xE5", b"\x4C\x8D\x65\x08",
)
_POPS = (b"\x58", b"\x5B", b"\x5D", b"\x5F", b"\x5C", b"\x41\x5C", b"\x41\x5F",
         b"\x48\x5B", b"\x44\x58", b"\x40\x5D", b"\x66\x5B", b"\x8F\xC0", b"\x90")
_TERMINATORS = (
    b"\xC3", b"\xC3", b"\xC2\x08\x00", b"\xF3\xC3", b"\xF3\x90", b"\xF2\xC3",
    b"\xFF\x25\x00\x00\x00\x00", b"\xFF\xE0", b"\x48\xFF\xE0", b"\x48\xFF\x25",
    b"\x41\xFF\xE0", b"\x4C\xFF\x20", b"\x48\xFF\xD0", b"\xCC", b"\x90",
    b"\x66\xC3", b"\xF2\xF2\xC3",
)


def _random_body(rng: random.Random, function_length_hint: int) -> bytes:
    parts = [rng.choice(_LEADS)]
    for _ in range(rng.choice((0, 0, 1, 1, 2, 3, 5))):
        parts.append(rng.choice(_POPS))
    if rng.random() < 0.15:
        parts.append(b"\xF2")
    if rng.random() < 0.3:
        offset = _BODY + sum(len(part) for part in parts)
        opcode = rng.choice((0xEB, 0xE9))
        target = rng.choice((0, 0, 1, 3, offset, -4, function_length_hint,
                             function_length_hint + 8, rng.randrange(-64, 96)))
        parts.append(_jump(opcode, offset, max(-100, min(100, target))))
    else:
        parts.append(rng.choice(_TERMINATORS))
    body = bytearray(b"".join(parts))
    if rng.random() < 0.25:
        body[rng.randrange(len(body))] = rng.randrange(256)
    if rng.random() < 0.1:
        del body[rng.randrange(len(body))]
    return bytes(body) or b"\xC3"


def _policy_says_epilogue(code: bytes, rva: int, offset: int,
                          frame_register: int) -> bool | None:
    """The combined decision exception_policy uses to leave a site tombstoned:
    the byte model or the instruction decode calling it an epilogue (or the
    model running out of bytes) keeps it from being treated as plain code."""
    scanned = model.scan(code, offset, frame_register=frame_register)
    if scanned.in_epilogue is None:
        return None
    instructions = tuple(Decoder(64, code[offset:], ip=rva + offset))
    if any(instruction.code == 0 for instruction in instructions):
        return scanned.in_epilogue
    decoded = policy.starts_epilogue(
        instructions, rva + offset, ranges=((rva, len(code)),), entry_rva=rva)
    return bool(scanned.in_epilogue or decoded)


@pytest.mark.parametrize("frame_register", [0, 3, 5, 12])
def test_model_matches_ntdll_on_random_sequences(image, frame_register):
    rng = random.Random(0x5EED0000 + frame_register)
    mismatches = []
    epilogues = 0
    for _ in range(5000):
        body = _random_body(rng, _BODY + 24)
        rva, code = _place(image, body, frame_register=frame_register)
        try:
            actual = image.unwind(rva + _BODY).in_epilogue
        except probe.CodeOverread:
            actual = None
        except probe.StackFault:
            actual = True
        scanned = model.scan(code, _BODY, frame_register=frame_register)
        epilogues += bool(actual)
        if scanned.in_epilogue is not actual:
            mismatches.append((body.hex(), actual, scanned.in_epilogue))
            continue
        # The policy never treats an ntdll epilogue as plain code.
        if actual and _policy_says_epilogue(
                code, rva, _BODY, frame_register) is False:
            mismatches.append((body.hex(), "policy treats as plain code"))
        # Without a frame register the instruction decode alone is enough.
        if actual and frame_register == 0:
            instructions = tuple(Decoder(64, code[_BODY:], ip=rva + _BODY))
            if (all(instruction.code for instruction in instructions)
                    and not policy.starts_epilogue(
                        instructions, rva + _BODY,
                        ranges=((rva, len(code)),), entry_rva=rva)):
                mismatches.append((body.hex(), "decode misses the epilogue"))
    assert not mismatches, f"{_context()}: {mismatches[:10]}"
    assert epilogues > 500        # the generator really exercises the grammar


def test_the_decode_alone_misses_a_frame_register_epilogue(image):
    # `lea rsp, [r8+rdx-3Dh]` to a decoder; `lea rsp, [r12+10h]; ret` to an
    # unwinder whose frame register is r12. Only the byte model sees it.
    body = bytes.fromhex("498D6410 C3")
    rva, code = _place(image, body, frame_register=12)
    assert image.unwind(rva + _BODY).in_epilogue, _context()
    instructions = tuple(Decoder(64, code[_BODY:], ip=rva + _BODY))
    assert not policy.starts_epilogue(
        instructions, rva + _BODY, ranges=((rva, len(code)),), entry_rva=rva)
    assert _policy_says_epilogue(code, rva, _BODY, 12) is True


# Chained layout: a primary with a handler, one CHAININFO fragment, a gap
# between them and an unrelated function after the fragment.
_PRIMARY = (probe.CODE_PAGE + 0x800, probe.CODE_PAGE + 0x840)
_FRAGMENT = (probe.CODE_PAGE + 0x900, probe.CODE_PAGE + 0x940)
_OTHER = (probe.CODE_PAGE + 0xA00, probe.CODE_PAGE + 0xA40)


def _chained_image(image, pc: int, target: int) -> None:
    for begin, end in (_PRIMARY, _FRAGMENT, _OTHER):
        image.write(begin, b"\x90" * (end - begin))
    image.write(_PRIMARY[0], probe.PROLOG)
    image.write(_OTHER[0], probe.PROLOG)
    image.write(pc, b"\xE9" + struct.pack("<i", target - (pc + 5)))
    primary_info = probe.unwind_info()
    image.set_records([
        (*_PRIMARY, primary_info),
        (*_FRAGMENT, probe.unwind_info(
            flags=probe.UNW_FLAG_CHAININFO, prolog=0, codes=b"",
            chain=(*_PRIMARY, probe.UNWIND_RVA))),
        (*_OTHER, probe.unwind_info()),
    ])
    assert image.placed[0][2] == probe.UNWIND_RVA


_CHAINED_CASES = [
    # (name, pc record, pc offset, target, registered, unregistered)
    ("fragment -> primary interior", 1, 0x10, _PRIMARY[0] + 0x10, False, True),
    ("fragment -> primary begin", 1, 0x10, _PRIMARY[0], True, True),
    ("fragment -> gap", 1, 0x10, _PRIMARY[1] + 8, True, True),
    ("fragment -> own begin", 1, 0x10, _FRAGMENT[0], False, False),
    ("fragment -> own interior", 1, 0x10, _FRAGMENT[0] + 0x20, False, False),
    ("fragment -> other function", 1, 0x10, _OTHER[0], True, True),
    ("primary -> fragment begin", 0, 0x10, _FRAGMENT[0], False, True),
    ("primary -> fragment interior", 0, 0x10, _FRAGMENT[0] + 8, False, True),
    ("primary -> own begin", 0, 0x10, _PRIMARY[0], True, True),
    ("primary -> own interior", 0, 0x20, _PRIMARY[0] + 0x10, False, False),
    ("primary -> other function", 0, 0x10, _OTHER[0] + 4, True, True),
]


@pytest.mark.parametrize(
    ("record", "offset", "target", "registered", "unregistered"),
    [pytest.param(*case[1:], id=case[0]) for case in _CHAINED_CASES])
def test_jump_targets_across_chained_fragments(
        image, record, offset, target, registered, unregistered):
    ranges = (_PRIMARY, _FRAGMENT, _OTHER)
    begin, end = ranges[record]
    pc = begin + offset
    _chained_image(image, pc, target)
    code = image.read(begin, end - begin)

    def leaves_function(target_offset: int) -> bool:
        # What exception_policy passes: a sibling range of the same function
        # stays inside it unless the target is the function's first byte.
        rva = begin + target_offset
        for other in (_PRIMARY, _FRAGMENT):
            if other[0] <= rva < other[1]:
                return rva == _PRIMARY[0]
        return True

    try:
        assert image.unwind(pc, record).in_epilogue is unregistered, _context()
        image.register()
        assert image.unwind(pc, record).in_epilogue is registered, _context()
    finally:
        image.unregister()
    assert model.scan(code, offset, chained=record == 1).in_epilogue is unregistered
    assert model.scan(
        code, offset, chained=record == 1, leaves_function=leaves_function
    ).in_epilogue is registered
    # The instruction-level rule models the registered (run-time) table.
    instructions = []
    for range_begin, range_end in (_PRIMARY, _FRAGMENT):
        instructions.extend(Decoder(
            64, image.read(range_begin, range_end - range_begin), ip=range_begin))
    assert policy.starts_epilogue(
        tuple(instructions), pc,
        ranges=tuple((b, e - b) for b, e in (_PRIMARY, _FRAGMENT)),
        entry_rva=_PRIMARY[0]) is registered


def test_ret_epilogue_in_a_chained_fragment(image):
    pc = _FRAGMENT[0] + 0x10
    _chained_image(image, _FRAGMENT[0] + 0x30, _OTHER[0])
    image.write(pc, bytes.fromhex("4883C420 5B C3"))
    native = image.unwind(pc, 1)
    assert native.in_epilogue, _context()
    # Tombstoned, the primary's handler is returned for the fragment's PC.
    image.write(pc, b"\xCC" * 6)
    tombstoned = image.unwind(pc, 1)
    assert tombstoned.handler_rva == probe.HANDLER_RVA
    # Either way the caller's context is the same.
    assert (native.rip, native.rsp, native.nonvolatile, native.xmm) == (
        tombstoned.rip, tombstoned.rsp, tombstoned.nonvolatile, tombstoned.xmm)


def test_version_2_unwind_data_never_reads_code_bytes(image):
    # UWOP_EPILOG (6): the first entry gives the epilogue size and, with
    # OpInfo bit 0, says it ends the function; it is not a prolog operation.
    body = bytes.fromhex("4883C420 5B C3")
    code = probe.PROLOG + b"\x90" + body
    rva = image.place_code_at_page_end(code)
    codes = bytes([len(body), 0x16, 0, 0x06]) + probe.PROLOG_CODES
    results = []
    for content in (body, b"\xCC" * len(body)):
        image.write(rva + _BODY, content)
        image.set_records([(rva, rva + len(code), probe.unwind_info(
            version=2, codes=codes))])
        results.append(image.unwind(rva + _BODY))
    assert results[0] == results[1], _context()
    assert results[0].in_epilogue
    # The same bytes under version 1: only the real epilogue is recognized.
    image.set_records([(rva, rva + len(code), probe.unwind_info())])
    assert not image.unwind(rva + _BODY).in_epilogue


# -- the protected image against the native one -------------------------------
#
# The production policy and planner run over functions placed in the probe
# image; ntdll then unwinds every PC the runtime would present, once on the
# original bytes and once on the bytes the planner leaves behind.

_KS = Ks(KS_ARCH_X86, KS_MODE_64)
_SLOT_RVA = 0x0FF0
_CALLEE = probe.CODE_PAGE + 0xC00 if os.name == "nt" else 0
_FLAGS = policy.UNW_FLAG_EHANDLER | policy.UNW_FLAG_UHANDLER


def _asm(source: str, rva: int) -> bytes:
    encoded, _ = _KS.asm(source, addr=rva)
    return bytes(encoded)


def _decide(image, records):
    """(spec, code, call analysis, decision) for the function whose
    RUNTIME_FUNCTION records are `records`, primary first."""
    # The handler is an import thunk for __C_specific_handler with an empty
    # scope table: resume-free.
    image.write(probe.HANDLER_RVA, b"\xFF\x25" + struct.pack(
        "<i", _SLOT_RVA - (probe.HANDLER_RVA + 6)))
    names = {_SLOT_RVA: "__C_specific_handler"}
    primary_begin, primary_end, _primary_info = records[0]
    ranges = tuple(sorted((begin, end - begin) for begin, end, _info in records))
    pieces = [image.read(begin, size) for begin, size in ranges]
    code = b"".join(pieces)
    spec = plan.FunctionSpec(
        "f", primary_begin, primary_end - primary_begin, ranges)
    analysis = x64_lifter.analyze_internal_calls(
        code, base=spec.rva, ranges=spec.ranges)
    instructions = tuple(
        instruction for (begin, _size), piece in zip(ranges, pieces)
        for instruction in Decoder(64, piece, ip=begin))
    decision = policy.tier1_decision(
        image.read, names, policy.identifier_for(image.read, names), spec.rva,
        records[0][2], _FLAGS, analysis, instructions, tuple(records))
    return spec, code, analysis, decision


def _protect(image, records):
    """(call analysis, decision, {range RVA: patch}): what the production
    policy and planner leave of an accepted function."""
    spec, code, analysis, decision = _decide(image, records)
    assert decision.reason is None, decision.reason
    preserved = plan._validate_preserved(spec, code, decision.preserved, analysis)
    primary, fragments = plan.tombstone_patches(spec, code, 0x100000, preserved)
    patches = {spec.rva: primary}
    patches.update({item.patch_rva: item.patch for item in fragments})
    return analysis, decision, patches


def _unwind_both(image, records, record_of, patches, pc: int):
    """ntdll's result at `pc` on the original bytes and on `patches`."""
    originals = {rva: image.read(rva, len(patch)) for rva, patch in patches.items()}
    index = next(i for i, (begin, end, _info) in enumerate(image.placed)
                 if begin <= pc < end)
    assert image.placed[index][:2] == record_of(pc)[:2]
    native = image.unwind(pc, index)
    try:
        for rva, patch in patches.items():
            image.write(rva, patch)
        protected = image.unwind(pc, index)
    finally:
        for rva, original in originals.items():
            image.write(rva, original)
    return native, protected


@pytest.mark.parametrize(
    ("source", "kept_sites"),
    [
        ("push rbx; sub rsp, 0x20; call {callee}; add rsp, 0x20; pop rbx; ret", 1),
        ("push rbx; sub rsp, 0x20; call {callee}; nop; add rsp, 0x20; pop rbx; ret", 0),
        ("push rbx; sub rsp, 0x20; test ecx, ecx; jz other; call {callee}; "
         "add rsp, 0x20; pop rbx; ret; other: call {callee}; nop; call {callee}; "
         "add rsp, 0x20; pop rbx; ret", 2),
        ("push rbx; sub rsp, 0x20; mov rax, [rcx]; call {callee}; mov rax, [rcx]; "
         "call {callee}; add rsp, 0x20; pop rbx; ret", 1),
    ],
)
def test_protected_bytes_unwind_like_the_original(image, source, kept_sites):
    rva = probe.CODE_PAGE + 0x400
    code = _asm(source.format(callee=hex(_CALLEE)), rva)
    image.write(rva, code)
    image.set_records([(rva, rva + len(code), probe.unwind_info())])
    records = image.placed
    analysis, decision, patches = _protect(image, records)
    assert len(decision.preserved) == kept_sites
    all_int3 = {rva: patches[rva][:5] + b"\xCC" * (len(code) - 5)}
    presented = [site.return_rva for site in analysis.external_calls]
    presented += list(analysis.published_fault_rvas)
    assert presented
    kept_starts = {item.rva for item in decision.preserved}
    for pc in presented:
        native, protected = _unwind_both(
            image, records, lambda _pc: records[0], patches, pc)
        assert protected == native, (hex(pc), _context())
        assert native.in_epilogue is (pc in kept_starts)
        # Without the kept bytes the handler would be reported at such a PC.
        native, tombstoned = _unwind_both(
            image, records, lambda _pc: records[0], all_int3, pc)
        assert (tombstoned == native) is (pc not in kept_starts)


def test_protected_chained_fragment_unwinds_like_the_original(image):
    primary_rva, fragment_rva = _PRIMARY[0], _FRAGMENT[0]
    primary = _asm(
        f"push rbx; sub rsp, 0x20; test ecx, ecx; jne {fragment_rva:#x}; "
        "add rsp, 0x20; pop rbx; ret", primary_rva)
    fragment = _asm(
        f"call {_CALLEE:#x}; add rsp, 0x20; pop rbx; ret", fragment_rva)
    image.write(primary_rva, primary)
    image.write(fragment_rva, fragment)
    primary_record = (primary_rva, primary_rva + len(primary))
    image.set_records([
        (*primary_record, probe.unwind_info()),
        (fragment_rva, fragment_rva + len(fragment), probe.unwind_info(
            flags=probe.UNW_FLAG_CHAININFO, prolog=0, codes=b"",
            chain=(*primary_record, probe.UNWIND_RVA))),
    ])
    records = image.placed
    analysis, decision, patches = _protect(image, records)
    site, = analysis.external_calls
    assert decision.preserved == (
        policy.PreservedEpilogue(site.return_rva, 6, site.rva),)
    assert patches[fragment_rva] == b"\xCC" * 5 + fragment[5:]
    try:
        image.register()
        native, protected = _unwind_both(
            image, records, lambda _pc: records[1], patches, site.return_rva)
        assert native.in_epilogue and protected == native, _context()
        _native, tombstoned = _unwind_both(
            image, records, lambda _pc: records[1],
            {fragment_rva: b"\xCC" * len(fragment)}, site.return_rva)
        assert tombstoned.handler_rva == probe.HANDLER_RVA
    finally:
        image.unregister()


# -- more than one step --------------------------------------------------------
#
# A lifted internal CALL leaves `image base + return RVA` on the guest stack, so
# after the unwinder has dealt with a subroutine's part of the frame its next
# frame is the same function, at that return address.

_OUTER = "push rbx; sub rsp, 0x20; call inner; {after_inner}add rsp, 0x20; pop rbx; ret; "
_INNER = "inner: push rbx; sub rsp, 0x20; call {callee}; {after_native}add rsp, 0x20; pop rbx; ret"
_SUBROUTINE_RSP = 0x800


def _place_function(image, source: str):
    rva = probe.CODE_PAGE + 0x400
    code = _asm(source, rva)
    image.write(rva, code)
    image.set_records([(rva, rva + len(code), probe.unwind_info())])
    return rva, code


def _subroutine_stack(image, return_rva: int) -> bytes:
    """A stack for a PC in the subroutine with RSP at `_SUBROUTINE_RSP`: its
    frame (`probe.PROLOG_FRAME_BYTES`), then the internal return address."""
    stack = bytearray(b"".join(
        struct.pack("<Q", 0x5AC0000000000000 | index)
        for index in range(2 * probe.PAGE // 8)))
    struct.pack_into(
        "<Q", stack, _SUBROUTINE_RSP + probe.PROLOG_FRAME_BYTES,
        image.base + return_rva)
    return bytes(stack)


def _walk(image, pc: int, stack: bytes | None = None, rsp: int = _SUBROUTINE_RSP):
    """Every frame the unwinder visits from `pc` while it stays in the
    function: [(PC, result of that step)]."""
    begin, end, _info = image.placed[0]
    steps = []
    while len(steps) < 8:
        result = image.unwind(pc, 0, stack=stack, rsp=rsp)
        steps.append((pc, result))
        pc, rsp = result.rip - image.base, result.rsp
        if not begin <= pc < end:
            break
    return steps


def _walk_both(image, patch: bytes, pc: int, stack: bytes | None = None):
    """The walk from `pc` on the original bytes and on `patch`."""
    rva = image.placed[0][0]
    original = image.read(rva, len(patch))
    native = _walk(image, pc, stack)
    try:
        image.write(rva, patch)
        protected = _walk(image, pc, stack)
    finally:
        image.write(rva, original)
    return native, protected


def test_accepted_internal_calls_unwind_like_the_original_at_every_step(image):
    rva, code = _place_function(image, (
        "push rbx; sub rsp, 0x20; call inner; nop; call {callee}; add rsp, 0x20; "
        "pop rbx; ret; " + _INNER).format(callee=hex(_CALLEE), after_native="nop; "))
    analysis, decision, patches = _protect(image, image.placed)
    internal_call, = analysis.internal_call_rvas
    internal_return = internal_call + 5
    top_level, = analysis.top_level_return_rvas
    kept, = decision.preserved
    assert kept.rva + kept.size - 1 == top_level
    subroutine_site, = (
        site for site in analysis.external_calls if site.return_rva != kept.rva)

    native, protected = _walk_both(
        image, patches[rva], subroutine_site.return_rva,
        _subroutine_stack(image, internal_return))
    assert protected == native, _context()
    # The subroutine's frame, then the function again at the internal return.
    assert [pc for pc, _result in native] == [
        subroutine_site.return_rva, internal_return]
    assert all(result.handler_rva == probe.HANDLER_RVA for _pc, result in native)

    native, protected = _walk_both(image, patches[rva], kept.rva)
    assert protected == native, _context()
    assert [(pc, result.in_epilogue) for pc, result in native] == [(kept.rva, True)]


@pytest.mark.parametrize(
    ("after_inner", "after_native", "keep_subroutine_epilogue", "exact", "why"),
    [
        # The subroutine's native call returns into its epilogue, whose RET is
        # an internal return to a second epilogue.
        ("", "", True, False, "internal call at"),
        # The same with the subroutine's return site tombstoned: the hazard is
        # the internal return address, not the kept bytes.
        ("", "nop; ", False, False, "internal call at"),
        # Only the subroutine's epilogue. The walks agree, but nothing proves
        # that against the shipping interpreter, so it stays refused.
        ("nop; ", "", True, True, "ends in an internal return"),
    ],
)
def test_refused_internal_call_shapes_and_what_the_unwinder_would_do(
        image, after_inner, after_native, keep_subroutine_epilogue, exact, why):
    rva, code = _place_function(image, (_OUTER + _INNER).format(
        callee=hex(_CALLEE), after_inner=after_inner, after_native=after_native))
    spec, _code, analysis, decision = _decide(image, image.placed)
    assert decision.preserved == () and why in decision.reason
    site, = analysis.external_calls
    internal_call, = analysis.internal_call_rvas
    internal_return = internal_call + 5

    # What would be left if nothing refused it.
    forced = ()
    if keep_subroutine_epilogue:
        forced = (plan.PreservedNativeRange(site.return_rva, 6, "", site.rva),)
        assert model.strict_ret_epilogue(code, site.return_rva - rva) == 6
        with pytest.raises(plan.FunctionRejected, match="top-level return"):
            plan._validate_preserved(spec, code, forced, analysis)
    patch, _fragments = plan.tombstone_patches(spec, code, 0x100000, forced)
    native, protected = _walk_both(
        image, patch, site.return_rva, _subroutine_stack(image, internal_return))
    assert [pc for pc, _result in native] == [site.return_rva, internal_return]
    assert protected[0] == native[0], _context()
    assert (protected == native) is exact, _context()
    if not exact:
        # Natively the frame at the internal return is already exiting; on the
        # tombstone its language handler would be called.
        assert native[1][1].in_epilogue
        assert protected[1][1].handler_rva == probe.HANDLER_RVA


# -- the entry jump ------------------------------------------------------------
#
# The first five bytes of a tombstone are `E9 rel32`, not INT3. A PC the
# unwinder is given there meets the jump (first byte) or its displacement bytes.

def test_the_epilogue_test_runs_inside_the_prolog_too(image):
    code = probe.PROLOG + b"\x90" * 12
    rva = image.place_code_at_page_end(code)
    epilogue = bytes.fromhex("4883C420 5B C3")
    for offset in range(1, len(probe.PROLOG) + 2):
        results = {}
        for version in (1, 2):
            image.set_records([(rva, rva + len(code), probe.unwind_info(version=version))])
            for name, content in (("int3", b"\xCC" * len(epilogue)), ("epilogue", epilogue)):
                image.write(rva, code)
                image.write(rva + offset, content)
                results[version, name] = image.unwind(rva + offset)
        image.write(rva, code)
        in_prolog = offset < len(probe.PROLOG)
        # No handler inside the prolog whatever the bytes are ...
        assert (results[1, "int3"].handler_rva is None) is in_prolog, _context()
        assert results[1, "epilogue"].handler_rva is None
        # ... but the epilogue is simulated there as well: after `push rbx`
        # the unwind codes pop one slot, the epilogue bytes six.
        assert results[1, "int3"].rsp == (0x810 if in_prolog else 0x830)
        assert results[1, "epilogue"].rsp == 0x830, (offset, _context())
        # Version 2 never looks at the bytes.
        assert results[2, "int3"] == results[2, "epilogue"]
    # Without unwind codes the test is skipped altogether.
    image.set_records([(rva, rva + len(code), probe.unwind_info(prolog=0, codes=b""))])
    image.write(rva + 8, epilogue)
    bare = image.unwind(rva + 8)
    assert (bare.handler_rva, bare.rsp) == (probe.HANDLER_RVA, 0x808), _context()


_UNWIND_OPERATIONS = (
    lambda rng: bytes([0x00 | (rng.choice((3, 5, 6, 7, 12)) << 4)]),          # push
    lambda rng: bytes([0x01]) + struct.pack("<H", rng.choice((0, 4, 0x20))),  # alloc large
    lambda rng: bytes([0x11]) + struct.pack("<I", 0x100),
    lambda rng: bytes([0x02 | (rng.choice((0, 3, 4)) << 4)]),                 # alloc small
    lambda rng: bytes([0x34]) + struct.pack("<H", rng.choice((0, 1, 2))),     # save rbx
    lambda rng: bytes([0x68]) + struct.pack("<H", rng.choice((0, 1))),        # save xmm6
    lambda rng: bytes([0x0A | (rng.choice((0, 1)) << 4)]),                    # machine frame
)


def _random_unwind_info(rng: random.Random):
    """UNWIND_INFO with random prolog operations at random offsets, some at
    offset 0 and some with an empty prolog: (bytes, version)."""
    version = rng.choice((1, 1, 1, 2))
    prolog = rng.choice((0, 0, 1, 4, 5, 9))
    offsets = sorted(
        (rng.randrange(prolog + 1) for _ in range(rng.choice((0, 1, 1, 2, 3)))),
        reverse=True)
    codes = bytearray()
    frame_register = 0
    if version == 2 and rng.random() < 0.5:
        codes += bytes([6, 0x16, 0, 0x06])                 # UWOP_EPILOG pair
    for offset in offsets:
        if rng.random() < 0.15 and not frame_register:
            frame_register = rng.choice((3, 5))
            codes += bytes([offset, 0x03])
        else:
            body = rng.choice(_UNWIND_OPERATIONS)(rng)
            codes += bytes([offset, body[0]]) + body[1:]
    return probe.unwind_info(
        flags=rng.choice((0, 1, 3)), version=version, prolog=prolog,
        codes=bytes(codes), frame_register=frame_register), version


def _outcome(image, pc: int):
    try:
        return image.unwind(pc, rsp=0x400)
    except (probe.StackFault, probe.CodeOverread) as exc:
        return type(exc).__name__


def test_the_first_byte_rule_matches_ntdll_on_random_unwind_data(image):
    rng = random.Random(0xE9E9)
    rva = probe.CODE_PAGE + 0x400
    native = b"\x90" * 24
    spec = plan.FunctionSpec("f", rva, len(native))
    patch, _fragments = plan.tombstone_patches(spec, native, 0x100000)
    instructions = tuple(Decoder(64, native, ip=rva))
    accepted = refused_and_different = 0
    wrong = []
    for _ in range(4000):
        info, version = _random_unwind_info(rng)
        image.set_records([(rva, rva + len(native), info)])
        image.write(rva, native)
        kind, why = policy._PresentedPcs(
            image.read, rva, instructions, image.placed).classify(rva, fault=True)
        original = _outcome(image, rva)
        image.write(rva, patch)
        protected = _outcome(image, rva)
        if kind == "plain":
            accepted += 1
            if protected != original:
                wrong.append((info.hex(), version))
        else:
            assert kind == "invalid" and "the function's first byte" in why
            refused_and_different += protected != original
    assert not wrong, f"{_context()}: {wrong[:10]}"
    assert accepted > 1000 and refused_and_different > 500


_DISPLACEMENT_BYTES = (
    0xC3, 0xC2, 0xEB, 0xE9, 0xFF, 0x25, 0x48, 0x49, 0x4C, 0x8D, 0x83, 0x81, 0xC4,
    0x58, 0x5B, 0x5D, 0x5F, 0x41, 0xF2, 0xF3, 0x65, 0x64, 0xA5, 0x00, 0x01, 0x08,
    0xFC, 0xFE, 0xCC, 0x90,
)


@pytest.mark.parametrize("frame_register", [0, 3, 5, 12])
def test_the_entry_jump_audit_never_passes_bytes_ntdll_takes_for_an_epilogue(
        image, frame_register):
    rng = random.Random(0xA0D17 + frame_register)
    passed = refused_and_different = 0
    wrong = []
    for _ in range(3000):
        native = b"\x90" * rng.choice((5, 5, 6, 7, 8, 12, 24))
        rva = image.place_code_at_page_end(native)
        displacement = bytes(
            rng.choice(_DISPLACEMENT_BYTES) if rng.random() < 0.8
            else rng.randrange(256) for _ in range(4))
        patch = b"\xE9" + displacement + b"\xCC" * (len(native) - 5)
        offset = rng.randrange(1, 5)
        image.set_records([(rva, rva + len(native), probe.unwind_info(
            frame_register=frame_register,
            codes=_FRAME_CODES if frame_register else probe.PROLOG_CODES,
            prolog=rng.choice((0, 2, 4, 5)) if frame_register else rng.choice((0, 3, 5))))])
        original = _outcome(image, rva + offset)
        image.write(rva, patch)
        protected = _outcome(image, rva + offset)
        try:
            plan._audit_entry_patch(
                plan.FunctionSpec("f", rva, len(native)), patch,
                SimpleNamespace(
                    external_calls=(), published_fault_rvas=(rva + offset,)))
        except plan.FunctionRejected:
            refused_and_different += protected != original
        else:
            passed += 1
            if protected != original:
                wrong.append((patch.hex(), offset))
    assert not wrong, f"{_context()}: {wrong[:10]}"
    assert passed > 500 and refused_and_different > 200


def test_the_entry_jump_audit_assumes_any_frame_register(image):
    # Displacement bytes that spell `lea rsp, [rbp+8]` start an epilogue only
    # when rbp is the range's frame register, which the planner does not know.
    native = b"\x90" * 5
    rva = image.place_code_at_page_end(native)
    patch = bytes.fromhex("E9 488D6508")
    same = {}
    for frame_register in (0, 5):
        image.set_records([(rva, rva + len(native), probe.unwind_info(
            frame_register=frame_register, prolog=0,
            codes=_FRAME_CODES if frame_register else probe.PROLOG_CODES))])
        image.write(rva, native)
        original = _outcome(image, rva + 1)
        image.write(rva, patch)
        same[frame_register] = _outcome(image, rva + 1) == original
    image.write(rva, native)
    # With rbp the unwinder skips the lea and reads past the function.
    assert same == {0: True, 5: False}, _context()
    with pytest.raises(plan.FunctionRejected, match="read as an epilogue"):
        plan._audit_entry_patch(
            plan.FunctionSpec("f", rva, len(native)), patch, SimpleNamespace(
                external_calls=(), published_fault_rvas=(rva + 1,)))


def _place_with_fragment_below(image, primary_source: str, primary_info: bytes):
    """A primary range and a CHAININFO fragment `call inner` that ends where
    the primary begins: ((primary record, fragment record), inner RVA)."""
    rva = probe.CODE_PAGE + 0x400
    fragment_rva = rva - 5
    primary = _asm(primary_source.format(fragment=hex(fragment_rva)), rva)
    inner = rva + primary.rindex(bytes.fromhex("4883EC28"))
    fragment = _asm(f"call {inner:#x}", fragment_rva)
    assert fragment_rva + len(fragment) == rva
    image.write(fragment_rva, fragment)
    image.write(rva, primary)
    primary_info_rva = probe.UNWIND_RVA + 16
    image.set_records([
        (fragment_rva, rva, probe.unwind_info(
            flags=probe.UNW_FLAG_CHAININFO, prolog=0, codes=b"",
            chain=(rva, rva + len(primary), primary_info_rva))),
        (rva, rva + len(primary), primary_info),
    ])
    assert image.placed[1][2] == primary_info_rva
    return (image.placed[1], image.placed[0]), inner


def _walk_ranges(image, pc: int, stack: bytes, rsp: int):
    """Every frame the unwinder visits from `pc` while it stays in the
    registered records: [(PC, result of that step)]."""
    steps = []
    while len(steps) < 8:
        index = next((i for i, (begin, end, _info) in enumerate(image.placed)
                      if begin <= pc < end), None)
        if index is None:
            break
        result = image.unwind(pc, index, stack=stack, rsp=rsp)
        steps.append((pc, result))
        pc, rsp = result.rip - image.base, result.rsp
    return steps


@pytest.mark.parametrize(
    ("primary_source", "prolog", "codes", "why"),
    [
        # A real prolog: at the first byte the unwinder is inside it.
        ("sub rsp, 0x28; dec ecx; jz out; add rsp, 0x28; jmp {fragment}; "
         "out: add rsp, 0x28; ret; "
         "inner: sub rsp, 0x28; mov rax, [rdx]; nop; add rsp, 0x28; ret",
         4, bytes([4, 0x42]), None),
        # No prolog, one unwind code in effect from the first byte on.
        ("dec ecx; jz out; jmp {fragment}; out: ret; "
         "inner: sub rsp, 0x28; mov rax, [rdx]; nop; add rsp, 0x28; ret",
         0, bytes([0, 0x42]), "with an empty prolog"),
    ],
)
def test_an_internal_return_to_the_first_byte_meets_the_entry_jump(
        image, primary_source, prolog, codes, why):
    records, inner = _place_with_fragment_below(
        image, primary_source, probe.unwind_info(prolog=prolog, codes=codes))
    rva = records[0][0]
    spec, code, analysis, decision = _decide(image, records)
    assert analysis.internal_call_rvas == (rva - 5,)
    fault, = analysis.published_fault_rvas
    assert inner < fault
    if why is None:
        assert decision == policy.Tier1Decision(None, ())
    else:
        assert f"returns to 0x{rva:X}" in decision.reason and why in decision.reason
    primary, (fragment,) = plan.tombstone_patches(spec, code, 0x100000)
    assert primary[:1] == b"\xE9" and set(primary[5:] + fragment.patch) == {0xCC}

    # The fault is published in the subroutine, whose frame sits under the
    # internal return address the lifted CALL stored: the first byte.
    entry_rsp = 0x900
    stack = bytearray(b"".join(
        struct.pack("<Q", 0x5AC0000000000000 | index)
        for index in range(2 * probe.PAGE // 8)))
    struct.pack_into("<Q", stack, entry_rsp - 8, image.base + rva)
    originals = {begin: image.read(begin, end - begin) for begin, end, _info in records}
    walks = []
    try:
        image.register()
        for patches in (originals, {rva: primary, fragment.patch_rva: fragment.patch}):
            for begin, content in patches.items():
                image.write(begin, content)
            walks.append(_walk_ranges(image, fault, bytes(stack), entry_rsp - 8 - 0x28))
    finally:
        image.unregister()
        for begin, content in originals.items():
            image.write(begin, content)
    native, protected = walks
    assert [pc for pc, _result in native] == [fault, rva], _context()
    assert protected[0] == native[0]
    assert native[0][1].handler_rva == probe.HANDLER_RVA
    assert (protected == native) is (why is None), _context()
    # On the tombstone the first byte is always the jump's "epilogue": no
    # handler, the return address popped from where the frame began.
    at_entry = protected[1][1]
    assert (at_entry.handler_rva, at_entry.rsp) == (None, entry_rsp + 8)
    if why is not None:
        assert native[1][1].handler_rva == probe.HANDLER_RVA
        assert native[1][1].rsp == entry_rsp + 0x28 + 8

