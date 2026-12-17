"""The callers of the Tier-1 policy hand it each range's own unwind record.

lifter/exception_policy.py judges a native call's return site by the
UNWIND_INFO header of the RUNTIME_FUNCTION range that holds it (version,
CHAININFO, frame register). The policy's own tests pass those records by hand;
these run the three production callers -- discovery, the packer's planner
policy and the selection tool -- over one synthetic image whose chained
fragments have headers that differ from their primary's, so a caller that
drops the records, or supplies the primary's for every range, changes a
verdict here.

The same image holds two functions whose chained fragment ends, with an
in-extent call, where the primary begins: the call's return address is the
function's first byte, where the tombstone has its entry jump instead of INT3.
"""
from __future__ import annotations

import hashlib
import struct
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

pytest.importorskip("iced_x86")
pytest.importorskip("keystone")
pytest.importorskip("lief")

from keystone import KS_ARCH_X86, KS_MODE_64, Ks  # noqa: E402

from lifter import function_discovery as discovery  # noqa: E402
from lifter import selection  # noqa: E402
from lifter import virtualization_plan as plan  # noqa: E402
from packer import pe_analyze, virtualize  # noqa: E402

_KS = Ks(KS_ARCH_X86, KS_MODE_64)
_IMAGE_BASE = 0x140000000

# .text
KEEP = 0x1000             # one range, its native call returns into the epilogue
CHAIN = 0x1100            # primary, and a version-1 CHAININFO fragment ...
CHAIN_COLD = 0x1200       # ... whose native call returns into the epilogue
V2 = 0x1300               # the same function again, but the fragment's ...
V2_COLD = 0x1400          # ... own UNWIND_INFO is version 2
PLAIN = 0x1500            # the native call returns to a NOP: nothing is kept
LOOP = 0x1600             # an internal call returns to the first byte, inside a prolog
LOOP_FRAGMENT = LOOP - 5
BARE = 0x1700             # the same without a prolog: one unwind code at offset 0
BARE_FRAGMENT = BARE - 5
CALLEE = 0x1800
HANDLER_THUNK = 0x1900
# .xdata / .rdata
XDATA = 0x3000
IAT_SLOT = 0x4000
RELOCATED = 0x4008

_UHANDLER = 2
_CHAININFO = 4
_EPILOGUE = bytes.fromhex("4883C428C3")      # add rsp, 28h; ret
_VERSION_2 = "UNWIND_INFO version 2 epilogue descriptors are not modeled"
_BARE_FIRST_BYTE = (
    f"internal call at 0x{BARE_FRAGMENT:X} of a handler-bearing function returns "
    f"to 0x{BARE:X}, which is the function's first byte: the unwinder takes the "
    "tombstone's entry jump for a tail-call epilogue, but with an empty prolog "
    "the source image has the handler called there")
_SUBROUTINE = "inner: sub rsp, 0x28; mov rax, [rdx]; nop; add rsp, 0x28; ret"


def _asm(source: str, rva: int) -> bytes:
    encoded, _ = _KS.asm(source, addr=rva)
    return bytes(encoded)


def _image() -> pe_analyze.ParsedPE:
    work = "sub rsp, 0x28; lea eax, [rcx+rcx*2]; xor eax, 0x55; imul eax, ecx; "
    primary = ("sub rsp, 0x28; lea eax, [rcx+rcx*2]; test ecx, ecx; jne {cold:#x}; "
               "add rsp, 0x28; ret")
    cold = f"imul eax, ecx; call {CALLEE:#x}; add rsp, 0x28; ret"
    functions = {
        KEEP: _asm(work + f"call {CALLEE:#x}; add rsp, 0x28; ret", KEEP),
        CHAIN: _asm(primary.format(cold=CHAIN_COLD), CHAIN),
        CHAIN_COLD: _asm(cold, CHAIN_COLD),
        V2: _asm(primary.format(cold=V2_COLD), V2),
        V2_COLD: _asm(cold, V2_COLD),
        PLAIN: _asm(work + f"call {CALLEE:#x}; nop; add rsp, 0x28; ret", PLAIN),
        LOOP: _asm(
            f"sub rsp, 0x28; dec ecx; jz out; add rsp, 0x28; jmp {LOOP_FRAGMENT:#x}; "
            "out: add rsp, 0x28; ret; " + _SUBROUTINE, LOOP),
        BARE: _asm(
            f"dec ecx; jz out; jmp {BARE_FRAGMENT:#x}; out: ret; " + _SUBROUTINE, BARE),
        CALLEE: b"\xC3",
    }
    for primary, fragment in ((LOOP, LOOP_FRAGMENT), (BARE, BARE_FRAGMENT)):
        inner = primary + functions[primary].rindex(bytes.fromhex("4883EC28"))
        functions[fragment] = _asm(f"call {inner:#x}", fragment)
        assert fragment + len(functions[fragment]) == primary
    text = bytearray(b"\xCC" * (HANDLER_THUNK + 0x10 - 0x1000))
    for rva, code in functions.items():
        text[rva - 0x1000:rva - 0x1000 + len(code)] = code
    text[HANDLER_THUNK - 0x1000:HANDLER_THUNK + 6 - 0x1000] = (
        b"\xFF\x25" + struct.pack("<i", IAT_SLOT - (HANDLER_THUNK + 6)))

    xdata = bytearray()
    unwind: dict[int, int] = {}

    def add(owner: int, blob: bytes) -> None:
        while len(xdata) % 4:
            xdata.append(0)
        unwind[owner] = XDATA + len(xdata)
        xdata.extend(blob)

    def record(rva: int) -> tuple[int, int, int]:
        return rva, rva + len(functions[rva]), unwind[rva]

    # sub rsp, 28h (UWOP_ALLOC_SMALL), __C_specific_handler, no scope entries.
    handler = bytes([1 | (_UHANDLER << 3), 4, 1, 0, 4, 0x42, 0, 0]) + struct.pack(
        "<II", HANDLER_THUNK, 0)
    for rva in (KEEP, CHAIN, V2, PLAIN, LOOP):
        add(rva, handler)
    # No prolog; UWOP_ALLOC_SMALL in effect from offset 0.
    add(BARE, bytes([1 | (_UHANDLER << 3), 0, 1, 0, 0, 0x42, 0, 0]) + struct.pack(
        "<II", HANDLER_THUNK, 0))
    for rva, parent, version in ((CHAIN_COLD, CHAIN, 1), (V2_COLD, V2, 2),
                                 (LOOP_FRAGMENT, LOOP, 1), (BARE_FRAGMENT, BARE, 1)):
        add(rva, bytes([version | (_CHAININFO << 3), 0, 0, 0])
            + struct.pack("<III", *record(parent)))
    add(CALLEE, b"\x01\x00\x00\x00")

    pdata = b"".join(struct.pack("<III", *record(rva)) for rva in sorted(functions))
    rdata = struct.pack("<QQ", 0, _IMAGE_BASE + RELOCATED)
    sections = [
        pe_analyze.ParsedSection(".text", 0x1000, len(text), bytes(text), 0x60000020),
        pe_analyze.ParsedSection(".pdata", 0x2000, len(pdata), pdata, 0x40000040),
        pe_analyze.ParsedSection(".xdata", XDATA, len(xdata), bytes(xdata), 0x40000040),
        pe_analyze.ParsedSection(".rdata", IAT_SLOT, len(rdata), rdata, 0x40000040),
    ]
    return pe_analyze.ParsedPE(
        path="synthetic-no-file.exe",
        is_dll=False,
        image_base=_IMAGE_BASE,
        size_of_image=0x5000,
        oep_rva=KEEP,
        sections=sections,
        imports=[SimpleNamespace(name="vcruntime140.dll", funcs=[
            SimpleNamespace(name="__C_specific_handler", iat_rva=IAT_SLOT)])],
        reloc_blob=struct.pack("<IIHH", RELOCATED & ~0xFFF, 12,
                               (10 << 12) | (RELOCATED & 0xFFF), 0),
        tls=None,
        pdata_rva=0x2000,
        pdata_count=len(functions),
        rsrc_rva=0,
        file_characteristics=0x22,
        dll_characteristics=0x140,
        dir64_relocations=(pe_analyze.ParsedDir64Relocation(RELOCATED),),
        runtime_functions=pe_analyze._parse_pdata(
            pdata, 0x2000, 0x5000, sections),
    )


def _code(parsed, rva: int, size: int) -> bytes:
    text = parsed.sections[0].raw
    return text[rva - 0x1000:rva - 0x1000 + size]


def _spec(parsed, name: str, primary: int, cold: int | None = None):
    sizes = {item.begin_rva: item.end_rva - item.begin_rva
             for item in parsed.runtime_functions}
    ranges = ((primary, sizes[primary]),)
    if cold is not None:
        ranges += ((cold, sizes[cold]),)
    return plan.FunctionSpec(name, primary, sizes[primary], ranges=ranges)


def _kept(parsed, range_rva: int, range_size: int) -> plan.PreservedNativeRange:
    """The kept range the planner must report for a range ending in
    `call; add rsp, 28h; ret`."""
    assert _code(parsed, range_rva, range_size).endswith(b"\x00" + _EPILOGUE)
    rva = range_rva + range_size - len(_EPILOGUE)
    return plan.PreservedNativeRange(
        rva, len(_EPILOGUE), hashlib.sha256(_EPILOGUE).hexdigest(), rva - 5)


def test_the_fixture_has_fragments_whose_headers_differ_from_the_primary():
    parsed = _image()
    by_begin = {item.begin_rva: item for item in parsed.runtime_functions}
    read = discovery.exception_policy.image_reader(parsed.sections)
    for cold, primary, version in ((CHAIN_COLD, CHAIN, 1), (V2_COLD, V2, 2)):
        fragment = by_begin[cold]
        assert fragment.unwind_flags == _CHAININFO
        assert fragment.chain_parent == pe_analyze.ParsedRuntimeFunction(
            primary, by_begin[primary].end_rva, by_begin[primary].unwind_info_rva,
            _UHANDLER)
        assert fragment.unwind_info_rva != by_begin[primary].unwind_info_rva
        assert read(fragment.unwind_info_rva, 1)[0] & 7 == version
        assert read(by_begin[primary].unwind_info_rva, 1)[0] & 7 == 1
        # The native call's return address is the fragment's epilogue.
        assert _code(parsed, cold, fragment.end_rva - cold).endswith(_EPILOGUE)


def test_discovery_judges_each_fragment_by_its_own_unwind_info():
    report = discovery.discover_functions(_image(), exports=())
    by_rva = {item.rva: item for item in report.candidates}

    for rva in (KEEP, PLAIN):
        assert by_rva[rva].liftable, by_rva[rva].rejection_reason
    chained = by_rva[CHAIN]
    assert [begin for begin, _size in chained.ranges] == [CHAIN, CHAIN_COLD]
    assert chained.liftable, chained.rejection_reason
    assert chained.direct_control_proof_status == "passed"
    version_2 = by_rva[V2]
    assert [begin for begin, _size in version_2.ranges] == [V2, V2_COLD]
    assert not version_2.liftable
    assert version_2.rejection_reason.endswith(_VERSION_2)
    assert f"native call at 0x{V2_COLD + 3:X}" in version_2.rejection_reason


def test_the_packer_policy_judges_each_fragment_by_its_own_unwind_info():
    parsed = _image()
    planner = selection._Planner(parsed, virtualize._PAGED_PROGRAM_SIZE)
    sizes = {item.begin_rva: item.end_rva - item.begin_rva
             for item in parsed.runtime_functions}

    def patch(spec):
        function, = planner.compile([spec]).functions
        code = b"".join(_code(parsed, rva, size) for rva, size in spec.ranges)
        plan.verify_target_patch(function, code)
        return function.target_entry_patch

    kept = patch(_spec(parsed, "keep", KEEP))
    assert kept.preserved_native_ranges == (_kept(parsed, KEEP, sizes[KEEP]),)
    assert kept.patch[5:] == b"\xCC" * (sizes[KEEP] - 10) + _EPILOGUE

    plain = patch(_spec(parsed, "plain", PLAIN))
    assert plain.preserved_native_ranges == ()
    assert plain.patch[5:] == b"\xCC" * (sizes[PLAIN] - 5)

    chained = patch(_spec(parsed, "chain", CHAIN, CHAIN_COLD))
    assert chained.preserved_native_ranges == (
        _kept(parsed, CHAIN_COLD, sizes[CHAIN_COLD]),)
    assert chained.patch[5:] == b"\xCC" * (sizes[CHAIN] - 5)
    assert chained.fragment_patches == (plan.TargetFragmentPatch(
        CHAIN_COLD, b"\xCC" * (sizes[CHAIN_COLD] - 5) + _EPILOGUE,
        sizes[CHAIN_COLD]),)

    with pytest.raises(plan.FunctionRejected) as refused:
        planner.compile([_spec(parsed, "v2", V2, V2_COLD)])
    assert refused.value.reason.endswith(_VERSION_2)


def test_an_internal_return_to_the_first_byte_is_judged_by_every_caller():
    parsed = _image()
    sizes = {item.begin_rva: item.end_rva - item.begin_rva
             for item in parsed.runtime_functions}
    by_rva = {item.rva: item
              for item in discovery.discover_functions(parsed, exports=()).candidates}

    inside_a_prolog = by_rva[LOOP]
    assert inside_a_prolog.ranges == ((LOOP_FRAGMENT, 5), (LOOP, sizes[LOOP]))
    assert inside_a_prolog.internal_direct_call_count == 1
    assert inside_a_prolog.liftable, inside_a_prolog.rejection_reason
    assert inside_a_prolog.direct_control_proof_status == "passed"
    bare = by_rva[BARE]
    assert bare.ranges == ((BARE_FRAGMENT, 5), (BARE, sizes[BARE]))
    assert not bare.liftable
    assert bare.rejection_reason.endswith(_BARE_FIRST_BYTE)

    planner = selection._Planner(parsed, virtualize._PAGED_PROGRAM_SIZE)
    function, = planner.compile([plan.FunctionSpec(
        "loop", LOOP, sizes[LOOP], ranges=inside_a_prolog.ranges)]).functions
    patch = function.target_entry_patch
    assert patch.patch[:1] == b"\xE9"
    assert patch.patch[5:] == b"\xCC" * (sizes[LOOP] - 5)
    assert patch.fragment_patches == (
        plan.TargetFragmentPatch(LOOP_FRAGMENT, b"\xCC" * 5, 5),)
    assert patch.preserved_native_ranges == ()
    with pytest.raises(plan.FunctionRejected) as refused:
        planner.compile([plan.FunctionSpec(
            "bare", BARE, sizes[BARE], ranges=bare.ranges)])
    assert refused.value.reason == _BARE_FIRST_BYTE


def test_the_selection_tool_reports_the_bytes_each_function_keeps():
    parsed = _image()
    result = selection.select_functions(
        parsed, options=selection.SelectionOptions(all_eligible=True),
        report=discovery.discover_functions(parsed, exports=()))
    selected = {item.rva: item for item in result.selected}

    assert sorted(selected) == [KEEP, CHAIN, PLAIN, LOOP]
    assert selected[KEEP].preserved_native_bytes == len(_EPILOGUE)
    assert selected[CHAIN].preserved_native_bytes == len(_EPILOGUE)
    assert selected[PLAIN].preserved_native_bytes == 0
    assert selected[LOOP].preserved_native_bytes == 0
    assert result.to_dict()["cost"]["preserved_native_bytes"] == 2 * len(_EPILOGUE)
    refused = {item.rva: item.reason for item in result.excluded}
    assert refused[V2].endswith(_VERSION_2)
    assert refused[BARE].endswith(_BARE_FIRST_BYTE)
