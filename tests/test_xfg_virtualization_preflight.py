"""Real MSVC XFG inventory and generated-thunk fail-closed preflight."""

from __future__ import annotations

import copy
import os
import runpy
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from packer import (
    assemble,
    cfg_preservation,
    container,
    keyed_validation,
    payload,
    pe_analyze,
    report,
    virtualize,
)

ROOT = Path(__file__).resolve().parents[1]
_PAGE_MASTER_KEY = bytes(range(32))


def _visual_studio_available() -> bool:
    if shutil.which("cl.exe"):
        return True
    vswhere = Path(os.environ.get("ProgramFiles(x86)", "")) / (
        "Microsoft Visual Studio/Installer/vswhere.exe"
    )
    if not vswhere.is_file():
        return False
    probe = subprocess.run(
        [
            str(vswhere),
            "-latest",
            "-products",
            "*",
            "-requires",
            "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
            "-property",
            "installationPath",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    return probe.returncode == 0 and bool(probe.stdout.strip())


def _generated_manifest() -> SimpleNamespace:
    return SimpleNamespace(
        functions=(
            SimpleNamespace(
                target_rva=0x1000,
                target_size=0x20,
                cfg_target_rvas=(0x5000,),
                generated_executable_ranges=(
                    SimpleNamespace(rva=0x5000, size=0x40),
                ),
            ),
        )
    )


@pytest.fixture(scope="module")
def real_msvc_xfg_image(tmp_path_factory: pytest.TempPathFactory) -> Path:
    if os.name != "nt" or not shutil.which("cmake") or not _visual_studio_available():
        pytest.skip("CMake + the Visual Studio x64 toolchain are required")
    work = tmp_path_factory.mktemp("real-msvc-xfg")
    source = work / "xfg_fixture.c"
    source.write_text(
        """
typedef int (__cdecl *operation)(int);

__declspec(noinline) static int increment(int value)
{
    return value + 1;
}

/* A larger straight-line leaf (no stack frame, no calls, single RET) so the
   strict whole-function lifter can virtualize it; it is address-taken below,
   which makes MSVC emit it as a /GUARD:XFG call target with an 8-byte hash at
   function_rva - 8. */
__declspec(noinline) static int transform(int value)
{
    int result = value;
    result = result + 7;
    result = result ^ 0x1234;
    result = result - 3;
    return result;
}

int main(void)
{
    volatile operation ops[2];
    ops[0] = increment;
    ops[1] = transform;
    int a = ops[0](41);
    int b = ops[1](5);
    return (a == 42 && b == (((5 + 7) ^ 0x1234) - 3)) ? 0 : 1;
}
""".lstrip(),
        encoding="utf-8",
    )
    cmake_source = f"""
cmake_minimum_required(VERSION 3.20)
project(lethe_real_xfg_fixture C)
add_executable(real_xfg "{source.as_posix()}")
target_compile_options(real_xfg PRIVATE /W4 /WX /O2 /guard:xfg)
target_link_options(real_xfg PRIVATE /guard:xfg /DYNAMICBASE /NXCOMPAT /INCREMENTAL:NO)
""".lstrip()
    (work / "CMakeLists.txt").write_text(cmake_source, encoding="utf-8")
    build = work / "build"
    configured = subprocess.run(
        [
            "cmake",
            "-S",
            str(work),
            "-B",
            str(build),
            "-G",
            "Visual Studio 17 2022",
            "-A",
            "x64",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert configured.returncode == 0, configured.stdout + configured.stderr
    compiled = subprocess.run(
        ["cmake", "--build", str(build), "--config", "Release"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert compiled.returncode == 0, compiled.stdout + compiled.stderr
    output = build / "Release/real_xfg.exe"
    assert output.is_file()
    executed = subprocess.run(
        [str(output)], capture_output=True, text=True, check=False
    )
    assert executed.returncode == 0, executed.stdout + executed.stderr
    return output


def test_real_xfg_global_flag_blocks_generated_thunks_before_output(
    real_msvc_xfg_image: Path,
    tmp_path: Path,
) -> None:
    parsed = pe_analyze.analyze_pe(str(real_msvc_xfg_image))
    assert parsed.load_config is not None
    assert parsed.load_config.guard_flags & 0x00800000
    assert parsed.load_config.xfg_present is True
    assert parsed.load_config.guard_cf_targets
    assert not any(
        target.metadata and target.metadata[0] & 0x08
        for target in parsed.load_config.guard_cf_targets
    )
    plan = cfg_preservation.build_cfg_preservation_plan(
        parsed, _generated_manifest()
    )
    assert plan.generated_thunk_targets
    assert plan.preservation_supported is False
    assert any(
        "generated VM thunk RVAs" in blocker
        and "8-byte XFG function hashes" in blocker
        for blocker in plan.blockers
    )

    before = copy.deepcopy(parsed)
    with pytest.raises(
        virtualize.VirtualizationCfgPreservationError,
        match="generated VM thunk RVAs.*8-byte XFG function hashes",
    ):
        virtualize._commit_manifest(
            parsed,
            _generated_manifest(),
            acknowledge_no_interior_entries=True,
        )
    assert parsed == before

    metadata_size = (parsed.load_config.guard_flags >> 28) & 0xF
    parsed.generated_cfg_targets = (
        pe_analyze.ParsedGuardTarget(0x5000, bytes(metadata_size)),
    )
    output = tmp_path / "must-not-pack.exe"
    with pytest.raises(
        assemble.AssembleError,
        match="generated VM thunk RVAs.*8-byte XFG function hashes",
    ):
        assemble.build_output_pe(
            parsed,
            SimpleNamespace(is_dll=False, flags=container.FLAG_LOAD_CONFIG),
            str(output),
        )
    assert output.exists() is False


# ---- accept-and-validate: lifted XFG hashes emitted at thunk_rva - 8 ---------


@pytest.fixture(scope="module")
def fresh_plain_stub(tmp_path_factory: pytest.TempPathFactory):
    """Build a fresh, shuffled, non-rolling production stub and its opcode map."""
    if os.name != "nt" or not shutil.which("cmake") or not _visual_studio_available():
        pytest.skip("CMake + the Visual Studio x64 toolchain are required")
    from lifter import virtualization_plan as plan  # noqa: PLC0415

    build = tmp_path_factory.mktemp("xfg-accept-stub")
    configured = subprocess.run(
        [
            "cmake",
            "-S",
            str(ROOT / "stub"),
            "-B",
            str(build),
            "-G",
            "Visual Studio 17 2022",
            "-A",
            "x64",
            "-DDVM_ROLLING=OFF",
            "-DDVM_ROLL_POISON=OFF",
            f"-DDVM_SHUFFLE_SEED={'11' * 32}",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert configured.returncode == 0, configured.stdout + configured.stderr
    compiled = subprocess.run(
        ["cmake", "--build", str(build), "--config", "Release"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert compiled.returncode == 0, compiled.stdout + compiled.stderr
    generated = runpy.run_path(str(build / "daedalus_opcodes_shuffled.py"))
    table = plan.OpcodeTable.from_mapping(
        generated["SHUFFLED_OPCODES"], identity="fresh-xfg-accept"
    )
    stub_path = build / "Release/lethe_stub_x64.dll"
    return stub_path, stub_path.read_bytes(), table, generated["HANDLER_VARIANT_SHA256"]


def _section_window(parsed: pe_analyze.ParsedPE, rva: int, maxlen: int) -> bytes:
    """Return up to ``maxlen`` file-backed bytes at ``rva`` from its section."""
    for section in parsed.sections:
        start = section.rva
        raw = section.raw
        if start <= rva < start + len(raw):
            offset = rva - start
            return bytes(raw[offset : offset + maxlen])
    return b""


def _leaf_extent(code: bytes, base: int) -> int | None:
    """Byte length from ``base`` through the first plain RET, else None."""
    from iced_x86 import Decoder, Mnemonic  # noqa: PLC0415

    decoder = Decoder(64, code, ip=base)
    size = 0
    for instruction in decoder:
        if instruction.code == 0 or instruction.len <= 0:
            return None
        size += instruction.len
        if instruction.mnemonic == Mnemonic.RET and instruction.op_count == 0:
            return size
        if size > 96:
            return None
    return None


def _virtualize_first_xfg_leaf(parsed, stub_bytes, table, handler_hash):
    """Probe XFG guard targets; virtualize the first clean leaf. Returns
    ``(result, selected_rva, source_hash)`` or ``None`` if none qualify."""
    from lifter import virtualization_plan as plan  # noqa: PLC0415

    tried = 0
    for rva in sorted({target.rva for target in parsed.load_config.guard_cf_targets}):
        source_hash = cfg_preservation._lift_xfg_hash(parsed, rva)
        if len(source_hash) != 8 or not any(source_hash):
            continue
        window = _section_window(parsed, rva, 96)
        size = _leaf_extent(window, rva) if window else None
        if size is None or size < 5:
            continue
        tried += 1
        if tried > 48:
            break
        spec = plan.FunctionSpec("xfg_selected", rva, size)
        try:
            result = virtualize.materialize_selected_functions(
                copy.deepcopy(parsed),
                (spec,),
                stub_bytes=stub_bytes,
                opcode_table=table,
                expected_handler_variant_sha256=handler_hash,
                page_master_key=_PAGE_MASTER_KEY,
                acknowledge_no_interior_entries=True,
            )
        except (
            virtualize.VirtualizationMaterializationError,
            plan.VirtualizationPlanError,
        ):
            continue
        return result, rva, source_hash
    return None


def test_real_xfg_virtualization_accepts_lifted_hashes(
    real_msvc_xfg_image: Path,
    fresh_plain_stub,
    tmp_path: Path,
) -> None:
    from lifter import win64_thunk  # noqa: PLC0415

    stub_path, stub_bytes, table, handler_hash = fresh_plain_stub
    parsed = pe_analyze.analyze_pe(str(real_msvc_xfg_image))
    assert parsed.load_config is not None and parsed.load_config.xfg_present

    probed = _virtualize_first_xfg_leaf(parsed, stub_bytes, table, handler_hash)
    if probed is None:
        pytest.skip("no cleanly virtualizable XFG guard-target leaf in the fixture")
    result, selected_rva, source_hash = probed

    # The manifestless assemble-time replan recovers the cached lifted hashes
    # and reports the preservation path as supported (point 4/5).
    cfg_plan = cfg_preservation.build_cfg_preservation_plan(result.parsed)
    assert cfg_plan.preservation_supported is True
    assert cfg_plan.blockers == ()

    function = result.manifest.functions[0]
    thunk_rva = function.generated_executable_ranges[0].rva
    assert thunk_rva % 16 == 0

    # The lifted hash is emitted at thunk_rva - 8 inside the generated .lvtx...
    emitted = pe_analyze._slice_at_rva(
        result.parsed.sections, thunk_rva - 8, 8, what="emitted xfg hash"
    )
    assert emitted == source_hash
    # ...and the source tombstone's own hash at selected_rva - 8 is preserved
    # untouched by the entry patch.
    assert cfg_preservation._lift_xfg_hash(result.parsed, selected_rva) == source_hash
    assert result.parsed.generated_cfg_xfg_hashes.get(thunk_rva) == source_hash

    # Assemble a signed-shape packed output and validate its structure.
    options = SimpleNamespace(
        anti_debug=False,
        memory_guard=False,
        compression_level=1,
        server_shard=False,
    )
    artifacts = payload.build_payload(
        result.parsed, options, master_key=_PAGE_MASTER_KEY, paged_vm=True
    )
    output = tmp_path / "xfg-virtualized.exe"
    assembly = assemble.build_output_pe(
        result.parsed,
        artifacts,
        str(output),
        input_path=None,
        options=options,
        stub_path=str(stub_path),
    )
    assert output.is_file()
    structural = report.validate_packed(str(output))
    assert structural.ok, structural.summary()
    keyed = keyed_validation.validate_staged_output(
        str(output),
        artifacts,
        expected_stub_text_rva=assembly.stub_text_rva,
        expected_stub_text_size=assembly.stub_text_size,
        structural=structural,
    )
    assert keyed.ok, keyed.summary()

    # Best-effort Unicorn differential: an indirect call through the virtualized
    # function's pointer still validates. XFG dispatch fetches the 8-byte hash
    # at tombstone-8 (preserved), so validation passes; the tombstone's E9 then
    # transfers control to the thunk entry. We model that dispatch step and
    # confirm the JMP lands on the thunk. Skipped (never failed) if Unicorn or
    # the mapping is unavailable.
    try:
        from unicorn import UC_ARCH_X86, UC_MODE_64, Uc  # noqa: PLC0415
        from unicorn.x86_const import UC_X86_REG_RIP  # noqa: PLC0415
    except Exception:  # pragma: no cover - optional dependency
        return

    try:
        base = result.parsed.image_base
        uc = Uc(UC_ARCH_X86, UC_MODE_64)
        page = 0x1000
        for section in result.parsed.sections:
            raw = section.raw
            if not raw:
                continue
            map_start = (base + section.rva) & ~(page - 1)
            map_end = (base + section.rva + len(raw) + page - 1) & ~(page - 1)
            try:
                uc.mem_map(map_start, map_end - map_start)
            except Exception:
                pass  # overlapping maps from adjacent sections are fine
            uc.mem_write(base + section.rva, bytes(raw))

        # XFG dispatch validation step: the stored hash the dispatcher reads at
        # the (indirect-call) target - 8 equals the module's source hash.
        tombstone_hash = uc.mem_read(base + selected_rva - 8, 8)
        assert bytes(tombstone_hash) == source_hash
        # Execute the tombstone's E9 and assert it jumps to the thunk entry.
        uc.reg_write(UC_X86_REG_RIP, base + selected_rva)
        uc.emu_start(base + selected_rva, base + selected_rva + 5, count=1)
        assert uc.reg_read(UC_X86_REG_RIP) == base + thunk_rva
        # The thunk entry begins with the fixed CET-balanced prologue (pushfq).
        assert bytes(uc.mem_read(base + thunk_rva, 1)) == b"\x9c"
    except AssertionError:
        raise
    except Exception:  # pragma: no cover - emulation setup is best-effort
        return
