#!/usr/bin/env python3
"""End-to-end Daedalus VM cost with real lifted x64 functions in a packed EXE.

A small MSVC fixture (C entry + MASM routines with exact .pdata extents, no CRT)
times direct calls to each routine with QueryPerformanceCounter and prints
ns/call.  The original runs natively; each ``--stub`` packs a copy with the
routines virtualized through the production path (lifter -> shuffled bytecode
-> authenticated 256-byte pages -> generated Win64 thunk -> stub VM), exactly
like tests/test_native_virtualization_corpus.py.  A fixed correctness probe
(all routines on fixed inputs) must match the native result bit-for-bit, and
every virtualized variant must produce identical timed-loop results.

Routines:  ``leaf`` (lea rax,[rcx+1]: pure entry/exit cost),
``loop`` (5-instruction loop body: add/xor/shl/dec/jnz, run with 16 and 1024
iterations so the per-iteration cost separates from call overhead),
``mix`` (17-instruction straight-line MUL/IMUL/SETcc/shift body).

    python tools/bench/bench_vm_exe.py --stub base=.test-bench/stubs/base.dll \
        --stub opt=.test-bench/stubs/opt.dll
"""
from __future__ import annotations

import argparse
import os
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench_common as bc  # noqa: E402

sys.path.insert(0, str(bc.ROOT))

ROUTINES = ("vmb_leaf", "vmb_loop", "vmb_mix")
SAMPLE_RE = re.compile(rb"S (\w+) (\d+) (\d+) ([0-9a-f]+)\r?\n")
CHECK_RE = re.compile(rb"C ([0-9a-f]+)\r?\n")

FIXTURE_C = r"""
#include <stdint.h>
#include <windows.h>

uint64_t vmb_leaf(uint64_t x);
uint64_t vmb_loop(uint64_t n, uint64_t seed);
uint64_t vmb_mix(uint64_t x, uint64_t y);

static char g_out[8192];
static DWORD g_len;

static void put(const char *s) { while (*s && g_len < sizeof(g_out) - 1) g_out[g_len++] = *s++; }
static void put_u64(uint64_t v, int base)
{
    char d[24]; int n = 0;
    do { uint64_t q = v % (uint64_t)base; d[n++] = (char)(q < 10 ? '0' + q : 'a' + q - 10); v /= (uint64_t)base; } while (v);
    while (n) { if (g_len < sizeof(g_out) - 1) g_out[g_len++] = d[--n]; else --n; }
}
static uint64_t qpc(void) { LARGE_INTEGER t; QueryPerformanceCounter(&t); return (uint64_t)t.QuadPart; }

static void sample(const char *name, uint64_t calls, uint64_t ticks, uint64_t acc, uint64_t freq)
{
    /* picoseconds per call, integer */
    uint64_t ps = (ticks * 1000000000ULL / freq) * 1000ULL / calls;
    put("S "); put(name); put(" "); put_u64(calls, 10); put(" "); put_u64(ps, 10);
    put(" "); put_u64(acc, 16); put("\r\n");
}

__declspec(noreturn) void bench_entry(void)
{
    LARGE_INTEGER f; uint64_t freq, t0, i, acc; int r;
    QueryPerformanceFrequency(&f); freq = (uint64_t)f.QuadPart;
    acc = vmb_leaf(5) ^ vmb_loop(16, 7) ^ vmb_loop(1024, 9) ^ vmb_mix(123, 456);
    put("C "); put_u64(acc, 16); put("\r\n");                  /* correctness */
    for (r = 0; r < REPEATS; ++r) {
        acc = 0; t0 = qpc();
        for (i = 0; i < LEAF_CALLS; ++i) acc = vmb_leaf(acc);
        sample("leaf", LEAF_CALLS, qpc() - t0, acc, freq);
        acc = 0; t0 = qpc();
        for (i = 0; i < LOOP_CALLS; ++i) acc ^= vmb_loop(16, acc);
        sample("loop16", LOOP_CALLS, qpc() - t0, acc, freq);
        acc = 0; t0 = qpc();
        for (i = 0; i < LOOP_LONG_CALLS; ++i) acc ^= vmb_loop(1024, acc);
        sample("loop1024", LOOP_LONG_CALLS, qpc() - t0, acc, freq);
        acc = 0; t0 = qpc();
        for (i = 0; i < MIX_CALLS; ++i) acc ^= vmb_mix(acc | 3, i);
        sample("mix", MIX_CALLS, qpc() - t0, acc, freq);
    }
    { DWORD w = 0; WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), g_out, g_len, &w, NULL); }
    ExitProcess(0);
}
"""

FIXTURE_ASM = r"""
OPTION CASEMAP:NONE
.code

PUBLIC vmb_leaf
vmb_leaf PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    lea rax, [rcx+1]
    add rsp, 28h
    ret
vmb_leaf ENDP

PUBLIC vmb_loop
vmb_loop PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    mov rax, rdx
vmb_loop_top:
    add rax, rcx
    xor rax, 5A5Ah
    shl rax, 1
    dec rcx
    jnz vmb_loop_top
    add rsp, 28h
    ret
vmb_loop ENDP

PUBLIC vmb_mix
vmb_mix PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    mov r8, rdx
    xor r10d, r10d
    xor r11d, r11d
    mov rax, rcx
    mul r8
    setc r10b
    seto r11b
    shl r11, 8
    or r10, r11
    mov r9, rax
    xor r9, rdx
    xor r9, r10
    mov rax, -17
    mov r8, 19
    imul r8
    xor rax, rdx
    xor rax, r9
    add rsp, 28h
    ret
vmb_mix ENDP

END
"""


def build_fixture(out: Path, repeats: int, scale: float) -> Path:
    work = out / "vm_exe_fixture"
    work.mkdir(parents=True, exist_ok=True)
    defines = {
        "REPEATS": repeats,
        "LEAF_CALLS": max(1, int(20000 * scale)),
        "LOOP_CALLS": max(1, int(5000 * scale)),
        "LOOP_LONG_CALLS": max(1, int(200 * scale)),
        "MIX_CALLS": max(1, int(10000 * scale)),
    }
    header = "".join(f"#define {k} {v}ULL\n" for k, v in defines.items())
    header = header.replace("#define REPEATS %dULL" % repeats, "#define REPEATS %d" % repeats)
    (work / "fixture.c").write_text(header + FIXTURE_C, encoding="ascii")
    (work / "fixture.asm").write_text(FIXTURE_ASM, encoding="ascii")
    exports = " ".join(f"/EXPORT:{name}" for name in ROUTINES)
    (work / "CMakeLists.txt").write_text(f"""
cmake_minimum_required(VERSION 3.20)
project(lethe_vm_bench LANGUAGES C ASM_MASM)
add_executable(vm_bench fixture.c fixture.asm)
set_source_files_properties(fixture.c PROPERTIES COMPILE_OPTIONS "/W3;/O2;/GS-")
target_link_options(vm_bench PRIVATE /INCREMENTAL:NO /OPT:NOICF /FIXED /NXCOMPAT
    /CETCOMPAT:NO /NODEFAULTLIB /ENTRY:bench_entry /SUBSYSTEM:CONSOLE {exports})
target_link_libraries(vm_bench PRIVATE kernel32.lib)
""", encoding="ascii")
    bc.check_call(["cmake", "-S", work, "-B", work / "build", "-G",
                   "Visual Studio 17 2022", "-A", "x64"])
    bc.check_call(["cmake", "--build", work / "build", "--config", "Release"])
    exe = work / "build" / "Release" / "vm_bench.exe"
    if not exe.is_file():
        raise bc.BenchError("fixture build produced no exe")
    return exe


def pack_virtualized(source: Path, stub: Path, target: Path) -> None:
    from lifter import direct_control_flow, virtualization_plan  # noqa: PLC0415
    from packer import assemble, orchestrator, pe_analyze  # noqa: PLC0415

    parsed = pe_analyze.analyze_pe(str(source))
    image = assemble._StubImage(source.read_bytes())
    specs = []
    for name in ROUTINES:
        rva = image.find_export_rva(name)
        records = [item for item in parsed.runtime_functions if item.begin_rva == rva]
        if rva is None or len(records) != 1:
            raise bc.BenchError(f"{name}: export does not name one .pdata extent")
        specs.append(virtualization_plan.FunctionSpec(
            name, records[0].begin_rva, records[0].end_rva - records[0].begin_rva))
    proof = direct_control_flow.analyze_direct_control_flow(
        parsed, tuple(specs), production=False)
    gaps = tuple(orchestrator.VirtualizationGapAcknowledgement(
        gap.rva, gap.size, "first-party benchmark fixture linker gap")
        for gap in proof.coverage_gaps)
    os.environ["LETHE_ENABLE_EXPERIMENTAL_VIRTUALIZATION"] = "1"
    progress: list[str] = []
    if target.exists():
        target.unlink()
    result = orchestrator.pack_file(
        str(source),
        orchestrator.PackOptions(
            output_path=str(target), is_dll=False, stub_path=str(stub),
            virtualization_specs=tuple(orchestrator.VirtualizationSpec(
                spec.name, spec.rva, spec.size) for spec in specs),
            virtualization_gap_acknowledgements=gaps,
            acknowledge_unproven_indirect_targets=True),
        progress.append)
    if not result.ok:
        raise bc.BenchError(f"virtualized pack failed with {stub.name}: {result.error}")
    if not any(f"virtualized {len(ROUTINES)} selected function" in line
               for line in progress):
        raise bc.BenchError("pack did not report the expected virtualized routines")


def run(exe: Path) -> tuple[dict[str, list[tuple[float, str]]], str]:
    result = bc.run_measured([exe], cwd=exe.parent, timeout=900)
    if result.exit_code != 0:
        raise bc.BenchError(f"{exe.name} exited {result.exit_code}: "
                            + result.stderr.decode(errors="replace")[-500:])
    samples: dict[str, list[tuple[float, str]]] = {}
    for name, _calls, ps, acc in SAMPLE_RE.findall(result.stdout):
        samples.setdefault(name.decode(), []).append((int(ps) / 1000.0, acc.decode()))
    check = CHECK_RE.search(result.stdout)
    if not check:
        raise bc.BenchError(f"{exe.name} printed no correctness line")
    return samples, check.group(1).decode()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--stub", action="append", required=True, help="LABEL=PATH")
    parser.add_argument("--repeats", type=int, default=11)
    parser.add_argument("--scale", type=float, default=1.0,
                        help="multiplies the per-sample call counts")
    parser.add_argument("--out", type=Path, default=bc.DEFAULT_OUT)
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--json", type=Path)
    args = parser.parse_args(argv)
    try:
        bc.require_quiet_host(args.force)
        out = args.out.resolve()
        native = build_fixture(out, args.repeats, args.scale * 100)
        variants = {"native": native}
        for item in args.stub:
            label, _, path = item.partition("=")
            fixture = build_fixture(out / f"vm-exe-{label}", args.repeats, args.scale)
            target = out / f"vm-exe-{label}" / "vm_bench.virtualized.exe"
            pack_virtualized(fixture, Path(path).resolve(), target)
            variants[label] = target
        report: dict[str, object] = {"variants": {}}
        reference: dict[str, str] = {}
        rows: dict[str, dict[str, dict[str, float]]] = {}
        checks = {}
        for label, exe in variants.items():
            samples, checks[label] = run(exe)
            rows[label] = {}
            for name, values in samples.items():
                accs = {acc for _ns, acc in values}
                if len(accs) != 1:
                    raise bc.BenchError(f"{label}/{name}: unstable results {accs}")
                rows[label][name] = bc.summarize([ns for ns, _acc in values])
                rows[label][name]["result"] = accs.pop()
        # Results depend on the call count (acc is chained), so compare the
        # virtualized variants with each other, and native vs one call count.
        if len(set(checks.values())) != 1:
            raise bc.BenchError(f"virtualized results differ from native: {checks}")
        print(f"correctness: all variants returned {checks['native']}")
        labels = [label for label in variants if label != "native"]
        for name in ("leaf", "loop16", "loop1024", "mix"):
            if len({rows[label][name]["result"] for label in labels}) != 1:
                raise bc.BenchError(f"{name}: virtualized variants disagree")
        print(f"{'routine':<10} " + " ".join(f"{label:>22}" for label in variants))
        for name in ("leaf", "loop16", "loop1024", "mix"):
            cells = []
            for label in variants:
                ns = rows[label][name]["median"]
                ratio = ns / rows["native"][name]["median"]
                cells.append(f"{ns:>10.1f} ns" + ("" if label == "native"
                                                  else f" ({ratio:>7.0f}x)"))
            print(f"{name:<10} " + " ".join(f"{cell:>22}" for cell in cells))
        for label in variants:
            loop_iter = ((rows[label]["loop1024"]["median"] - rows[label]["loop16"]["median"])
                         / (1024 - 16))
            rows[label]["derived"] = {"ns_per_loop_iteration": loop_iter,
                                      "ns_per_x64_instruction_in_loop": loop_iter / 5}
            print(f"  {label:<12} loop: {loop_iter:.2f} ns/iteration "
                  f"({loop_iter / 5:.2f} ns per x64 instruction)")
        report["variants"] = {label: {"exe": str(exe), "rows": rows[label]}
                              for label, exe in variants.items()}
        target = args.json or (out / f"vm-exe-{time.strftime('%Y%m%d-%H%M%S')}.json")
        bc.write_json(target, report)
        print(f"JSON: {target}")
    except bc.BenchError as exc:
        print(f"bench_vm_exe: FAILED\n{exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
