#!/usr/bin/env python3
"""Memory-guard first-touch fault cost (measurement only; memguard.c belongs
to the protections lane).

Fixture: PAGES leaf routines, each followed by 4 KiB of int3 padding so every
routine starts on a distinct code page, plus a C entry (no CRT) that times the
first call into each page with QueryPerformanceCounter and then a second,
warm pass over the same pages.  Packed once without and once with
``--memory-guard``; the median (first - warm) delta per page is the cost of one
guarded first touch (fault, VEH dispatch, key reassembly, page authenticate +
decrypt, protection change).  QPC resolution on this host is 100 ns, so values
below ~0.5 us are at the noise floor.

    python tools/bench/bench_memguard.py --stub .test-bench/stubs/base.dll
"""
from __future__ import annotations

import argparse
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench_common as bc  # noqa: E402

PAGES = 48
LINE_RE = re.compile(rb"P (\d+) (\d+) (\d+)\r?\n")
FREQ_RE = re.compile(rb"F (\d+)\r?\n")


def build_fixture(out: Path) -> Path:
    work = out / "memguard_fixture"
    work.mkdir(parents=True, exist_ok=True)
    asm = ["OPTION CASEMAP:NONE", ".code"]
    for index in range(PAGES):
        asm += [f"PUBLIC mg{index}", f"mg{index} PROC", f"    lea rax, [rcx+{index + 1}]",
                "    ret", f"mg{index} ENDP", "    db 4096 dup (0CCh)"]
    asm.append("END")
    (work / "fixture.asm").write_text("\n".join(asm) + "\n", encoding="ascii")
    decls = "".join(f"unsigned long long mg{i}(unsigned long long);\n" for i in range(PAGES))
    first = "".join(
        f"    t0 = qpc(); acc = mg{i}(acc); cold[{i}] = qpc() - t0;\n" for i in range(PAGES))
    warm = "".join(
        f"    t0 = qpc(); acc = mg{i}(acc); hot[{i}] = qpc() - t0;\n" for i in range(PAGES))
    (work / "fixture.c").write_text(r"""
#include <windows.h>
""" + decls + r"""
static char g_out[16384];
static DWORD g_len;
static void put(const char *s) { while (*s && g_len < sizeof(g_out) - 1) g_out[g_len++] = *s++; }
static void put_u64(unsigned long long v)
{
    char d[24]; int n = 0;
    do { d[n++] = (char)('0' + v % 10); v /= 10; } while (v);
    while (n) g_out[g_len++] = d[--n];
}
static unsigned long long qpc(void) { LARGE_INTEGER t; QueryPerformanceCounter(&t); return (unsigned long long)t.QuadPart; }

__declspec(noreturn) void mg_entry(void)
{
    static unsigned long long cold[""" + str(PAGES) + r"""], hot[""" + str(PAGES) + r"""];
    unsigned long long t0, acc = 0;
    LARGE_INTEGER f;
    int i;
    QueryPerformanceFrequency(&f);
""" + first + warm + r"""
    put("F "); put_u64((unsigned long long)f.QuadPart); put("\r\n");
    for (i = 0; i < """ + str(PAGES) + r"""; ++i) {
        put("P "); put_u64((unsigned long long)i); put(" "); put_u64(cold[i]);
        put(" "); put_u64(hot[i]); put("\r\n");
    }
    put("R "); put_u64(acc); put("\r\n");
    { DWORD w = 0; WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), g_out, g_len, &w, NULL); }
    ExitProcess(0);
}
""", encoding="ascii")
    (work / "CMakeLists.txt").write_text("""
cmake_minimum_required(VERSION 3.20)
project(lethe_memguard_bench LANGUAGES C ASM_MASM)
add_executable(mg_bench fixture.c fixture.asm)
set_source_files_properties(fixture.c PROPERTIES COMPILE_OPTIONS "/W3;/O2;/GS-")
target_link_options(mg_bench PRIVATE /INCREMENTAL:NO /OPT:NOICF /DYNAMICBASE /NXCOMPAT
    /NODEFAULTLIB /ENTRY:mg_entry /SUBSYSTEM:CONSOLE)
target_link_libraries(mg_bench PRIVATE kernel32.lib)
""", encoding="ascii")
    bc.check_call(["cmake", "-S", work, "-B", work / "build", "-G",
                   "Visual Studio 17 2022", "-A", "x64"])
    bc.check_call(["cmake", "--build", work / "build", "--config", "Release"])
    return work / "build" / "Release" / "mg_bench.exe"


def pack(source: Path, stub: Path, target: Path, memguard: bool) -> None:
    argv = [sys.executable, bc.ROOT / "lethe.py", "--stub-path", stub]
    if memguard:
        argv.append("--memory-guard")
    result = bc.run_measured(argv + [source, target], cwd=bc.ROOT)
    if result.exit_code != 0 or not target.is_file():
        raise bc.BenchError("pack failed:\n" + (result.stdout + result.stderr)
                            .decode(errors="replace")[-2000:])


def measure(exe: Path, runs: int) -> dict[str, object]:
    deltas, colds, hots, walls, results = [], [], [], [], set()
    for _ in range(runs):
        result = bc.run_measured([exe], cwd=exe.parent, timeout=120)
        if result.exit_code != 0:
            raise bc.BenchError(f"{exe.name} exited {result.exit_code}")
        freq = int(FREQ_RE.search(result.stdout).group(1))
        to_us = 1e6 / freq
        results.add(re.search(rb"R (\d+)", result.stdout).group(1))
        for _index, cold, hot in LINE_RE.findall(result.stdout):
            colds.append(int(cold) * to_us)
            hots.append(int(hot) * to_us)
            deltas.append((int(cold) - int(hot)) * to_us)
        walls.append(result.wall_ms)
    if len(results) != 1:
        raise bc.BenchError(f"{exe.name}: unstable results {results}")
    return {"first_touch_us": bc.summarize(colds), "warm_us": bc.summarize(hots),
            "delta_us": bc.summarize(deltas), "wall_ms": bc.summarize(walls),
            "result": results.pop().decode()}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--stub", type=Path, required=True)
    parser.add_argument("--runs", type=int, default=9)
    parser.add_argument("--out", type=Path, default=bc.DEFAULT_OUT)
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--json", type=Path)
    args = parser.parse_args(argv)
    try:
        bc.require_quiet_host(args.force)
        out = args.out.resolve()
        source = build_fixture(out)
        stub = args.stub.resolve()
        variants = {"original": source}
        for label, guard in (("packed", False), ("packed+memguard", True)):
            target = out / "memguard_fixture" / f"mg_bench.{label.replace('+', '_')}.exe"
            pack(source, stub, target, guard)
            variants[label] = target
        report = {"stub": str(stub), "pages": PAGES, "variants": {}}
        for label, exe in variants.items():
            data = measure(exe, args.runs)
            report["variants"][label] = data
            print(f"{label:<16} first-touch {bc.fmt(data['first_touch_us'], 'us')}\n"
                  f"{'':<16} warm        {bc.fmt(data['warm_us'], 'us')}\n"
                  f"{'':<16} delta/page  {bc.fmt(data['delta_us'], 'us')}\n"
                  f"{'':<16} wall        {bc.fmt(data['wall_ms'], 'ms')}")
        if len({v['result'] for v in report['variants'].values()}) != 1:
            raise bc.BenchError("packed output differs from the original")
        target = args.json or (out / f"memguard-{time.strftime('%Y%m%d-%H%M%S')}.json")
        bc.write_json(target, report)
        print(f"JSON: {target}")
    except bc.BenchError as exc:
        print(f"bench_memguard: FAILED\n{exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
