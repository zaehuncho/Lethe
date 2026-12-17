#!/usr/bin/env python3
"""Stub crypto throughput and paged Daedalus VM cost, before/after in one run.

Each ``--variant LABEL=REF`` compiles ``stub_bench/stub_bench.c`` against one
copy of ``stub/src``: ``REF`` is a git revision (extracted with ``git archive``,
so it is exactly the committed source) or ``WORKTREE`` (the live tree).  Stub
sources get the stub's own flags (/O2 /Oi /GS- /W4 /WX, DVM_PAGED_RUNTIME,
canonical opcode map).  The opcode shuffle is not applied here; it adds one
table lookup per dispatch plus the per-build handler variants, which the
packed-EXE benchmark (bench_vm_exe.py) covers.

Measured per variant (median of ``--repeats`` samples):

* ``gcm_decrypt_mbps``     AES-256-GCM authenticate+decrypt, 4 MiB, 100 B AAD
* ``gcm_reject_256B_ns``   authenticate-and-reject one 256 B page (tag fails)
* ``sha256_mbps`` / ``hkdf_44B_ns``
* VM programs (sealed with 256 B pages, the round-1 packer page size, to
  keep the page-crossing programs comparable across rounds):
  ``halt`` (fixed entry/exit cost), ``loop`` with 1k and 10k iterations of a
  9-instruction body placed inside one page, ``false_straddle`` (body inside
  page 0 but the 9-byte fetch window of its last two instructions crosses into
  page 1) and ``straddle`` (body crosses the page boundary).

* Page-size sweep (``--page-sizes``, default 256,512,1024,2048):
  ``entry_full`` (entry/exit plus one full page open), ``straight_3k``
  (3,000+ bytes of straight-line code: every page opened once) and
  ``loop_590`` (200 iterations of a ~590-byte loop body, the size of a lifted
  5-instruction x64 loop).

Derived: per-VM-instruction cost, extra cost per loop iteration caused by page
crossings, and per page size the entry, straight-line and wide-loop costs.

    python tools/bench/bench_vm.py --variant base=HEAD --variant opt=WORKTREE
"""
from __future__ import annotations

import argparse
import io
import os
import re
import shutil
import subprocess
import sys
import tarfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench_common as bc  # noqa: E402

sys.path.insert(0, str(bc.ROOT))
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

from daedalus import daedalus_asm  # noqa: E402
from packer import bytecode_pages  # noqa: E402

HARNESS = Path(__file__).resolve().parent / "stub_bench" / "stub_bench.c"
STUB_SOURCES = ("daedalus_vm.c", "bytecode_pages.c", "crypto.c", "key_scatter.c")
KEY = bytes(range(0x40, 0x60))
MARKER = 0xC0FFEE1234
LOOP_BODY_INSTRUCTIONS = 9
SAMPLE_RE = re.compile(r"BENCH name=(\S+) unit=(\S+) samples=(\S+)")


def extract_sources(ref: str, out: Path) -> Path:
    if ref == "WORKTREE":
        return bc.ROOT / "stub" / "src"
    if Path(ref).is_dir():                      # a saved copy of stub/src
        return Path(ref).resolve()
    target = out / f"src-{re.sub(r'[^0-9A-Za-z]+', '_', ref)}"
    if target.exists():
        shutil.rmtree(target)
    archive = subprocess.run(
        ["git", "-C", str(bc.ROOT), "archive", "--format=tar", ref, "stub/src"],
        capture_output=True, check=False)
    if archive.returncode != 0:
        raise bc.BenchError(f"git archive {ref} failed: {archive.stderr.decode()}")
    with tarfile.open(fileobj=io.BytesIO(archive.stdout)) as tar:
        tar.extractall(target, filter="data")
    return target / "stub" / "src"


def build_harness(label: str, src: Path, out: Path) -> Path:
    work = out / f"stub-bench-{label}"
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    sources = " ".join(f'"{(src / name).as_posix()}"' for name in STUB_SOURCES)
    (work / "CMakeLists.txt").write_text(f"""
cmake_minimum_required(VERSION 3.20)
project(stub_bench C)
set(CMAKE_C_STANDARD 11)
add_executable(stub_bench "{HARNESS.as_posix()}" {sources})
target_include_directories(stub_bench PRIVATE "{src.as_posix()}")
target_compile_definitions(stub_bench PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX DVM_PAGED_RUNTIME)
target_link_libraries(stub_bench PRIVATE bcrypt)
set_source_files_properties({sources} PROPERTIES COMPILE_OPTIONS "/W4;/WX;/GS-;/Oi;/O2")
set_source_files_properties("{HARNESS.as_posix()}" PROPERTIES COMPILE_OPTIONS "/W3;/O2")
""", encoding="utf-8")
    bc.check_call(["cmake", "-S", work, "-B", work / "build", "-G",
                   "Visual Studio 17 2022", "-A", "x64"])
    bc.check_call(["cmake", "--build", work / "build", "--config", "Release"])
    exe = work / "build" / "Release" / "stub_bench.exe"
    if not exe.is_file():
        raise bc.BenchError(f"harness build produced no exe for {label}")
    return exe


def assemble(source: str) -> bytes:
    return daedalus_asm.assemble(source)


def loop_program(iterations: int, pad: int) -> bytes:
    nops = "\n".join(["    nop"] * pad)
    return assemble(f"""
.code
    local_addr 600
    push_imm32 {iterations}
    store64
{nops}
loop:
    local_addr 600
    local_addr 600
    load64
    push_imm8 1
    sub
    store64
    local_addr 600
    load64
    jnz loop
    local_addr 0
    push_imm64 {MARKER}
    store64
    push_imm8 0
    halt
""")


def halt_program() -> bytes:
    return assemble(f"""
.code
    local_addr 0
    push_imm64 {MARKER}
    store64
    push_imm8 0
    halt
""")


def programs() -> dict[str, tuple[bytes, int]]:
    """name -> (plaintext program, calls per sample)."""
    # Prologue is 9 code bytes and the program header 2 bytes, so the loop
    # body (20 bytes) starts at plaintext offset 11 + pad.
    inpage = 0
    false_straddle = 236 - 11      # body [236, 256): jnz fetch window crosses
    straddle = 246 - 11            # body [246, 266): crosses the boundary
    result = {
        "halt": (halt_program(), 2000),
        "loop_1k": (loop_program(1000, inpage), 40),
        "loop_10k": (loop_program(10000, inpage), 4),
        "false_straddle_200": (loop_program(200, false_straddle), 3),
        "straddle_200": (loop_program(200, straddle), 3),
    }
    body = loop_program(1, straddle)
    assert body[11 + straddle:11 + straddle + 1] == bytes([0x1D])
    return result


PAIR = "    push_imm8 1\n    pop\n"          # 3 bytes, 2 instructions


def entry_full_program() -> bytes:
    """HALT first, then padding to a 4096-byte plaintext, so page 0 is a full
    page at every page size: per-call cost = entry/exit + one full page open."""
    head = halt_program()
    return head + bytes([0x01]) * (4096 - len(head))


def straight_program(pairs: int) -> bytes:
    """Straight-line code, ``pairs`` x (push_imm8; pop): every page of it is
    opened exactly once per call."""
    return assemble(".code\n" + PAIR * pairs + f"""
    local_addr 0
    push_imm64 {MARKER}
    store64
    push_imm8 0
    halt
""")


def wide_loop_program(iterations: int, pairs: int) -> bytes:
    """A loop whose body is about ``3 * pairs + 20`` bytes, like a lifted x64
    loop of a few instructions (round 1: 586 B for a 5-instruction loop)."""
    return assemble(f"""
.code
    local_addr 600
    push_imm32 {iterations}
    store64
loop:
""" + PAIR * pairs + f"""
    local_addr 600
    local_addr 600
    load64
    push_imm8 1
    sub
    store64
    local_addr 600
    load64
    jnz loop
    local_addr 0
    push_imm64 {MARKER}
    store64
    push_imm8 0
    halt
""")


SWEEP_STRAIGHT_PAIRS = 1000          # 3,000+ bytes
SWEEP_LOOP_PAIRS = 190               # ~590-byte loop body
SWEEP_LOOP_ITERATIONS = 200


def sweep_programs() -> dict[str, tuple[bytes, int]]:
    """Page-size sweep set (sealed at every --page-sizes value)."""
    return {
        "entry_full": (entry_full_program(), 1000),
        "straight_3k": (straight_program(SWEEP_STRAIGHT_PAIRS), 200),
        "loop_590": (wide_loop_program(SWEEP_LOOP_ITERATIONS, SWEEP_LOOP_PAIRS), 3),
    }


def crypto_vector(out: Path) -> Path:
    path = out / "gcm_vector.bin"
    if path.is_file():
        return path
    plaintext = os.urandom(2 << 20) + bytes(range(256)) * 8192   # 4 MiB, mixed
    nonce = bytes(range(12))
    aad = bytes(range(100))
    sealed = AESGCM(KEY).encrypt(nonce, plaintext, aad)
    ct, tag = sealed[:-16], sealed[-16:]
    path.write_bytes(KEY + nonce + len(aad).to_bytes(4, "little") + aad
                     + len(ct).to_bytes(4, "little") + ct + tag + plaintext)
    return path


def run(exe: Path, args: list[str]) -> dict[str, dict[str, float]]:
    completed = subprocess.run([str(exe), *args], capture_output=True, text=True,
                               check=False, timeout=900)
    if completed.returncode != 0:
        raise bc.BenchError(f"{exe.name} {args[0]} failed ({completed.returncode}): "
                            + completed.stdout[-500:] + completed.stderr[-500:])
    results = {}
    for name, unit, samples in SAMPLE_RE.findall(completed.stdout):
        values = [float(item) for item in samples.split(",")]
        results[name] = {"unit": unit, **bc.summarize(values)}
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--variant", action="append", required=True,
                        help="LABEL=REF with REF a git revision or WORKTREE")
    parser.add_argument("--repeats", type=int, default=15)
    parser.add_argument("--page-sizes", default="256,512,1024,2048",
                        help="page sizes for the sweep programs (entry_full, "
                             "straight_3k, loop_590)")
    parser.add_argument("--out", type=Path, default=bc.DEFAULT_OUT)
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--json", type=Path)
    args = parser.parse_args(argv)
    try:
        bc.require_quiet_host(args.force)
        out = args.out.resolve()
        out.mkdir(parents=True, exist_ok=True)
        vector = crypto_vector(out)
        progs = programs()
        page_sizes = [int(item) for item in args.page_sizes.split(",") if item.strip()]
        prog_dir = out / "vm_programs"
        prog_dir.mkdir(exist_ok=True)
        files = {}
        sealed = [(name, plain, calls, 256) for name, (plain, calls) in progs.items()]
        for page_size in page_sizes:
            sealed += [(f"{name}@{page_size}", plain, calls, page_size)
                       for name, (plain, calls) in sweep_programs().items()]
        for index, (name, plain, calls, page_size) in enumerate(sealed):
            program_id = bytes([index + 1]) * 16
            envelope = bytecode_pages.seal_program(
                plain, KEY, program_id=program_id, page_size=page_size,
                salt=bytes([0x33]) * 16)
            (prog_dir / f"{name}.dvpg").write_bytes(envelope)
            (prog_dir / f"{name}.bin").write_bytes(plain)
            files[name] = (prog_dir / f"{name}.dvpg", prog_dir / f"{name}.bin",
                           program_id, calls,
                           bytecode_pages.parse_envelope(envelope).page_count)
        exes = {}
        for item in args.variant:
            label, _, ref = item.partition("=")
            exes[label] = build_harness(label, extract_sources(ref, out), out)
        report: dict[str, object] = {"variants": {}}
        for label, exe in exes.items():
            print(f"\n== {label} ==")
            results = run(exe, ["crypto", str(vector), str(args.repeats)])
            for name, data in results.items():
                print(f"  {name:<24} {bc.fmt(data, data['unit'])}")
            vm = {}
            for name, (envelope, plain, program_id, calls, pages) in files.items():
                data = run(exe, ["vm", KEY.hex(), str(calls), str(args.repeats),
                                 str(envelope), program_id.hex(), str(plain),
                                 f"{MARKER:x}"])
                vm[name] = data
                print(f"  vm {name:<20} paged {bc.fmt(data['paged_ns_per_call'], 'ns', 0)}"
                      f"\n  {'':<23} plain {bc.fmt(data['plain_ns_per_call'], 'ns', 0)}"
                      f"  pages={pages}")
            med = {name: {mode: vm[name][f"{mode}_ns_per_call"]["median"]
                          for mode in ("paged", "plain")} for name in vm}
            derived = {}
            for mode in ("paged", "plain"):
                per_instr = ((med["loop_10k"][mode] - med["loop_1k"][mode])
                             / (LOOP_BODY_INSTRUCTIONS * 9000))
                base_iter = LOOP_BODY_INSTRUCTIONS * per_instr
                derived[mode] = {
                    "entry_exit_ns": med["halt"][mode],
                    "per_vm_instruction_ns": per_instr,
                    "false_straddle_extra_ns_per_iter":
                        (med["false_straddle_200"][mode] - med["halt"][mode]) / 200
                        - base_iter,
                    "straddle_extra_ns_per_iter":
                        (med["straddle_200"][mode] - med["halt"][mode]) / 200
                        - base_iter,
                }
            for page_size in page_sizes:
                entry = med[f"entry_full@{page_size}"]["paged"]
                derived[f"page{page_size}"] = {
                    "entry_with_full_page_ns": entry,
                    "straight_3k_call_ns": med[f"straight_3k@{page_size}"]["paged"],
                    "loop_590_ns_per_iter":
                        (med[f"loop_590@{page_size}"]["paged"] - med["halt"]["paged"])
                        / SWEEP_LOOP_ITERATIONS,
                    "loop_590_unpaged_ns_per_iter":
                        (med[f"loop_590@{page_size}"]["plain"] - med["halt"]["plain"])
                        / SWEEP_LOOP_ITERATIONS,
                }
            for mode, values in derived.items():
                print(f"  derived[{mode}] " + "  ".join(
                    f"{key}={value:.1f}" for key, value in values.items()))
            report["variants"][label] = {"crypto": results, "vm": vm,
                                         "derived": derived, "exe": str(exe)}
        target = args.json or (out / f"vm-{time.strftime('%Y%m%d-%H%M%S')}.json")
        bc.write_json(target, report)
        print(f"\nJSON: {target}")
    except bc.BenchError as exc:
        print(f"bench_vm: FAILED\n{exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
