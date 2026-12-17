"""Toolchain discovery and the compile pipeline for the Lethe LLVM obfuscator.

Shared by ``test_oracle.py`` and ``obfuscation/tools/measure_obf.py``.

The supported flow (works with the prebuilt LLVM 18 Windows release):

    clang-cl /O2 /c src -Xclang -emit-llvm-bc /Fo<in.bc>       # optimize
    lethe-obf <in.bc> -o <out.bc> -lethe-obf-level=N ...         # obfuscate
    clang-cl /O2 /c <out.bc> /Fo<out.obj> -Xclang -disable-llvm-passes
    clang-cl <out.obj> /Fe<out.exe>                              # link

The third step must not re-run the IR optimizer (``-disable-llvm-passes``);
codegen still runs at -O2.

Discovery (first hit wins):
  driver    : $LETHE_OBF_DRIVER, obfuscation/build[/Release]/lethe-obf[.exe],
              stub/prebuilt/lethe-obf[.exe]
  LLVM bin  : $LETHE_LLVM_BIN, the ``llvm_bin`` recorded by CMake next to the
              driver (lethe-obf-toolchain.json), then clang-cl/clang on PATH
  plugin    : $LETHE_OBF_PLUGIN, obfuscation/build[/Release|/Debug],
              stub/prebuilt (only used where plugins work; see BUILD.md)
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent
OBF_DIR = HERE.parent
REPO_ROOT = OBF_DIR.parent
CORPUS_DIR = HERE / "corpus"

IS_WINDOWS = os.name == "nt"
EXE = ".exe" if IS_WINDOWS else ""

COMPILE_TIMEOUT_S = 300
RUN_TIMEOUT_S = 60

_DRIVER_NAMES = ("lethe-obf.exe", "lethe-obf") if IS_WINDOWS else ("lethe-obf",)
_PLUGIN_NAMES = ("LetheObfuscation.dll", "LetheObfuscation.so", "LetheObfuscation.dylib")


def _build_dirs() -> "tuple[Path, ...]":
    return (
        OBF_DIR / "build",
        OBF_DIR / "build" / "Release",
        REPO_ROOT / "stub" / "prebuilt",
    )


def find_driver() -> "Path | None":
    env = os.environ.get("LETHE_OBF_DRIVER")
    if env:
        p = Path(env)
        return p if p.is_file() else None
    for base in _build_dirs():
        for name in _DRIVER_NAMES:
            p = base / name
            if p.is_file():
                return p
    return None


def find_plugin() -> "Path | None":
    env = os.environ.get("LETHE_OBF_PLUGIN")
    if env:
        p = Path(env)
        return p if p.is_file() else None
    for base in (*_build_dirs(), OBF_DIR / "build" / "Debug"):
        for name in _PLUGIN_NAMES:
            p = base / name
            if p.is_file():
                return p
    return None


def _recorded_llvm_bin(driver: "Path | None") -> "Path | None":
    if driver is None:
        return None
    for d in (driver.parent, driver.parent.parent):
        rec = d / "lethe-obf-toolchain.json"
        if rec.is_file():
            try:
                data = json.loads(rec.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                return None
            b = Path(data.get("llvm_bin", ""))
            return b if b.is_dir() else None
    return None


def find_llvm_bin(driver: "Path | None") -> "Path | None":
    env = os.environ.get("LETHE_LLVM_BIN")
    if env:
        p = Path(env)
        return p if p.is_dir() else None
    rec = _recorded_llvm_bin(driver)
    if rec is not None:
        return rec
    for name in (("clang-cl", "clang") if IS_WINDOWS else ("clang",)):
        w = shutil.which(name)
        if w:
            return Path(w).resolve().parent
    return None


def _run(cmd: "list[str]", *, env: "dict[str, str] | None" = None,
         timeout: int = COMPILE_TIMEOUT_S) -> subprocess.CompletedProcess:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                          env=env, errors="replace")
    if proc.returncode != 0:
        raise RuntimeError(
            f"command failed ({proc.returncode}): {' '.join(map(str, cmd))}\n"
            f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
    return proc


@dataclass
class Toolchain:
    llvm_bin: Path
    driver: Path

    # -- tools -------------------------------------------------------------
    def tool(self, name: str) -> str:
        return str(self.llvm_bin / (name + EXE))

    @property
    def cc(self) -> str:
        return self.tool("clang-cl" if IS_WINDOWS else "clang")

    @staticmethod
    def is_cxx(src: Path) -> bool:
        return src.suffix in (".cpp", ".cc", ".cxx")

    def _lang_flags(self, src: Path) -> "list[str]":
        if IS_WINDOWS:
            flags = ["/nologo", "/O2", "/Brepro"]
            if self.is_cxx(src):
                # MSVC STL 14.4x static_asserts Clang >= 19 (STL1000); clang-cl
                # 18 works with the STL's documented opt-out.
                flags += ["/EHsc", "/std:c++17",
                          "-D_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH"]
            return flags
        flags = ["-O2"]
        if self.is_cxx(src):
            flags += ["-x", "c++", "-std=c++17"]
        return flags

    def _out(self, flag_win: str, path: Path) -> "list[str]":
        return [flag_win + str(path)] if IS_WINDOWS else ["-o", str(path)]

    # -- pipeline steps ------------------------------------------------------
    def build_baseline(self, src: Path, exe: Path,
                       extra: "list[str] | None" = None) -> None:
        """Plain -O2 build, no obfuscation: the ground truth."""
        cmd = [self.cc, *self._lang_flags(src), *(extra or []), str(src),
               *self._out("/Fe", exe)]
        if not IS_WINDOWS:
            cmd += ["-pthread"] + (["-lstdc++"] if self.is_cxx(src) else [])
        _run(cmd)

    def emit_bc(self, src: Path, bc: Path,
                extra: "list[str] | None" = None) -> None:
        """Fully optimized (-O2) pre-codegen bitcode."""
        if IS_WINDOWS:
            cmd = [self.cc, *self._lang_flags(src), *(extra or []), "/c", str(src),
                   "-Xclang", "-emit-llvm-bc", f"/Fo{bc}"]
        else:
            cmd = [self.cc, *self._lang_flags(src), *(extra or []), "-c",
                   "-emit-llvm", str(src), "-o", str(bc)]
        _run(cmd)

    def obfuscate(self, bc_in: Path, bc_out: Path, *, level: int,
                  seed: str, toggles: "dict[str, bool] | None" = None,
                  stats: bool = False, text: bool = False) -> str:
        """Run lethe-obf; returns its stderr (the -lethe-stats report)."""
        cmd = [str(self.driver), str(bc_in), "-o", str(bc_out),
               f"-lethe-obf-level={level}", f"-lethe-seed={seed}"]
        for name, on in (toggles or {}).items():
            cmd.append(f"-lethe-{name}={'true' if on else 'false'}")
        if stats:
            cmd.append("-lethe-stats")
        if text:
            cmd.append("-S")
        # Isolate from any LETHE_OBF_* the caller's shell exported.
        env = {k: v for k, v in os.environ.items() if not k.startswith("LETHE_OBF_")}
        return _run(cmd, env=env).stderr

    def codegen(self, bc: Path, obj: Path, src_for_flags: Path,
                asm: "Path | None" = None, extra: "list[str] | None" = None,
                reoptimize: bool = False) -> None:
        """Bitcode -> object at -O2 WITHOUT re-running the IR optimizer.

        ``reoptimize=True`` deliberately drops -disable-llvm-passes (the
        mistake this flow exists to avoid) so tests/measurements can show
        what a second O2 pipeline does to the transforms.
        """
        keep = [] if reoptimize else ["-Xclang", "-disable-llvm-passes"]
        if IS_WINDOWS:
            cmd = [self.cc, *self._lang_flags(src_for_flags), *(extra or []), "/c",
                   str(bc), f"/Fo{obj}", *keep]
            if asm is not None:
                cmd += ["/FA", f"/Fa{asm}"]
        else:
            cmd = [self.cc, "-O2", *(extra or []), "-c", str(bc), "-o", str(obj), *keep]
        _run(cmd)
        if asm is not None and not IS_WINDOWS:
            _run([self.cc, "-O2", *(extra or []), "-S", str(bc), "-o", str(asm), *keep])

    def link(self, obj: Path, exe: Path, src_for_flags: Path,
             extra: "list[str] | None" = None) -> None:
        if IS_WINDOWS:
            cmd = [self.cc, "/nologo", *(extra or []), str(obj), f"/Fe{exe}"]
        else:
            cmd = [self.cc, str(obj), "-o", str(exe), "-pthread"]
            if self.is_cxx(src_for_flags):
                cmd.append("-lstdc++")
        _run(cmd)

    def disassemble_ir(self, bc: Path) -> str:
        return _run([self.tool("llvm-dis"), str(bc), "-o", "-"]).stdout

    def text_size(self, obj: Path) -> int:
        """Total size of executable-code sections in an object file."""
        out = _run([self.tool("llvm-objdump"), "-h", str(obj)]).stdout
        total = 0
        for line in out.splitlines():
            parts = line.split()
            # Idx Name Size VMA Type
            if len(parts) >= 5 and parts[0].isdigit() and "TEXT" in parts[4:]:
                total += int(parts[2], 16)
        return total


def run_exe(exe: Path) -> "tuple[int, str]":
    proc = subprocess.run([str(exe)], capture_output=True, text=True,
                          timeout=RUN_TIMEOUT_S, errors="replace")
    return proc.returncode, proc.stdout


_STATS_RE = re.compile(
    r"^\[lethe-obf\] fn=(?P<fn>\S+) (?:skipped=(?P<skip>\S+)|"
    r"blocks=(?P<b0>\d+)->(?P<b1>\d+) insts=(?P<i0>\d+)->(?P<i1>\d+) "
    r"mba=(?P<mba>\d+) opaque=(?P<opaque>\d+) bcf=(?P<bcf>\d+) "
    r"flatten=(?P<flat>\S+))\s*$")


def parse_stats(stderr: str) -> "list[dict]":
    """Parse the per-function lines lethe-obf prints with -lethe-stats."""
    rows = []
    for line in stderr.splitlines():
        m = _STATS_RE.match(line.strip())
        if not m:
            continue
        d = m.groupdict()
        for k in ("b0", "b1", "i0", "i1", "mba", "opaque", "bcf"):
            if d[k] is not None:
                d[k] = int(d[k])
        rows.append(d)
    return rows


_SWITCH_CASE_RE = re.compile(r"^\s*i32 (-?\d+), label %")


def dispatcher_case_constants(ir_text: str) -> "list[int]":
    """Case constants of every flattening dispatcher (``switch i32 %lethe.s``)
    in textual IR, as unsigned 32-bit values."""
    out: "list[int]" = []
    inside = False
    for line in ir_text.splitlines():
        if "switch i32 %lethe.s" in line:
            inside = True
            continue
        if inside:
            if line.strip().startswith("]"):
                inside = False
                continue
            m = _SWITCH_CASE_RE.match(line)
            if m:
                out.append(int(m.group(1)) & 0xFFFFFFFF)
    return out


_ASM_INT_RE = re.compile(r"(?<![\w.$])(-?(?:0x[0-9a-fA-F]+|\d+))(?![\w.$])")


def asm_immediates(asm_text: str) -> "set[int]":
    """Every integer literal in instruction operands, as unsigned 32-bit."""
    vals: "set[int]" = set()
    for line in asm_text.splitlines():
        s = line.split("#", 1)[0]
        if not s.startswith("\t") or s.lstrip().startswith("."):
            continue
        for tok in _ASM_INT_RE.findall(s):
            base = 16 if tok.lower().lstrip("-").startswith("0x") else 10
            vals.add(int(tok, base) & 0xFFFFFFFF)
    return vals


def count_mnemonics(asm_text: str, names: "tuple[str, ...]") -> int:
    n = 0
    for line in asm_text.splitlines():
        parts = line.split()
        if line.startswith("\t") and parts and parts[0] in names:
            n += 1
    return n


def count_instructions(asm_text: str) -> int:
    n = 0
    for line in asm_text.splitlines():
        s = line.split("#", 1)[0]
        if s.startswith("\t") and s.strip() and not s.lstrip().startswith("."):
            n += 1
    return n


def discover() -> "tuple[Toolchain | None, str]":
    """Return (toolchain, reason). toolchain is None when unavailable."""
    driver = find_driver()
    llvm_bin = find_llvm_bin(driver)
    missing = []
    if driver is None:
        missing.append("lethe-obf driver not found (build it: obfuscation/BUILD.md, "
                       "or set LETHE_OBF_DRIVER)")
    if llvm_bin is None or not Path(
            llvm_bin / (("clang-cl" if IS_WINDOWS else "clang") + EXE)).is_file():
        missing.append("matching clang-cl/clang not found (set LETHE_LLVM_BIN)")
    if missing:
        return None, "; ".join(missing)
    return Toolchain(llvm_bin=llvm_bin, driver=driver), "ok"


def corpus() -> "list[Path]":
    return sorted(p for p in CORPUS_DIR.iterdir()
                  if p.suffix in (".c", ".cpp", ".cc", ".cxx"))
