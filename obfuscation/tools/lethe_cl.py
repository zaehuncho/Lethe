#!/usr/bin/env python3
"""lethe_cl.py -- run a clang-cl compile through the Lethe obfuscator.

Use it as a compiler launcher, so an existing MSVC-style build needs no rule
changes:

    python obfuscation/tools/lethe_cl.py <path\\to\\clang-cl.exe> <clang-cl args...>

    # CMake (Ninja, CMAKE_C_COMPILER/CMAKE_CXX_COMPILER = LLVM 18 clang-cl):
    -DCMAKE_C_COMPILER_LAUNCHER="python;C:/.../obfuscation/tools/lethe_cl.py"
    -DCMAKE_CXX_COMPILER_LAUNCHER="python;C:/.../obfuscation/tools/lethe_cl.py"

For every compile (``/c``) of a C/C++ source it runs:

    1) clang-cl <args> /c src -Xclang -emit-llvm-bc /Fo<tmp>.bc   (optimize)
    2) lethe-obf <tmp>.bc -o <tmp>.obf.bc                          (obfuscate)
    3) clang-cl <codegen args> /c <tmp>.obf.bc /Fo<obj> -Xclang -disable-llvm-passes

Step 3 keeps the codegen-relevant flags (/O*, /G*, /guard:*, /Z7 /Zi, /M*,
/arch, /Brepro, -m*, -f*, -Xclang pairs ...) and drops what must not see the
bitcode: source-language overrides (/TP /TC /Tp /Tc), dependency output
(/showIncludes, /clang:-MD -MF -MT ...), precompiled headers (/Yc /Yu /Fp),
and the original sources. Listings (/FA /Fa) are produced by step 3 only.
Anything that is not a compile (link, /E, /P, /? ...) is passed through.

Knobs come from the environment and are read by lethe-obf itself:
LETHE_OBF_LEVEL (default 1), LETHE_OBF_SEED (set one per release!),
LETHE_OBF_FLATTEN/_OPAQUE/_MBA/_BCF, LETHE_OBF_STRENC (string encryption,
off by default), LETHE_OBF_STATS. LETHE_OBF_DRIVER
overrides the lethe-obf location.

MSVC option names are case-sensitive (/Fo vs /fo, /c vs /C) and so is this
parser. A compile it cannot classify (response file it cannot read, no
recognisable source) FAILS rather than silently compiling unobfuscated.
"""
from __future__ import annotations

import os
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

_SRC_EXT = (".c", ".cc", ".cpp", ".cxx", ".c++")
_HERE = Path(__file__).resolve().parent
_OBF = _HERE.parent

# flags whose value is the NEXT argument when given without one
_TAKES_VALUE = {"-Xclang", "/clang:", "-o", "/Fo", "-Fo", "/D", "-D", "/I", "-I",
                "/U", "-U", "/FI", "-FI", "-imsvc", "/imsvc", "-include"}


def _find_driver() -> str:
    env = os.environ.get("LETHE_OBF_DRIVER")
    if env:
        return env
    for d in (_OBF / "build", _OBF / "build" / "Release", _OBF.parent / "stub" / "prebuilt"):
        for n in ("lethe-obf.exe", "lethe-obf"):
            if (d / n).is_file():
                return str(d / n)
    sys.exit("lethe_cl: lethe-obf not found; build it (obfuscation/BUILD.md) "
             "or set LETHE_OBF_DRIVER")


def _split_cmdline(text: str) -> "list[str]":
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes
        fn = ctypes.windll.shell32.CommandLineToArgvW
        fn.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_int)]
        fn.restype = ctypes.POINTER(wintypes.LPWSTR)
        n = ctypes.c_int()
        # a dummy program name: argv[0] follows different quoting rules
        arr = fn("x " + text.replace("\r", " ").replace("\n", " "), ctypes.byref(n))
        try:
            return [arr[i] for i in range(1, n.value)]
        finally:
            ctypes.windll.kernel32.LocalFree(arr)
    return shlex.split(text)


def _expand_rsp(args: "list[str]") -> "list[str]":
    out: "list[str]" = []
    for a in args:
        if a.startswith("@"):
            p = Path(a[1:])
            if not p.is_file():
                sys.exit(f"lethe_cl: cannot read response file {p}")
            raw = p.read_bytes()
            text = raw.decode("utf-16") if raw[:2] in (b"\xff\xfe", b"\xfe\xff") \
                else raw.decode("utf-8-sig")
            out.extend(_expand_rsp(_split_cmdline(text)))
        else:
            out.append(a)
    return out


def _is_flag(a: str) -> bool:
    return a.startswith("-") or (a.startswith("/") and not os.path.isfile(a))


def split_args(args: "list[str]"):
    """Classify a clang-cl command line.

    Returns None when it is not a compile, else a dict with:
      sources, obj_out, common (both steps), step1 (optimize step only),
      step3 (codegen step only).
    """
    if "/c" not in args and "-c" not in args:
        return None
    if any(a in ("/E", "-E", "/P", "-P", "/EP", "-EP") for a in args):
        return None
    sources: "list[str]" = []
    obj_out: "str | None" = None
    common: "list[str]" = []
    step1: "list[str]" = []
    step3: "list[str]" = []
    i = 0
    positional_only = False
    while i < len(args):
        a = args[i]
        nxt = args[i + 1] if i + 1 < len(args) else None
        if positional_only:  # after "--" (CMake: "... -c -- src.cpp")
            (sources if a.lower().endswith(_SRC_EXT) else common).append(a)
        elif a == "--":
            positional_only = True
        elif a in ("/c", "-c"):
            pass
        elif a in ("-Xclang", "/clang:") and nxt is not None:
            common += [a, nxt]
            i += 1
        elif a.startswith(("/Fo", "-Fo")):
            obj_out = a[3:].lstrip(":") or None
            if obj_out is None and nxt is not None:
                obj_out = nxt
                i += 1
        elif a == "-o" and nxt is not None:
            obj_out = nxt
            i += 1
        elif a in ("/TP", "/TC", "-TP", "-TC"):
            step1.append(a)
        elif a.startswith(("/Tp", "/Tc", "-Tp", "-Tc")) and len(a) > 3:
            sources.append(a[3:].lstrip(":"))
            step1.append(a[:3].replace("p", "P").replace("c", "C"))
        elif a in ("/showIncludes", "-showIncludes") or \
                a.startswith(("/showIncludes:", "/sourceDependencies", "-sourceDependencies")) or \
                a.startswith(("/clang:-M", "-clang:-M")) or \
                a.startswith(("/Yc", "/Yu", "/Fp", "-Yc", "-Yu", "-Fp", "/Y-")):
            step1.append(a)
        elif a.startswith(("/FA", "/Fa", "-FA", "-Fa")):
            step3.append(a)
        elif not _is_flag(a):
            if a.lower().endswith(_SRC_EXT):
                sources.append(a)
            else:
                common.append(a)
        else:
            common.append(a)
            if a in _TAKES_VALUE and nxt is not None:
                common.append(nxt)
                i += 1
        i += 1
    if not sources:
        sys.exit("lethe_cl: compile with no recognisable C/C++ source; refusing to "
                 "build it unobfuscated: " + " ".join(args))
    return {"sources": sources, "obj_out": obj_out, "common": common,
            "step1": step1, "step3": step3}


def _obj_for(src: str, obj_out: "str | None", many: bool) -> str:
    name = Path(src).stem + ".obj"
    if obj_out is None:
        return name
    if many or obj_out.endswith(("\\", "/")) or os.path.isdir(obj_out):
        return str(Path(obj_out) / name)
    return obj_out


def main(argv: "list[str]") -> int:
    if len(argv) < 2:
        print(__doc__)
        return 2
    cc, args = argv[1], _expand_rsp(argv[2:])
    plan = split_args(args)
    if plan is None:
        return subprocess.call([cc, *args])
    driver = _find_driver()
    srcs = plan["sources"]
    with tempfile.TemporaryDirectory(prefix="lethe_cl_") as tmp:
        for n, src in enumerate(srcs):
            obj = _obj_for(src, plan["obj_out"], len(srcs) > 1)
            bc = os.path.join(tmp, f"{n}_{Path(src).stem}.bc")
            obc = os.path.join(tmp, f"{n}_{Path(src).stem}.obf.bc")
            rc = subprocess.call([cc, *plan["common"], *plan["step1"], "/c",
                                  "-Xclang", "-emit-llvm-bc", f"/Fo{bc}", "--", src])
            if rc:
                return rc
            rc = subprocess.call([driver, bc, "-o", obc])
            if rc:
                print(f"lethe_cl: lethe-obf failed on {src} (exit {rc})", file=sys.stderr)
                return rc
            rc = subprocess.call([cc, *plan["common"], *plan["step3"], "/c", f"/Fo{obj}",
                                  "-Xclang", "-disable-llvm-passes", "--", obc])
            if rc:
                return rc
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
