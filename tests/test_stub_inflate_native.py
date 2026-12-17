"""The loader's section inflate (stub/src/lethe_inflate.c over vendored
libdeflate 1.26) against miniz, the inflate it replaced, and Python's zlib.

- The vendored files are pinned to the upstream release bytes.
- The loader calls the exact-size inflate and treats any nonzero result as a
  failed section.
- A native differential harness (stub/tests/inflate_diff_test.c, also run by
  CTest) must reproduce every valid stream exactly. On adversarial streams it
  must agree with miniz, with one documented exception: libdeflate decodes the
  reserved symbols (lit/len 286-287, distance 30-31) instead of rejecting
  them. Such a stream is accepted only when its exact-size, Adler-32-checked
  output equals the original plaintext. The loader inflates only
  GCM-authenticated packer output, which never contains reserved symbols.
"""
from __future__ import annotations

import hashlib
import os
import random
import re
import shutil
import struct
import subprocess
import zlib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "stub" / "src"
VENDORED = SRC / "libdeflate"
UPSTREAM_TARBALL_SHA256 = "125856d4656e0feab660f94842f835923410c9281fedbcee64598c918da42b5a"

# SHA-256 of each file as shipped in libdeflate-1.26.tar.gz (LF line endings).
VENDORED_SHA256 = {
    "COPYING": "4ad69099cb4374836fd27583d9991e2838cd86b6e4666ab26b2d32582c91e73a",
    "common_defs.h": "fe0dfdb4dadf413fcac6d011f678e644127f2361fbf46181bafb4f6c4265814c",
    "libdeflate.h": "1bb50a3ff8c6980c1031c0e9bb324cf99df51379fdca77a358644cca841765cc",
    "lib/adler32.c": "63099826db3ddf84c15bfba30940f9689917185df8c30ff27a2bc2b7cb6a19f2",
    "lib/cpu_features_common.h": "f4eb0800558e9116dd14446ccfb9b1896f970aec6de42c18366a29bde73fd0da",
    "lib/decompress_template.h": "ade3034c1d5c840cb31bd9738a015be804862a8dfce03c14ac2f5b3a826792b8",
    "lib/deflate_constants.h": "72ea6e5f0abe53e781203e3f383603a765a768b860a09b3356be36bfd87c8af3",
    "lib/deflate_decompress.c": "f4299b3a688b5768c3a8790339e47e02a6e6247d3675b0fafe412a1fc9bd995f",
    "lib/lib_common.h": "e7aa1f2750434e1019ffabda577dab0fdf5b95f010f6f20aa7e21323b3bcceea",
    "lib/x86/adler32_impl.h": "952c36cd1518d2c0d52d2c1b7ed26c7c32621095f0aaf848bfa0ef42b8299b5c",
    "lib/x86/adler32_template.h": "8e5d14f8e596bd54bea188b6ff5c96649329beeebd9acdd59307a5202206d11e",
    "lib/x86/cpu_features.c": "9ed976e4c66478e8b6a8856424816147a971f75894c66f03274ab8119074dde0",
    "lib/x86/cpu_features.h": "1fa71a4fdf117120a08f3f46990b2cee5d3cbef0610d77fb40d19a0e5387807b",
    "lib/x86/decompress_impl.h": "81ab9fd7d4723fdc7ae81dca82f817bcecb7baf5bdfffde0ccfbba70569ac2f1",
    "lib/zlib_constants.h": "562e16b83ac33ac6d351cdfdf1962750576080d65c22ab66cad0aaa33695bebb",
    "lib/zlib_decompress.c": "704a57fb91c36c1c88b04a3482694de08c794ca0cb3904ac247a206802aa6ee0",
}
LIBDEFLATE_SOURCES = ("lib/deflate_decompress.c", "lib/zlib_decompress.c",
                      "lib/adler32.c", "lib/x86/cpu_features.c")


def _lf_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def test_vendored_libdeflate_is_the_pinned_upstream_release() -> None:
    present = {p.relative_to(VENDORED).as_posix() for p in VENDORED.rglob("*")
               if p.is_file() and p.name != "VENDORED.md"}
    assert present == set(VENDORED_SHA256)
    for name, digest in VENDORED_SHA256.items():
        assert _lf_sha256(VENDORED / name) == digest, f"{name} differs from libdeflate 1.26"
    notes = (VENDORED / "VENDORED.md").read_text(encoding="utf-8")
    assert "v1.26" in notes and UPSTREAM_TARBALL_SHA256 in notes
    assert "libdeflate" in (ROOT / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")


def test_stub_build_compiles_exactly_the_decompressor() -> None:
    cmake = (ROOT / "stub" / "CMakeLists.txt").read_text(encoding="utf-8")
    for source in LIBDEFLATE_SOURCES:
        assert f"src/libdeflate/{source}" in cmake
    assert "src/libdeflate/lib/utils.c" not in cmake       # hooks come from lethe_inflate.c
    assert "deflate_compress" not in cmake
    assert "LIBDEFLATE_DLL" not in cmake                    # never export libdeflate symbols


def test_loader_inflates_sections_with_exact_size_and_fails_closed() -> None:
    loader = (SRC / "pe_loader.c").read_text(encoding="utf-8")
    body = loader[loader.index("static int decrypt_section("):]
    body = body[:body.index("\n}\n")]
    assert "rc = lethe_zlib_inflate(base + sd->rva, sd->uncompressed_size," in body
    assert "mz_uncompress" not in body
    # Inflate runs only after GCM authentication succeeded; any nonzero result
    # (bad stream, Adler-32 mismatch, short or long output) fails the section.
    assert body.index("crypto_aes256gcm_decrypt(") < body.index("lethe_zlib_inflate(")
    assert "if (rc != 0) {" in body[body.index("lethe_zlib_inflate("):]
    shim = (SRC / "lethe_inflate.c").read_text(encoding="utf-8")
    assert "dst, dst_size, NULL)" in shim                   # exact-size mode
    assert "SecureZeroMemory(block, size)" in shim         # wipe decompressor state


def _record(kind: bytes, out_size: int, stream: bytes, plain: bytes = b"") -> bytes:
    return kind + struct.pack("<II", out_size, len(stream)) + stream + plain


def _mutant(out_size: int, stream: bytes, origin: int) -> bytes:
    return _record(b"X", out_size, stream, struct.pack("<I", origin))


def _inflate_vectors() -> bytes:
    """Valid streams of every block type and size class, then adversarial
    variants: bit flips, byte overwrites, truncation, wrong expected size,
    header defects and trailing data."""
    rng = random.Random(0x1E7E)
    text = b"".join(b"section %d: mov rax, [rip+%x]\n" % (i, rng.getrandbits(24))
                    for i in range(6000))
    code = bytes(rng.getrandbits(8) if rng.random() < 0.3 else (i * 7) & 0xFF
                 for i in range(150_000))
    exe = (ROOT / "stub" / "prebuilt" / "lethe_stub_x64.dll").read_bytes()
    plains = [b"", b"\x00", b"A" * 1, b"\x00" * 70_000, bytes(range(256)) * 40,
              rng.randbytes(5000), rng.randbytes(65_537), text, code, exe]
    out = bytearray()
    streams: list[tuple[int, bytes, bytes]] = []
    for plain in plains:
        for level in (0, 1, 6, 9):
            stream = zlib.compress(plain, level)
            streams.append((len(streams), plain, stream))
            out += _record(b"V", len(plain), stream, plain)
    # Raw stored / fixed-Huffman / dynamic streams through compressobj strategies.
    for strategy in (zlib.Z_FIXED, zlib.Z_HUFFMAN_ONLY, zlib.Z_RLE):
        for plain in (text[:20_000], code[:20_000]):
            c = zlib.compressobj(6, zlib.DEFLATED, 15, 8, strategy)
            stream = c.compress(plain) + c.flush()
            streams.append((len(streams), plain, stream))
            out += _record(b"V", len(plain), stream, plain)

    mutable = [s for s in streams if 0 < len(s[2]) < 200_000]
    for _ in range(1500):
        origin, plain, stream = rng.choice(mutable)
        data = bytearray(stream)
        choice = rng.random()
        if choice < 0.45:
            bit = rng.randrange(len(data) * 8)
            data[bit // 8] ^= 1 << (bit % 8)
        elif choice < 0.75:
            for _ in range(rng.randint(1, 8)):
                data[rng.randrange(len(data))] = rng.getrandbits(8)
        else:
            del data[rng.randrange(len(data)):]
        out += _mutant(len(plain), bytes(data), origin)
    for origin, plain, stream in streams[::3]:
        for delta in (-1, 1):
            if len(plain) + delta >= 0:
                out += _mutant(len(plain) + delta, stream, origin)
        out += _mutant(len(plain), stream + b"\x00\x01\x02", origin)  # trailing data
    origin, plain, stream = streams[20]
    body = stream[2:]
    for header in (b"\x78\xbb", b"\x79\x9c", b"\x89\x9c", b"\x78\x9d", b"\x08\x1d"):
        out += _mutant(len(plain), header + body, origin)            # FDICT/CM/CINFO/FCHECK
    out += _mutant(0, b"", 0)
    out += _mutant(0, b"\x78", 0)
    return bytes(out)


def _visual_studio_available() -> bool:
    if shutil.which("cl.exe"):
        return True
    vswhere = Path(os.environ.get("ProgramFiles(x86)", "")) / (
        "Microsoft Visual Studio/Installer/vswhere.exe")
    if not vswhere.is_file():
        return False
    result = subprocess.run(
        [str(vswhere), "-latest", "-products", "*", "-requires",
         "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
         "-property", "installationPath"],
        capture_output=True, text=True, check=False)
    return result.returncode == 0 and bool(result.stdout.strip())


@pytest.mark.skipif(os.name != "nt", reason="the production stub is Windows-only")
def test_native_inflate_matches_miniz_and_zlib(tmp_path: Path) -> None:
    if not shutil.which("cmake") or not _visual_studio_available():
        pytest.skip("CMake plus the Visual Studio x64 toolchain are required")
    vectors = tmp_path / "inflate.vec"
    vectors.write_bytes(_inflate_vectors())
    sources = " ".join(f'"{(VENDORED / s).as_posix()}"' for s in LIBDEFLATE_SOURCES)
    shim = (SRC / "lethe_inflate.c").as_posix()
    miniz = (SRC / "miniz.c").as_posix()
    harness = (ROOT / "stub/tests/inflate_diff_test.c").as_posix()
    (tmp_path / "CMakeLists.txt").write_text(f"""
cmake_minimum_required(VERSION 3.20)
project(lethe_inflate_diff C)
set(CMAKE_C_STANDARD 11)
add_executable(inflate_diff "{harness}" "{shim}" "{miniz}" {sources})
target_include_directories(inflate_diff PRIVATE "{SRC.as_posix()}")
target_compile_definitions(inflate_diff PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX
    _CRT_SECURE_NO_WARNINGS MINIZ_NO_STDIO MINIZ_NO_TIME MINIZ_NO_DEFLATE_APIS
    MINIZ_NO_ARCHIVE_APIS MINIZ_NO_ZLIB_COMPATIBLE_NAMES)
set_source_files_properties("{shim}" PROPERTIES COMPILE_OPTIONS "/W4;/WX;/GS-;/Oi;/O2")
set_source_files_properties({sources} PROPERTIES COMPILE_OPTIONS "/W3;/WX-;/GS-;/Oi;/O2")
""", encoding="utf-8")
    build = tmp_path / "build"
    for command in (
        ["cmake", "-S", str(tmp_path), "-B", str(build), "-G",
         "Visual Studio 17 2022", "-A", "x64"],
        ["cmake", "--build", str(build), "--config", "Release"],
    ):
        completed = subprocess.run(command, capture_output=True, text=True, check=False)
        assert completed.returncode == 0, completed.stdout + completed.stderr
    result = subprocess.run([str(build / "Release" / "inflate_diff.exe"), str(vectors)],
                            capture_output=True, text=True, check=False, timeout=300)
    print(result.stdout.strip())
    assert result.returncode == 0, result.stdout + result.stderr
    match = re.search(r"inflate differential: PASS valid=(\d+) adversarial=(\d+) "
                      r"both_accept=(\d+) both_reject=(\d+) lenient=(\d+)", result.stdout)
    assert match, result.stdout
    assert int(match.group(1)) == 46 and int(match.group(2)) > 1500
    assert int(match.group(4)) > 1000
    assert int(match.group(5)) < int(match.group(2)) // 20
