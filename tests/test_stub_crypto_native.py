"""Known-answer tests for the stub's native AES-256-GCM / SHA-256 / HKDF.

stub/src/crypto.c selects an AES-NI + PCLMULQDQ engine or a portable T-table +
4-bit-GHASH engine at run time.  Both are built here (the portable one by
defining LETHE_CRYPTO_FORCE_PORTABLE) and must reproduce Python's
``cryptography`` / ``hashlib`` answers for every length class, and must reject
tampered tags, ciphertext, and AAD without writing any plaintext.
"""
from __future__ import annotations

import hashlib
import os
import random
import re
import shutil
import struct
import subprocess
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "stub" / "src"
CT_LENGTHS = (0, 1, 15, 16, 17, 31, 32, 33, 47, 48, 49, 63, 64, 65, 79, 80,
              100, 127, 128, 129, 255, 256, 257, 1000, 4095, 4096, 4097,
              65536 + 5, (1 << 20) + 3)
AAD_LENGTHS = (0, 1, 4, 15, 16, 17, 64, 65, 100, 144)


def _xtime(value: int) -> int:
    return ((value << 1) ^ (0x1B if value & 0x80 else 0)) & 0xFF


def _c_array(source: str, name: str) -> list[int]:
    body = source[source.index(name):]
    body = body[body.index("{") + 1:body.index("};")]
    return [int(token, 16) for token in re.findall(r"0x[0-9a-fA-F]+", body)]


def test_aes_t_table_is_derived_from_the_sbox() -> None:
    source = (SRC / "crypto.c").read_text(encoding="utf-8")
    sbox = _c_array(source, "AES_SBOX[256] = {")
    table = _c_array(source, "AES_TE0[256] = {")
    assert len(sbox) == 256 and len(set(sbox)) == 256
    assert table == [
        (_xtime(s) << 24) | (s << 16) | (s << 8) | (_xtime(s) ^ s) for s in sbox
    ]


def test_gcm_engines_authenticate_before_writing_plaintext() -> None:
    source = (SRC / "crypto.c").read_text(encoding="utf-8")
    for engine in ("gcm_decrypt_portable(", "gcm_decrypt_hw("):
        body = source[source.index(f"static int {engine}"):]
        body = body[:body.index("\n}\n")]
        verify = body.index("if (diff == 0)")
        assert "out_pt[" not in body[:verify]
        assert "out_pt +" not in body[:verify]
    dispatch = source[source.index("int crypto_aes256gcm_decrypt("):]
    assert "crypto_hw_available()" in dispatch
    assert "LETHE_CRYPTO_FORCE_PORTABLE" in source


def _vectors() -> bytes:
    rng = random.Random(0x5EED_C0DE)
    out = bytearray()
    for ct_len in CT_LENGTHS:
        for aad_len in (AAD_LENGTHS if ct_len < 4096 else (0, 100)):
            key = rng.randbytes(32)
            nonce = rng.randbytes(12)
            aad = rng.randbytes(aad_len)
            plaintext = rng.randbytes(ct_len)
            sealed = AESGCM(key).encrypt(nonce, plaintext, aad)
            ct, tag = sealed[:-16], sealed[-16:]

            def record(ct_bytes: bytes, tag_bytes: bytes, aad_bytes: bytes,
                       ok: bool) -> None:
                out.extend(b"G" + key + nonce)
                out.extend(struct.pack("<I", len(aad_bytes)) + aad_bytes)
                out.extend(struct.pack("<I", len(ct_bytes)) + ct_bytes)
                out.extend(tag_bytes + bytes([1 if ok else 0]))
                if ok:
                    out.extend(plaintext)

            record(ct, tag, aad, True)
            bad_tag = bytearray(tag)
            bad_tag[rng.randrange(16)] ^= 1 << rng.randrange(8)
            record(ct, bytes(bad_tag), aad, False)
            if ct_len:
                bad_ct = bytearray(ct)
                bad_ct[rng.randrange(ct_len)] ^= 0x80
                record(bytes(bad_ct), tag, aad, False)
            if aad_len:
                bad_aad = bytearray(aad)
                bad_aad[rng.randrange(aad_len)] ^= 0x01
                record(ct, tag, bytes(bad_aad), False)
    for length in list(range(0, 130)) + [1000, 4096, (1 << 20) + 7]:
        data = rng.randbytes(length)
        out.extend(b"S" + struct.pack("<I", length) + data
                   + hashlib.sha256(data).digest())
    for ikm_len, salt_len, info_len, out_len in (
        (32, 16, 0, 32), (32, 16, 18, 32), (32, 16, 42, 44), (32, 16, 22, 44),
        (32, 0, 5, 33), (80, 70, 100, 200), (1, 1, 1, 1), (32, 16, 256, 255 * 32),
    ):
        ikm, salt, info = (rng.randbytes(ikm_len), rng.randbytes(salt_len),
                           rng.randbytes(info_len))
        derived = HKDF(algorithm=hashes.SHA256(), length=out_len,
                       salt=salt or None, info=info).derive(ikm)
        out.extend(b"K")
        for item in (ikm, salt, info, derived):
            out.extend(struct.pack("<I", len(item)) + item)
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
def test_native_gcm_sha256_hkdf_match_reference_on_both_engines(tmp_path: Path) -> None:
    if not shutil.which("cmake") or not _visual_studio_available():
        pytest.skip("CMake plus the Visual Studio x64 toolchain are required")
    vectors = tmp_path / "crypto.kat"
    vectors.write_bytes(_vectors())
    harness = (ROOT / "stub/tests/crypto_kat_test.c").as_posix()
    crypto = (SRC / "crypto.c").as_posix()
    (tmp_path / "CMakeLists.txt").write_text(f"""
cmake_minimum_required(VERSION 3.20)
project(lethe_crypto_kat C)
set(CMAKE_C_STANDARD 11)
foreach(engine auto portable)
    add_executable(crypto_kat_${{engine}} "{harness}" "{crypto}")
    target_include_directories(crypto_kat_${{engine}} PRIVATE "{SRC.as_posix()}")
    target_compile_definitions(crypto_kat_${{engine}} PRIVATE
        WIN32_LEAN_AND_MEAN NOMINMAX LETHE_CRYPTO_TEST_HOOKS)
    target_link_libraries(crypto_kat_${{engine}} PRIVATE bcrypt)
    set_source_files_properties("{crypto}" PROPERTIES
        COMPILE_OPTIONS "/W4;/WX;/GS-;/Oi;/O2")
endforeach()
target_compile_definitions(crypto_kat_portable PRIVATE LETHE_CRYPTO_FORCE_PORTABLE)
""", encoding="utf-8")
    build = tmp_path / "build"
    for command in (
        ["cmake", "-S", str(tmp_path), "-B", str(build), "-G",
         "Visual Studio 17 2022", "-A", "x64"],
        ["cmake", "--build", str(build), "--config", "Release"],
    ):
        completed = subprocess.run(command, capture_output=True, text=True,
                                   check=False)
        assert completed.returncode == 0, completed.stdout + completed.stderr
    engines = {}
    for engine in ("auto", "portable"):
        result = subprocess.run(
            [str(build / "Release" / f"crypto_kat_{engine}.exe"), str(vectors)],
            capture_output=True, text=True, check=False, timeout=300)
        assert result.returncode == 0, result.stdout + result.stderr
        print(f"{engine}: {result.stdout.strip()}")
        match = re.search(r"crypto KAT: PASS engine=(\w+) sha_engine=(\w+) gcm=(\d+) "
                          r"gcm_reject=(\d+) sha256=(\d+) hkdf=(\d+)", result.stdout)
        assert match, result.stdout
        engines[engine] = (match.group(1), match.group(2))
        assert int(match.group(3)) > 200 and int(match.group(4)) > 500
        assert int(match.group(5)) > 100 and int(match.group(6)) == 8
    assert engines["portable"] == ("portable", "portable")
    assert engines["auto"][0] in ("hardware", "portable")
    assert engines["auto"][1] in ("hardware", "portable")
