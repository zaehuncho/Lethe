from __future__ import annotations

import hashlib
import os
import shutil
import struct
import subprocess
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from daedalus import daedalus_asm
from packer import bytecode_pages as pages
from packer.block_chain import block_chain, block_chain_digest
from packer.variance import Variance


MASTER_KEY = bytes(range(32))
PROGRAM_ID = bytes.fromhex("00112233445566778899aabbccddeeff")
SALT = bytes.fromhex("f0e0d0c0b0a090807060504030201000")
CHAIN_SEED = bytes.fromhex("0123456789abcdeffedcba9876543210")
CODE = bytes((index * 41 + 7) & 0xFF for index in range(173))
PROGRAM = b"\x00\x00" + CODE
LEADERS = [0, 31, 77, 129]
PAGED_VM_VALUE = 0x8877665544332211


def _block_vm_program(masks=None) -> tuple[bytes, list[int]]:
    """The multi-block program the native block-VM harness executes.

    Labels mark basic-block leaders; ``assemble_with_labels`` returns the
    [u16 data][code] blob plus the leader list ``seal_program_blocks`` needs.
    Block 0 falls through into the loop block; the loop re-enters its own
    block from within (no refault), a ``call``/``ret`` pair crosses into the
    callee block and back, and a taken ``jnz`` enters the last block, which
    HALTs with status 0.  Local 0 ends as PAGED_VM_VALUE -> guest RAX.

    ``masks`` is the operand wire-mask table the consuming interpreter
    decodes with (daedalus/operand_masks.py): the spine-driven CTest harness
    passes the canonical deterministic masks; the flat pytest harness runs
    shuffle-off and keeps the unmasked default."""
    return daedalus_asm.assemble_with_labels(
        f"""
.code
    local_addr 0
    push_imm8 0
    store64
    push_imm8 2
loop_head:
    push_imm8 1
    sub
    dup
    jnz loop_head
    pop
    call add_result
    push_imm8 1
    jnz finish
    push_imm8 0xEE
    halt
add_result:
    local_addr 0
    push_imm64 {PAGED_VM_VALUE:#x}
    store64
    ret
finish:
    push_imm8 0
    halt
""",
        masks=masks,
    )


def _envelope() -> bytes:
    return pages.seal_program_blocks(
        PROGRAM,
        MASTER_KEY,
        PROGRAM_ID,
        LEADERS,
        salt=SALT,
        chain_seed=CHAIN_SEED,
    )


def _changed(blob: bytes, offset: int, value: int | None = None) -> bytes:
    result = bytearray(blob)
    result[offset] = result[offset] ^ 1 if value is None else value
    return bytes(result)


def _spans() -> list[tuple[int, bytes]]:
    return [
        (
            start,
            CODE[start:LEADERS[index + 1] if index + 1 < len(LEADERS) else len(CODE)],
        )
        for index, start in enumerate(LEADERS)
    ]


def _ciphertext_blocks(view: pages.BlockEnvelopeView) -> list[bytes]:
    return [
        view.blob[record.ct_offset:record.ct_offset + record.plain_size]
        for record in view.records
    ]


def test_v1_block_envelope_known_answer_and_layout_are_stable() -> None:
    envelope = _envelope()
    assert len(envelope) == 445
    assert hashlib.sha256(envelope).hexdigest() == (
        "1f6b6897dd72c803f0ddbac1b3b9fbdfe017ed5d507c1c5e8c9d4108e5fe79cc"
    )
    assert envelope[:4] == b"DVSB"
    assert struct.unpack_from("<HH", envelope, 4) == (1, 160)
    assert struct.unpack_from("<IIII", envelope, 8) == (0, 4, len(CODE), 52)
    assert envelope[24:40] == PROGRAM_ID
    assert envelope[40:56] == SALT
    assert envelope[56:72] == CHAIN_SEED
    assert struct.unpack_from("<IIII", envelope, 72) == (160, 112, 272, 173)
    assert envelope[136:160] == bytes(24)

    view = pages.parse_block_envelope(envelope)
    assert view.block_count == 4
    assert view.plaintext_size == len(CODE)
    assert view.max_block_size == 52
    assert view.table_offset == 160
    assert view.table_size == 112
    assert view.data_offset == 272
    assert view.data_size == len(CODE)
    assert [
        (record.code_offset, record.plain_size, record.ct_offset)
        for record in view.records
    ] == [
        (0, 31, 272),
        (31, 46, 303),
        (77, 52, 349),
        (129, 44, 401),
    ]


def test_block_key_known_answer_matches_independent_hkdf() -> None:
    """The independent HKDF reproduction pins the exact info layout:
    ``domain ‖ program_id ‖ u32le(index) ‖ u64le(env_word)`` with the
    clean-environment zero the packer always encodes (Decision 5)."""
    expected = {
        0: (
            "434cf22d1e96ec311d57edc2aea9d1ca"
            "f13f1183fddb8b364c87940905b70484",
            "a033dc4284965c8de10089d0",
        ),
        1: (
            "080ab06868d5eb6ffd80d3a5f5801aca"
            "ac0fbac584d6f704b1deab2a22646636",
            "fff7c03ea269f953a78f69e4",
        ),
    }
    for block_index, (key_hex, nonce_hex) in expected.items():
        material = HKDF(
            algorithm=hashes.SHA256(),
            length=44,
            salt=SALT,
            info=(
                pages.HKDF_INFO_PAGE
                + PROGRAM_ID
                + struct.pack("<I", block_index)
                + struct.pack("<Q", 0)
            ),
        ).derive(MASTER_KEY)
        key, nonce = pages.derive_block_key_nonce(
            MASTER_KEY, SALT, PROGRAM_ID, block_index
        )
        assert (key, nonce) == (material[:32], material[32:])
        assert key.hex() == key_hex
        assert nonce.hex() == nonce_hex
    # A nonzero environment word is different key material for every block --
    # key input, never a comparison.
    assert pages.derive_block_key_nonce(
        MASTER_KEY, SALT, PROGRAM_ID, 0, env_word=1
    ) != pages.derive_block_key_nonce(MASTER_KEY, SALT, PROGRAM_ID, 0)
    meta_key, meta_nonce = pages.derive_metadata_key_nonce(
        MASTER_KEY, SALT, PROGRAM_ID
    )
    assert meta_key.hex() == (
        "9b68e372c9d3be9d8b1e5f4f51a1f7b6"
        "373d1c3fa6965960980a17f4606a59c6"
    )
    assert meta_nonce.hex() == "bc5153ca1d9c7bd7294361e3"


def test_block_round_trip_returns_code_spans_in_order() -> None:
    opened = pages.open_program_blocks(_envelope(), MASTER_KEY, PROGRAM_ID)
    assert opened == _spans()
    assert b"".join(block for _offset, block in opened) == CODE
    assert [offset for offset, _block in opened] == LEADERS


def test_single_block_round_trip_uses_end_of_code_as_final_span() -> None:
    envelope = pages.seal_program_blocks(
        PROGRAM,
        MASTER_KEY,
        PROGRAM_ID,
        [0],
        salt=SALT,
        chain_seed=CHAIN_SEED,
    )
    view = pages.parse_block_envelope(envelope)
    assert view.block_count == 1
    assert view.max_block_size == len(CODE)
    assert pages.open_program_blocks(envelope, MASTER_KEY, PROGRAM_ID) == [
        (0, CODE)
    ]


@pytest.mark.parametrize(
    "mutator",
    [
        lambda blob: _changed(blob, 0),
        lambda blob: _changed(blob, 4, 2),
        lambda blob: _changed(blob, 6, 128),
        lambda blob: _changed(blob, 8, 1),
        lambda blob: _changed(blob, 12, 0),
        lambda blob: _changed(blob, 16),
        lambda blob: _changed(blob, 20, 51),
        lambda blob: _changed(blob, 72),
        lambda blob: _changed(blob, 76),
        lambda blob: _changed(blob, 80),
        lambda blob: _changed(blob, 84),
        lambda blob: _changed(blob, 136),
        lambda blob: _changed(blob, 159),
        lambda blob: blob + b"\0",
    ],
)
def test_noncanonical_block_envelope_geometry_is_rejected(mutator) -> None:
    with pytest.raises(pages.BlockEnvelopeFormatError):
        pages.parse_block_envelope(mutator(_envelope()))


@pytest.mark.parametrize("cut", [0, 1, 72, 159, 160, 271, 272, 300, 444])
def test_truncated_block_envelope_is_rejected(cut: int) -> None:
    with pytest.raises(pages.BlockEnvelopeFormatError):
        pages.parse_block_envelope(_envelope()[:cut])


@pytest.mark.parametrize(
    "record_offset, value",
    [
        (0, 1),      # first code_offset must be zero
        (4, 30),     # first plain_size must cover exactly to the next leader
        (8, 273),    # ct_offset values are absolute and contiguous
        (28, 30),    # second code_offset must not overlap the first block
    ],
)
def test_block_record_geometry_must_be_canonical(
    record_offset: int, value: int
) -> None:
    envelope = bytearray(_envelope())
    struct.pack_into("<I", envelope, pages.BLOCK_HEADER_SIZE + record_offset, value)
    with pytest.raises(pages.BlockEnvelopeFormatError, match="record"):
        pages.parse_block_envelope(envelope)


@pytest.mark.parametrize(
    "offset",
    [
        24,   # program_id
        40,   # salt
        56,   # chain_seed: bound into metadata and per-block AAD
        88,   # table_sha256
        120,  # metadata_tag
        172,  # first record tag: table digest mismatch
    ],
)
def test_authenticated_block_metadata_tamper_is_rejected(offset: int) -> None:
    with pytest.raises(pages.BlockEnvelopeAuthenticationError):
        pages.open_program_blocks(_changed(_envelope(), offset), MASTER_KEY)


def test_wrong_program_id_is_authentication_failure() -> None:
    wrong_id = bytes([PROGRAM_ID[0] ^ 1]) + PROGRAM_ID[1:]
    with pytest.raises(
        pages.BlockEnvelopeAuthenticationError,
        match="program id authentication failed",
    ):
        pages.open_program_blocks(_envelope(), MASTER_KEY, wrong_id)


def test_wrong_key_is_indistinguishable_from_metadata_tamper() -> None:
    wrong = bytes([MASTER_KEY[0] ^ 1]) + MASTER_KEY[1:]
    with pytest.raises(
        pages.BlockEnvelopeAuthenticationError,
        match="metadata authentication failed",
    ):
        pages.open_program_blocks(_envelope(), wrong, PROGRAM_ID)


def test_ciphertext_tamper_rejects_only_its_own_aead_block() -> None:
    envelope = _envelope()
    view = pages.parse_block_envelope(envelope)
    changed = _changed(envelope, view.records[0].ct_offset)
    changed_view = pages.parse_block_envelope(changed)

    pages._verify_block_metadata(changed_view, MASTER_KEY)
    with pytest.raises(
        pages.BlockEnvelopeAuthenticationError,
        match="block 0 authentication failed",
    ):
        pages._open_block(changed_view, MASTER_KEY, 0)
    assert pages._open_block(changed_view, MASTER_KEY, 2) == CODE[77:129]
    with pytest.raises(
        pages.BlockEnvelopeAuthenticationError,
        match="block 0 authentication failed",
    ):
        pages.open_program_blocks(changed, MASTER_KEY, PROGRAM_ID)


def test_block_chain_is_pinned_and_avalanches_after_ciphertext_edit() -> None:
    view = pages.parse_block_envelope(_envelope())
    blocks = _ciphertext_blocks(view)
    chain = block_chain(blocks, CHAIN_SEED)
    assert chain == [
        0x0,
        0x544280EF39182D71,
        0x7E868C8EB1855AFB,
        0xAEB2381F245A02F7,
    ]
    assert block_chain_digest(CHAIN_SEED, 0, blocks[0]) == chain[1]

    changed = bytearray(blocks[0])
    changed[0] ^= 1
    changed_blocks = [bytes(changed)] + blocks[1:]
    changed_chain = block_chain(changed_blocks, CHAIN_SEED)
    assert changed_chain[0] == chain[0] == 0
    assert changed_chain[1:] != chain[1:]
    assert all(
        changed_chain[index] != chain[index]
        for index in range(1, len(chain))
    )


@pytest.mark.parametrize(
    "leaders",
    [
        [],
        [1],
        [17, 0],
        [0, 17, 17],
        [0, len(CODE)],
        [-1, 0],
    ],
)
def test_block_builder_rejects_noncanonical_leaders(leaders: list[int]) -> None:
    with pytest.raises(pages.BlockEnvelopeError, match="leader"):
        pages.seal_program_blocks(
            PROGRAM,
            MASTER_KEY,
            PROGRAM_ID,
            leaders,
            salt=SALT,
            chain_seed=CHAIN_SEED,
        )


@pytest.mark.parametrize(
    "program",
    [
        b"\x01\x00",
        b"\x01\x00X" + CODE,
        b"\x00\x00",
        b"\x00",
    ],
)
def test_block_builder_rejects_unsupported_program_geometry(program: bytes) -> None:
    with pytest.raises(pages.BlockEnvelopeError):
        pages.seal_program_blocks(
            program,
            MASTER_KEY,
            PROGRAM_ID,
            [0],
            salt=SALT,
            chain_seed=CHAIN_SEED,
        )


@pytest.mark.parametrize(
    "field, value",
    [
        ("master_key", bytes(31)),
        ("program_id", bytes(15)),
        ("salt", bytes(15)),
        ("chain_seed", bytes(17)),
    ],
)
def test_block_builder_rejects_wrong_material_sizes(field: str, value: bytes) -> None:
    arguments = {
        "master_key": MASTER_KEY,
        "program_id": PROGRAM_ID,
        "salt": SALT,
        "chain_seed": CHAIN_SEED,
    }
    arguments[field] = value
    with pytest.raises(pages.BlockEnvelopeError, match="exactly"):
        pages.seal_program_blocks(
            PROGRAM,
            arguments["master_key"],
            arguments["program_id"],
            LEADERS,
            salt=arguments["salt"],
            chain_seed=arguments["chain_seed"],
        )


def test_domain_substitution_is_required_for_open() -> None:
    meta_domain = b"M" * 16
    page_domain = b"P" * 16
    envelope = pages.seal_program_blocks(
        PROGRAM,
        MASTER_KEY,
        PROGRAM_ID,
        LEADERS,
        salt=SALT,
        chain_seed=CHAIN_SEED,
        meta_domain=meta_domain,
        page_domain=page_domain,
    )
    with pytest.raises(pages.BlockEnvelopeAuthenticationError):
        pages.open_program_blocks(envelope, MASTER_KEY, PROGRAM_ID)
    with pytest.raises(pages.BlockEnvelopeAuthenticationError):
        pages.open_program_blocks(
            envelope,
            MASTER_KEY,
            PROGRAM_ID,
            meta_domain=meta_domain,
        )
    assert pages.open_program_blocks(
        envelope,
        MASTER_KEY,
        PROGRAM_ID,
        meta_domain=meta_domain,
        page_domain=page_domain,
    ) == _spans()


def test_domain_widths_are_fixed_to_the_native_marker_abi() -> None:
    with pytest.raises(pages.BlockEnvelopeError, match="exactly 16 bytes"):
        pages.seal_program_blocks(
            PROGRAM,
            MASTER_KEY,
            PROGRAM_ID,
            LEADERS,
            salt=SALT,
            chain_seed=CHAIN_SEED,
            meta_domain=b"too short",
        )
    with pytest.raises(pages.BlockEnvelopeError, match="exactly 22 bytes"):
        pages.seal_program_blocks(
            PROGRAM,
            MASTER_KEY,
            PROGRAM_ID,
            LEADERS,
            salt=SALT,
            chain_seed=CHAIN_SEED,
            page_info=b"too short",
        )


def test_variance_markers_round_trip_and_are_required() -> None:
    markers = Variance.generate(bytes(range(32)))
    envelope = pages.seal_program_blocks(
        PROGRAM,
        MASTER_KEY,
        PROGRAM_ID,
        LEADERS,
        salt=SALT,
        chain_seed=CHAIN_SEED,
        markers=markers,
    )
    with pytest.raises(pages.BlockEnvelopeAuthenticationError):
        pages.open_program_blocks(envelope, MASTER_KEY, PROGRAM_ID)
    assert pages.open_program_blocks(
        envelope,
        MASTER_KEY,
        PROGRAM_ID,
        markers=markers,
    ) == _spans()


def test_block_builder_enforces_native_window_cap() -> None:
    oversized_code = bytes(pages.MAX_BLOCK_SIZE + 1)
    with pytest.raises(pages.BlockEnvelopeError, match="resident-window"):
        pages.seal_program_blocks(
            b"\x00\x00" + oversized_code,
            MASTER_KEY,
            PROGRAM_ID,
            [0],
            salt=SALT,
            chain_seed=CHAIN_SEED,
        )


def test_block_api_rejects_non_byte_string_container_inputs() -> None:
    with pytest.raises(pages.BlockEnvelopeError, match="byte string"):
        pages.seal_program_blocks(
            3,
            MASTER_KEY,
            PROGRAM_ID,
            [0],
            salt=SALT,
            chain_seed=CHAIN_SEED,
        )
    with pytest.raises(pages.BlockEnvelopeError, match="iterable of integers"):
        pages.seal_program_blocks(
            PROGRAM,
            MASTER_KEY,
            PROGRAM_ID,
            b"\x00",
            salt=SALT,
            chain_seed=CHAIN_SEED,
        )
    with pytest.raises(pages.BlockEnvelopeFormatError, match="byte string"):
        pages.parse_block_envelope(3)


def test_chain_rejects_malformed_inputs() -> None:
    with pytest.raises(ValueError, match="seed"):
        block_chain([b"x"], bytes(15))
    with pytest.raises(ValueError, match="integer"):
        block_chain_digest(CHAIN_SEED, True, b"x")
    with pytest.raises(ValueError, match="byte strings"):
        block_chain([b"x", 1], CHAIN_SEED)


ROOT = Path(__file__).resolve().parents[1]


def _visual_studio_available() -> bool:
    if shutil.which("cl.exe"):
        return True
    vswhere = Path(os.environ.get("ProgramFiles(x86)", "")) / (
        "Microsoft Visual Studio/Installer/vswhere.exe"
    )
    if not vswhere.is_file():
        return False
    result = subprocess.run(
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
    return result.returncode == 0 and bool(result.stdout.strip())


@pytest.mark.skipif(os.name != "nt", reason="the production stub is Windows-only")
def test_native_block_vm_cross_block_execution_and_tamper(tmp_path: Path) -> None:
    if not shutil.which("cmake") or not _visual_studio_available():
        pytest.skip("CMake plus the Visual Studio x64 toolchain are required")

    program, leaders = _block_vm_program()
    vm_program_id = bytes.fromhex("fedcba98765432100123456789abcdef")
    envelope = pages.seal_program_blocks(
        program,
        MASTER_KEY,
        vm_program_id,
        leaders,
        salt=SALT,
        chain_seed=CHAIN_SEED,
    )
    envelope_path = tmp_path / "block-vm.dvsb"
    envelope_path.write_bytes(envelope)

    source_dir = ROOT / "stub/src"
    harness = ROOT / "stub/tests/daedalus_block_vm_test.c"
    cmake_source = f"""
cmake_minimum_required(VERSION 3.20)
project(lethe_block_vm_native C)
set(CMAKE_C_STANDARD 11)
add_executable(daedalus_block_vm_test
    "{harness.as_posix()}"
    "{(source_dir / 'bytecode_blocks.c').as_posix()}"
    "{(source_dir / 'crypto.c').as_posix()}"
    "{(source_dir / 'key_scatter.c').as_posix()}"
    "{(source_dir / 'markers.c').as_posix()}"
)
target_include_directories(daedalus_block_vm_test PRIVATE "{source_dir.as_posix()}")
target_compile_definitions(daedalus_block_vm_test PRIVATE
    WIN32_LEAN_AND_MEAN NOMINMAX DVM_BLOCK_RUNTIME)
target_link_libraries(daedalus_block_vm_test PRIVATE bcrypt)
if(MSVC)
    target_compile_options(daedalus_block_vm_test PRIVATE /W4 /WX /O2)
endif()
"""
    (tmp_path / "CMakeLists.txt").write_text(cmake_source, encoding="utf-8")
    build = tmp_path / "build"
    configured = subprocess.run(
        [
            "cmake",
            "-S",
            str(tmp_path),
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
    executable = build / "Release/daedalus_block_vm_test.exe"
    result = subprocess.run(
        [
            str(executable),
            str(envelope_path),
            MASTER_KEY.hex(),
            vm_program_id.hex(),
            f"{PAGED_VM_VALUE:x}",
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "block VM cross-block execution and tamper vectors: PASS" in result.stdout
