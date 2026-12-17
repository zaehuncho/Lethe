#!/usr/bin/env python3
"""
Differential harness for history-keyed self-decrypting Daedalus bytecode
(daedalus/daedalus_rolling.py) + the reference interpreter (daedalus/daedalus_ref.py).

This is the SP5 gate for the rolling-bytecode technique. It proves, before any
C ships:

  1. CODEC ROUND-TRIP -- for every real .vasm crypto program and many random
     per-build seeds, decode(encrypt(code)) == code, byte-for-byte. So the
     runtime, walking the true path, always reconstructs the exact plaintext.

  2. INTERPRETER EQUIVALENCE -- for synthetic programs over the pure ISA subset
     (arithmetic, branches, call/ret, locals), running the reference VM on the
     plaintext and on the rolling ciphertext yields the IDENTICAL halt value and
     the IDENTICAL dispatch trace. So virtualization semantics are unchanged.

  3. SELF-POISONING -- (a) a decoder that assumes a mid-block offset is a block
     start (wrong accumulator) reconstructs the wrong instruction; (b) flipping
     one ciphertext byte corrupts not just that instruction but the rest of its
     block (accumulator avalanche); (c) the wrong per-build seed decodes garbage.

Run: python -m pytest tests/test_rolling_bytecode.py -q
 or: python tests/test_rolling_bytecode.py
"""
from __future__ import annotations

import hashlib
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PKG = HERE.parent
sys.path.insert(0, str(PKG / "daedalus"))

import daedalus_asm            # noqa: E402
import daedalus_ref            # noqa: E402
import daedalus_rolling as vr  # noqa: E402
from daedalus_ref import RefVM, run_plaintext, compute_leaders, iter_instructions  # noqa: E402

PROGRAMS_DIR = PKG / "daedalus" / "programs"


def _seed(i: int) -> bytes:
    return hashlib.sha256(b"seed" + struct.pack("<I", i)).digest()[: vr.SEED_LEN]


def _split(blob):
    ds = struct.unpack_from("<H", blob, 0)[0]
    return blob[2 : 2 + ds], blob[2 + ds :]


# ---------------------------------------------------------------------------
# 1. Codec round-trip on the real crypto programs
# ---------------------------------------------------------------------------
def _real_program_blobs():
    out = {}
    for vasm in sorted(PROGRAMS_DIR.glob("*.vasm")):
        out[vasm.name] = daedalus_asm.assemble(vasm.read_text(encoding="utf-8"))
    return out


def test_real_programs_present():
    blobs = _real_program_blobs()
    # V3 deliberately removed the legacy raw-shard environment-variable
    # program (``shard_xor.vasm``).  Keep a real rolling-bytecode corpus while
    # making reintroduction of the replayable NV_RT_GATE path a visible change,
    # rather than papering over the V3 migration by restoring it for a count.
    assert len(blobs) >= 7, f"expected the real .vasm corpus, found {len(blobs)}"
    assert "shard_xor.vasm" not in blobs


def test_codec_roundtrip_real_programs():
    """decode(encrypt(code)) == code for every real program and 16 seeds."""
    blobs = _real_program_blobs()
    assert blobs
    for name, blob in blobs.items():
        data, code = _split(blob)
        for s in range(16):
            seed = _seed(s)
            rolling = vr.pack_rolling_blob(blob, seed)
            r_seed, r_data, r_ct, leaders = vr.unpack_rolling_blob(rolling)
            assert r_seed == seed and r_data == data, name
            recovered = vr.decode_stream(r_ct, r_seed, leaders)
            assert recovered == code, f"{name}: round-trip mismatch @seed {s}"


def test_ciphertext_actually_differs():
    """The stored code must not equal the plaintext (it is really encrypted),
    and two seeds must produce different ciphertext (per-build uniqueness)."""
    blobs = _real_program_blobs()
    for name, blob in blobs.items():
        _data, code = _split(blob)
        ct0, _ = vr.encrypt_code(code, _seed(0))
        ct1, _ = vr.encrypt_code(code, _seed(1))
        # allow tiny programs a pass, but every real program here is >1 instr
        if len(code) >= 4:
            assert ct0 != code, f"{name}: ciphertext == plaintext"
            assert ct0 != ct1, f"{name}: two seeds gave identical ciphertext"


# ---------------------------------------------------------------------------
# 2. Interpreter equivalence on synthetic pure-subset programs
# ---------------------------------------------------------------------------
# Each entry: (name, vasm source, args, expected_halt)
SYNTH = [
    (
        "arith",
        """
        .code
          push_imm32 0x11111111
          push_imm32 0x22222222
          xor
          push_imm8 7
          add
          halt
        """,
        [],
        (0x11111111 ^ 0x22222222) + 7,
    ),
    (
        "forward_branch_taken",
        """
        .code
          push_imm8 0
          jz  is_zero
          push_imm8 99
          halt
        is_zero:
          push_imm8 7
          halt
        """,
        [],
        7,
    ),
    (
        "forward_branch_untaken",
        """
        .code
          push_imm8 1
          jz  is_zero
          push_imm8 42
          halt
        is_zero:
          push_imm8 7
          halt
        """,
        [],
        42,
    ),
    (
        "loop_countdown",
        """
        .code
          push_arg 0        ; n
        loop:
          dup
          jz done
          push_imm8 1
          sub
          jmp loop
        done:
          halt              ; halts with 0
        """,
        [5],
        0,
    ),
    (
        "call_ret",
        """
        .code
          push_imm8 10
          call dbl
          halt
        dbl:
          dup
          add
          ret
        """,
        [],
        20,
    ),
    (
        "locals_store_load",
        """
        .code
          local_addr 0
          push_imm32 0xDEADBEEF
          store32
          local_addr 0
          load32
          halt
        """,
        [],
        0xDEADBEEF,
    ),
    (
        "pick_rot3",
        """
        .code
          push_imm8 1
          push_imm8 2
          push_imm8 3
          rot3          ; [1 2 3]->[3 1 2] top=2
          pick 2        ; copy stack[sp-3]=3 -> top
          halt
        """,
        [],
        3,
    ),
    (
        # The scalar-double block (0xC0..0xCB) through the rolling codec:
        # (2.5 * 4.0 - 1.0) / 3.0 = 3.0, compared with max(3.0, sqrt(4.0)),
        # then 3.0 -> int -> double -> int.
        "f64_block",
        """
        .code
          push_imm64 0x4004000000000000   ; 2.5
          push_imm64 0x4010000000000000   ; 4.0
          f64mul
          push_imm64 0x3FF0000000000000   ; 1.0
          f64sub
          push_imm64 0x4008000000000000   ; 3.0
          f64div
          dup
          push_imm64 0x4010000000000000
          f64sqrt
          f64max
          f64comi                         ; 3.0 vs 3.0 -> ZF (0x40)
          push_imm8 0x40
          cmp_eq
          jz bad
          push_imm64 0x4008000000000000
          push_imm64 0x4000000000000000   ; 2.0
          f64min
          push_imm64 0x7FF8000000000000
          f64ucomi                        ; unordered -> 0x45
          push_imm8 0x45
          cmp_eq
          jz bad
          push_imm64 0x4008000000000000
          f64toi64t
          i64tof64
          f64toi32t
          halt
        bad:
          push_imm8 0
          halt
        """,
        [],
        3,
    ),
    (
        # The host-executed float32 conversions (0xCC, 0xCD) through the
        # rolling codec: 1.5f over a junk upper dword widens to 1.5 and
        # narrows back to 1.5f, zero-extended. (bsr32, 0xDD, needs a host
        # model like cpuid and stays out of this pure subset.)
        "f32_conversions",
        """
        .code
          push_imm64 0xFFFFFFFF3FC00000   ; 1.5f
          f32tof64
          dup
          push_imm64 0x3FF8000000000000   ; 1.5
          cmp_eq
          jz bad
          f64tof32
          push_imm64 0x3FC00000
          cmp_eq
          jz bad
          push_imm8 3
          halt
        bad:
          push_imm8 0
          halt
        """,
        [],
        3,
    ),
    (
        # The integer block (0xD0..0xDC) through the rolling codec (cpuid and
        # xgetbv need a host model, so they stay out of this pure subset):
        # 2^64 / 2 via udiv128, -7 / 2 via sdiv128, lzcnt64, a successful
        # cmpxchg64 on a local, then rep_stos16 over three words.
        "int_block",
        """
        .code
          push_imm64 1
          push_imm64 0
          push_imm64 2
          udiv128                         ; [2^63, 0, ok=1]
          jz bad
          pop
          push_imm64 0x8000000000000000
          cmp_eq
          jz bad
          push_imm64 0xFFFFFFFFFFFFFFFF
          push_imm64 0xFFFFFFFFFFFFFFF9
          push_imm64 2
          sdiv128                         ; [-3, -1, ok=1]
          jz bad
          push_imm64 0xFFFFFFFFFFFFFFFF
          cmp_eq
          jz bad
          push_imm64 0xFFFFFFFFFFFFFFFD
          cmp_eq
          jz bad
          push_imm64 0x0000100000000000
          lzcnt64                         ; 19
          push_imm8 19
          cmp_eq
          jz bad
          local_addr 0
          push_imm32 0x1234
          store64
          local_addr 0
          push_imm32 0x1234
          push_imm32 0x5678
          cmpxchg64                       ; old 0x1234, stores 0x5678
          push_imm32 0x1234
          cmp_eq
          jz bad
          local_addr 8                    ; destination cell -> local 32
          local_addr 32
          store64
          local_addr 16                   ; count cell = 3
          push_imm8 3
          store64
          local_addr 8
          local_addr 16
          push_imm32 0xBEEF
          rep_stos16
          local_addr 32
          load32
          local_addr 0
          load32
          add                             ; 0xBEEFBEEF + 0x5678
          halt
        bad:
          push_imm8 0
          halt
        """,
        [],
        0xBEEFBEEF + 0x5678,
    ),
]


def _run_rolling(blob, args, seed):
    data, code = _split(blob)
    ct, leaders = vr.encrypt_code(code, seed)
    dec = vr.RollingDecoder(ct, seed, leaders)
    vm = RefVM(code, data, args, decoder=dec)
    val = vm.run()
    return val, vm.trace


def test_interpreter_equivalence_synthetic():
    for name, src, args, expected in SYNTH:
        blob = daedalus_asm.assemble(src)
        plain_val, plain_trace = run_plaintext(blob, args)
        assert plain_val == expected, f"{name}: plaintext got {plain_val}, want {expected}"
        for s in range(8):
            roll_val, roll_trace = _run_rolling(blob, args, _seed(s))
            assert roll_val == plain_val, f"{name}: rolling halt {roll_val} != {plain_val} @seed {s}"
            assert roll_trace == plain_trace, f"{name}: trace diverged @seed {s}"


# ---------------------------------------------------------------------------
# 3. Self-poisoning properties
# ---------------------------------------------------------------------------
def _first_nonleader_offset(code):
    leaders = set(compute_leaders(code))
    for off, _m, _w, _k, _o in iter_instructions(code):
        if off not in leaders:
            return off
    return None


def test_midblock_decode_is_wrong():
    """An analyst who resyncs at a mid-block offset (assuming it is a block
    start) reconstructs the wrong instruction bytes -- the true accumulator is a
    folded value, not resync(seed, off)."""
    blobs = _real_program_blobs()
    checked = 0
    for name, blob in blobs.items():
        _data, code = _split(blob)
        off = _first_nonleader_offset(code)
        if off is None:
            continue
        seed = _seed(3)
        ct, leaders = vr.encrypt_code(code, seed)
        # true plaintext of the instruction at `off`
        for o, _m, w, _k, _o in iter_instructions(code):
            if o == off:
                width = w
                break
        true_plain = code[off : off + 1 + width]
        # attacker assumes `off` is a block leader -> wrong accumulator. The
        # poison succeeds either by reconstructing different bytes OR by
        # decoding an invalid opcode/width (a decode fault) -- both mean the
        # attacker did not recover the real instruction.
        attacker = vr.RollingDecoder(ct, seed, leaders={off})
        try:
            _m, _w, _k, _o, wrong_plain = attacker.fetch(off)
            assert wrong_plain != true_plain, f"{name}: mid-block decode matched at 0x{off:04X}"
        except daedalus_ref.DaedalusError:
            pass  # garbage opcode under the wrong accumulator is a stronger poison
        checked += 1
    assert checked >= 3, "expected several multi-instruction blocks to test"


def test_byte_flip_avalanches_within_block():
    """Flipping one ciphertext byte corrupts the rest of its basic block: the
    wrong plaintext folds into the accumulator, desyncing every later
    instruction in the block."""
    # a single straight-line block of several instructions
    src = """
    .code
      push_imm32 0x01020304
      push_imm32 0x05060708
      add
      push_imm8 9
      xor
      halt
    """
    blob = daedalus_asm.assemble(src)
    _data, code = _split(blob)
    seed = _seed(5)
    ct, leaders = vr.encrypt_code(code, seed)
    assert leaders == [0], "expected a single block"
    offs = daedalus_ref.instruction_offsets(code)
    # flip the opcode byte of the 2nd instruction
    flip_at = offs[1]
    tampered = bytearray(ct)
    tampered[flip_at] ^= 0x01
    dec = vr.RollingDecoder(bytes(tampered), seed, leaders)
    # decode the whole stream; a later instruction must diverge from plaintext
    diverged_after = False
    pc = 0
    while pc < len(tampered):
        try:
            _m, width, _k, _o, plain = dec.fetch(pc)
        except daedalus_ref.DaedalusError:
            diverged_after = True  # a corrupt opcode/width is itself divergence
            break
        true_plain = code[pc : pc + 1 + width]
        if pc > flip_at and plain != true_plain:
            diverged_after = True
            break
        pc += 1 + width
    assert diverged_after, "byte flip did not avalanche into the rest of the block"


def test_wrong_seed_decodes_garbage():
    """The per-build seed is load-bearing: decoding with the wrong seed does not
    reproduce the program."""
    blob = daedalus_asm.assemble(SYNTH[0][1])
    _data, code = _split(blob)
    ct, leaders = vr.encrypt_code(code, _seed(0))
    recovered_right = vr.decode_stream(ct, _seed(0), leaders)
    assert recovered_right == code
    # wrong seed: either a structural fault or a different byte stream
    try:
        recovered_wrong = vr.decode_stream(ct, _seed(1), leaders)
        assert recovered_wrong != code, "wrong seed reproduced the program"
    except daedalus_ref.DaedalusError:
        pass  # bad opcode / truncation under the wrong seed is a valid outcome


# ---------------------------------------------------------------------------
# 4. Primitive determinism (bit-exactness anchor for the future C mirror)
# ---------------------------------------------------------------------------
def test_primitive_vectors_stable():
    """Pin the primitives so the C port has fixed vectors to match."""
    seed = bytes(range(16))
    assert vr.resync(seed, 0) == int.from_bytes(
        hashlib.sha256(seed + b"R" + b"\x00\x00\x00\x00").digest()[:8], "little"
    )
    assert vr.rotl64(1, 1) == 2
    assert vr.rotl64(1 << 63, 1) == 1
    # fold is order-sensitive and pc-sensitive
    assert vr.fold(0, b"\x01\x02", 0) != vr.fold(0, b"\x02\x01", 0)
    assert vr.fold(0, b"\x01", 0) != vr.fold(0, b"\x01", 1)


# ===========================================================================
# ROLLING v2 -- whole-program integrity chaining ('VS' container)
# ===========================================================================
# The pinned v2 primitive vectors below are copied verbatim into the C selftest
# (stub/src/daedalus_rolling.c dvm_rolling_selftest); if either side drifts, the
# C selftest fails fast at stub init and bricks the build rather than mis-decode.
V2_SEED16 = bytes(range(16))
V2_CHAIN0 = 0x4E6E010263A69610   # chain_digest(seed, 0, {1,2,3})
V2_CHAIN1 = 0xD3CCB4E0E11B886D   # chain_digest(seed, chain0, {4,5})
V2_RESYNC2_A = 0xB021B17DF773C886  # resync2(seed, 0, 0)
V2_RESYNC2_B = 0x70B929A49C334A8D  # resync2(seed, 7, chain0)
V2_WHITEN_F0 = bytes([0xF0] * 16)
V2_KS_F0 = (0x4B, 0x9A, 0xB2, 0xD0)  # keystream(seed^0xF0, 7, resync2_b)[0:4]

DVM_MAX_STEPS = 1_000_000  # mirror of stub/src/daedalus_vm.h DVM_MAX_STEPS


def test_v2_primitive_vectors_pinned():
    """Pin the exact v2 constants the C selftest recomputes (bit-exactness)."""
    assert vr.chain_digest(V2_SEED16, 0, bytes([1, 2, 3])) == V2_CHAIN0
    assert vr.chain_digest(V2_SEED16, V2_CHAIN0, bytes([4, 5])) == V2_CHAIN1
    assert vr.resync2(V2_SEED16, 0, 0) == V2_RESYNC2_A
    assert vr.resync2(V2_SEED16, 7, V2_CHAIN0) == V2_RESYNC2_B
    eff = vr.effective_seed(V2_SEED16, V2_WHITEN_F0)
    assert eff[:4] == bytes([0xF0, 0xF1, 0xF2, 0xF3])
    ks = vr.keystream(eff, 7, V2_RESYNC2_B)
    assert tuple(ks[:4]) == V2_KS_F0
    # domain separation: v2 chain uses tag 'C', resync2 folds the chain, so it
    # must NOT coincide with v1 resync (tag 'R', no chain).
    assert vr.resync2(V2_SEED16, 0, 0) != vr.resync(V2_SEED16, 0)


def test_v2_codec_roundtrip_real_programs():
    """decode_stream_v2(encrypt_code_v2(code, seed, whiten=0)) == code for every
    real program and >=64 seeds."""
    blobs = _real_program_blobs()
    assert blobs
    for name, blob in blobs.items():
        _data, code = _split(blob)
        for s in range(64):
            seed = _seed(s)
            ct, leaders = vr.encrypt_code_v2(code, seed, whiten=0)
            recovered = vr.decode_stream_v2(ct, seed, leaders, whiten=0)
            assert recovered == code, f"{name}: v2 round-trip mismatch @seed {s}"


def test_v2_container_roundtrip():
    """The 'VS' container packs/unpacks and decodes with a zero whiten (what the
    stub uses for embedded programs)."""
    blobs = _real_program_blobs()
    for name, blob in blobs.items():
        data, code = _split(blob)
        seed = _seed(11)
        cont = vr.pack_rolling_blob_v2(blob, seed, whiten=0)
        assert cont[:2] == b"VS", f"{name}: not a 'VS' container"
        r_seed, r_data, r_ct, leaders = vr.unpack_rolling_blob_v2(cont)
        assert r_seed == seed and r_data == data, name
        assert vr.decode_stream_v2(r_ct, r_seed, leaders, whiten=0) == code, name


def _run_rolling_v2(blob, args, seed, whiten=0):
    data, code = _split(blob)
    ct, leaders = vr.encrypt_code_v2(code, seed, whiten=whiten)
    dec = vr.RollingDecoderV2(ct, seed, leaders, whiten=whiten)
    vm = RefVM(code, data, args, decoder=dec)
    val = vm.run()
    return val, vm.trace


def test_v2_interpreter_equivalence_synthetic():
    """RefVM on plaintext vs on v2-decoded ciphertext: identical halt value AND
    identical dispatch trace on the synthetic pure-ISA programs."""
    for name, src, args, expected in SYNTH:
        blob = daedalus_asm.assemble(src)
        plain_val, plain_trace = run_plaintext(blob, args)
        assert plain_val == expected, f"{name}: plaintext {plain_val} != {expected}"
        for s in range(8):
            roll_val, roll_trace = _run_rolling_v2(blob, args, _seed(s))
            assert roll_val == plain_val, f"{name}: v2 halt {roll_val} != {plain_val} @seed {s}"
            assert roll_trace == plain_trace, f"{name}: v2 trace diverged @seed {s}"


def test_v2_chain_path_independence():
    """compute_chain agrees with an independent prefix walk, and the chain is a
    function of CIPHERTEXT only (never the plaintext)."""
    blob = daedalus_asm.assemble(SYNTH[3][1])  # loop_countdown: several blocks
    _data, code = _split(blob)
    seed = _seed(3)
    ct, leaders = vr.encrypt_code_v2(code, seed, whiten=0)
    ls = sorted(leaders)
    chain = vr.compute_chain(seed, ct, ls)
    # independent prefix walk over the ciphertext blocks
    ref, acc = [], 0
    for i in range(len(ls)):
        ref.append(acc)
        end = ls[i + 1] if i + 1 < len(ls) else len(ct)
        acc = vr.chain_digest(seed, acc, ct[ls[i]:end])
    assert ref == chain
    # the chain must not reference plaintext: recomputing it over the SAME
    # ciphertext with the plaintext unavailable yields the same values.
    assert vr.compute_chain(seed, bytes(ct), ls) == chain
    # and it is genuinely chained (not all-zero / not per-block-independent)
    assert any(c != 0 for c in chain[1:])


def test_v2_whiten_parity():
    """A nonzero whiten round-trips; the wrong whiten mis-keys and faults (or at
    least fails to reproduce the program)."""
    blob = daedalus_asm.assemble(SYNTH[0][1])
    _data, code = _split(blob)
    seed = _seed(1)
    w = bytes.fromhex("0f1e2d3c4b5a69788796a5b4c3d2e1f0")
    ct, leaders = vr.encrypt_code_v2(code, seed, whiten=w)
    # correct whiten -> exact round-trip
    assert vr.decode_stream_v2(ct, seed, leaders, whiten=w) == code
    # wrong whiten -> different effective seed -> garbage or fault
    try:
        wrong = vr.decode_stream_v2(ct, seed, leaders, whiten=0)
        assert wrong != code, "wrong whiten reproduced the program"
    except daedalus_ref.DaedalusError:
        pass


def test_v2_whole_program_avalanche():
    """Flipping ONE ciphertext byte in block j corrupts decode within block j AND
    within every block > j -- strictly stronger than v1's per-block avalanche."""
    src = """
    .code
      push_arg 0
    loop:
      dup
      jz done
      push_imm8 1
      sub
      push_imm32 0x01020304
      push_imm32 0x05060708
      add
      pop
      jmp loop
    done:
      push_imm8 7
      halt
    """
    blob = daedalus_asm.assemble(src)
    _data, code = _split(blob)
    seed = _seed(5)
    ct, leaders = vr.encrypt_code_v2(code, seed, whiten=0)
    ls = sorted(leaders)
    assert len(ls) >= 3, "need >=3 blocks for a whole-program avalanche test"

    j = 1                                   # a non-final block
    flip_at = ls[j] + (1 if ls[j] + 1 < ls[j + 1] else 0)
    tampered = bytearray(ct)
    tampered[flip_at] ^= 0x01

    # (a) chain avalanche (the mechanism): the ciphertext chain is unchanged
    #     at/before block j and DIFFERS for every block after j.
    cg = vr.compute_chain(seed, ct, ls)
    cb = vr.compute_chain(seed, bytes(tampered), ls)
    for i in range(len(ls)):
        if i <= j:
            assert cg[i] == cb[i], f"chain changed at/before block {i} (<= j)"
        else:
            assert cg[i] != cb[i], f"chain unchanged at block {i} (> j)"

    # (b) rigorous whole-program corruption: a different chain feeds resync2, so
    #     EVERY block after j re-enters with a different accumulator -> its whole
    #     keystream (hence its decode) is corrupted.
    eff = vr.effective_seed(seed, 0)
    for i in range(j + 1, len(ls)):
        assert vr.resync2(eff, ls[i], cg[i]) != vr.resync2(eff, ls[i], cb[i]), \
            f"block {i} (> j) re-enters with an unchanged accumulator"

    def decode_block_v2(ctbytes, i):
        d = vr.RollingDecoderV2(bytes(ctbytes), seed, ls, whiten=0)
        out, pc = bytearray(), ls[i]
        end = ls[i + 1] if i + 1 < len(ls) else len(ctbytes)
        try:
            while pc < end:
                _m, w, _k, _o, plain = d.fetch(pc)
                out += plain
                pc += 1 + w
        except daedalus_ref.DaedalusError:
            return None                     # a decode fault is corruption
        return bytes(out)

    # (b') concrete decode-level: every block after j decodes differently (or
    #     faults) when entered at its own leader.
    for i in range(j + 1, len(ls)):
        assert decode_block_v2(tampered, i) != decode_block_v2(ct, i), \
            f"v2 block {i} (> j) decoded identically after tamper"

    # (c) within block j: decode diverges at/after the flip (the v1 floor).
    assert decode_block_v2(tampered, j) != decode_block_v2(ct, j)

    # (d) STRICTLY STRONGER THAN v1: under the v1 codec, the same-position flip
    #     leaves every block after j byte-identical (v1 reseeds per block, with
    #     no dependence on other blocks' ciphertext).
    v1ct, v1leaders = vr.encrypt_code(code, seed)
    v1ls = sorted(v1leaders)
    v1flip = v1ls[j] + (1 if v1ls[j] + 1 < v1ls[j + 1] else 0)
    v1tampered = bytearray(v1ct)
    v1tampered[v1flip] ^= 0x01

    def decode_block_v1(ctbytes, i):
        d = vr.RollingDecoder(bytes(ctbytes), seed, v1ls)
        out, pc = bytearray(), v1ls[i]
        end = v1ls[i + 1] if i + 1 < len(v1ls) else len(ctbytes)
        try:
            while pc < end:
                _m, w, _k, _o, plain = d.fetch(pc)
                out += plain
                pc += 1 + w
        except daedalus_ref.DaedalusError:
            return None
        return bytes(out)

    later_intact = 0
    for i in range(j + 1, len(v1ls)):
        good = decode_block_v1(v1ct, i)
        assert good is not None and decode_block_v1(v1tampered, i) == good, \
            f"v1 block {i} (> j) changed after tamper -- expected per-block only"
        later_intact += 1
    assert later_intact >= 1


def test_v2_watchdog_self_loop_faults():
    """The reference VM's step cap mirrors DVM_MAX_STEPS, and a self-loop (a
    program that never reaches HALT) fails closed -- the C dvm_run watchdog."""
    import inspect
    default_cap = inspect.signature(RefVM.run).parameters["max_steps"].default
    assert default_cap == DVM_MAX_STEPS, "RefVM step cap drifted from DVM_MAX_STEPS"
    blob = daedalus_asm.assemble(".code\nloop:\n  jmp loop\n")
    _data, code = _split(blob)
    vm = RefVM(code, b"", [])
    try:
        vm.run(max_steps=5000)              # small cap for speed; same mechanism
        assert False, "self-loop did not fault"
    except daedalus_ref.DaedalusError:
        pass


def _main():
    import traceback
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    passed = failed = 0
    for fn in fns:
        try:
            fn()
            print(f"  PASS  {fn.__name__}")
            passed += 1
        except Exception:
            print(f"  FAIL  {fn.__name__}")
            traceback.print_exc()
            failed += 1
    print(f"\n{passed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(_main())
