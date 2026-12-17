"""Structural + ABI contracts for the memory guard's dump-resistance hardening.

Pins the properties the native measurements (tests/test_dump_resistance.py,
tests/test_memguard_soak_native.py) rely on, so a regression fails the fast
suite before anyone rebuilds a stub:

* no contiguous per-page key table: page keys are HKDF-derived on demand from
  the scattered master key and wiped after use;
* the first-touch split streams (GCM tag verified first, CTR + inflate in
  chunks), never inflates a whole section, and wipes the stored blob after;
* every in-place transition a concurrent reader could observe runs frozen;
* the start gate / worker identity hooks are wired into the TLS anchor;
* GetProcAddress results are filtered like static imports;
* the two new opt-in flags agree across C, Python, loader, payload, report, CLI.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import lethe  # noqa: E402
from packer import container, orchestrator, payload, report  # noqa: E402

SRC = ROOT / "stub" / "src"


def _read(name: str) -> str:
    return (SRC / name).read_text(encoding="utf-8")


def _body(source: str, signature: str) -> str:
    start = source.index(signature)
    brace = source.index("{", start)
    depth = 0
    for pos in range(brace, len(source)):
        if source[pos] == "{":
            depth += 1
        elif source[pos] == "}":
            depth -= 1
            if depth == 0:
                return source[brace + 1:pos]
    raise AssertionError(signature)


def _define(text: str, name: str) -> int:
    m = re.search(rf"#define\s+{re.escape(name)}\s+([^\s/]+)", text)
    assert m, name
    return int(m.group(1).rstrip("uUlL"), 0)


# ---- key material ------------------------------------------------------------


def test_no_per_page_key_table_lives_in_the_guard_context() -> None:
    mg = _read("memguard.c")
    ctx = re.search(r"typedef struct MemGuardCtx\s*\{(.+?)\}\s*MemGuardCtx", mg, re.S)
    assert ctx
    assert "(*keys)[32]" not in ctx.group(1)
    assert "ctx->keys" not in mg
    # Keys come from the scattered master through HKDF, one page at a time.
    key_page = _body(mg, "static int mg_key_page(")
    assert "crypto_hkdf_sha256(master, 32, salt, 32, info" in key_page
    begin = _body(mg, "static int mg_key_begin(")
    assert "key_scatter_get(master)" in begin


def test_derived_keys_are_wiped_on_every_path() -> None:
    mg = _read("memguard.c")
    activate = _body(mg, "static int mg_activate_page(")
    assert activate.count("mg_zero(key, sizeof(key));") >= 4
    derive = _body(mg, "static int mg_derive_page_key(")
    assert "mg_zero(master, sizeof(master));" in derive
    assert "mg_zero(salt, sizeof(salt));" in derive
    sweep = _body(mg, "static int mg_sweep_inner(")
    # Each page key is 64 bytes now: cipher key + per-page MAC key (RR-24).
    assert "mg_zero(ctx->sweep_keys, (SIZE_T)ctx->sweep_key_slots * 64u);" in sweep
    # Keys for the hard phase are derived BEFORE the world is frozen (the key
    # scatter takes an SRW lock a frozen thread could own).
    assert sweep.index("mg_key_page(master, salt") < sweep.index("mg_freeze(&fz, &mine)")


# ---- streamed split ----------------------------------------------------------


def test_first_touch_split_streams_and_never_inflates_a_whole_section() -> None:
    mg = _read("memguard.c")
    assert "mz_uncompress" not in mg
    split = _body(mg, "static int mg_decrypt_section(")
    begin = split.index("crypto_aes256gcm_stream_begin(")
    xor = split.index("crypto_aes256gcm_stream_xor(")
    inflate = split.index("tinfl_decompress(")
    assert begin < xor < inflate
    # The tag is verified over the whole stored unit before any plaintext.
    assert "S->stored_size, S->tag" in split[begin:xor]
    assert "mg_wipe_stored(S);" in split
    assert split.index("S->state = SEC_SPLIT;") < split.index("mg_wipe_stored(S);")
    emit = _body(mg, "static int mg_split_emit_page(")
    # One page-sized RW window per page, closed before the next page.
    assert emit.count("PAGE_READWRITE") == 1
    assert "PAGE_NOACCESS" in emit


def test_gcm_stream_verifies_before_decrypting() -> None:
    crypto = _read("crypto.c")
    begin = _body(crypto, "int crypto_aes256gcm_stream_begin(")
    # Both GHASH engines authenticate the complete ciphertext in begin(); the
    # behaviour itself is pinned natively by stub/tests/crypto_kat_test.c.
    assert "ghash_hw_update(acc, hp, ct, ct_len)" in begin
    assert "ghash_update(S, &table, ct, ct_len)" in begin
    assert "crypto_aes256gcm_stream_end(st);" in begin    # wiped on tag mismatch
    assert "out[" not in begin                            # no plaintext produced
    header = _read("crypto.h")
    for name in ("crypto_aes256gcm_stream_begin", "crypto_aes256gcm_stream_xor",
                 "crypto_aes256gcm_stream_end"):
        assert name in header


# ---- concurrency -------------------------------------------------------------


def test_observable_transitions_run_with_the_world_frozen() -> None:
    mg = _read("memguard.c")
    veh = _body(mg, "LONG NTAPI memguard_veh_impl(")
    assert "mg_frozen_decrypt_section(\n                    ctx, S, local," in veh
    assert "mg_frozen_activate_page(ctx, gp)" in veh
    # Every decrypting activation takes the frozen path, execute faults included:
    # a page first faulted in for execution may be read as data by another
    # thread before any read fault has marked it (MEMGUARD_CYCLING_DESIGN.md §7).
    assert "mg_activate_page(ctx, gp, NULL)" not in veh
    assert "access == 0u || ctx->pages[gp].data_page" not in veh
    soft = _body(mg, "static int mg_restore_soft(")
    # g_mg_exec_prot is PAGE_EXECUTE_READ, plus PAGE_TARGETS_NO_UPDATE on a
    # Guard CF image (test_memguard_exec_transitions_keep_the_cfg_bitmap).
    assert "g_mg_exec_prot" in soft and "mg_xor_page" not in soft
    emit = _body(mg, "static int mg_split_emit_page(")
    assert "InterlockedExchange(&g->data_page, 1);" in emit


def test_tls_anchor_gates_new_threads_and_hides_the_sweep_worker() -> None:
    anchor = _read("tls_anchor.c")
    impl = _body(anchor, "void NTAPI lethe_stub_tls_callback_impl(")
    owns = impl.index("memguard_owns_current_thread()")
    gate = impl.index("memguard_thread_gate()")
    dispatch = impl.index("pe_loader_tls_anchor_dispatch(")
    assert owns < gate < dispatch
    hooks = _read("stub_hooks.h")
    assert "void memguard_thread_gate(void);" in hooks
    assert "int  memguard_owns_current_thread(void);" in hooks
    mg = _read("memguard.c")
    start = _body(mg, "static int mg_start_sweeper(")
    assert "CREATE_SUSPENDED" in start
    assert start.index("InterlockedExchange(&g_mg_worker_tid, (LONG)tid)") < start.index(
        "ResumeThread(ctx->sweep_worker)")


def test_getprocaddress_results_are_filtered_like_static_imports() -> None:
    mg = _read("memguard.c")
    filt = _body(mg, "void *memguard_filter_import(")
    assert "return (void *)mg_get_proc_address;" in filt
    wrapper = _body(mg, "static FARPROC WINAPI mg_get_proc_address(")
    assert "memguard_filter_import((void *)p)" in wrapper


def test_guard_callbacks_are_registered_as_cfg_targets() -> None:
    mg = _read("memguard.c")
    allow = _body(mg, "static int mg_allow_call_targets(")
    for target in ("memguard_veh", "mg_continue_handler", "mg_add_veh_keep_guard_first",
                   "mg_add_vch_keep_guard_first", "mg_get_proc_address",
                   "mg_sweep_worker"):
        assert f"(uintptr_t)(void *){target}" in allow
    assert "!policy.EnableControlFlowGuard" in allow
    install = _body(mg, "int memguard_install(")
    assert "mg_allow_call_targets() != 0" in install


# ---- flags -------------------------------------------------------------------


def test_new_flags_agree_across_c_and_python() -> None:
    header = _read("pack_info.h")
    assert _define(header, "LETHE_FLAG_MEMGUARD_EVICT") == container.FLAG_MEMGUARD_EVICT == 0x400
    assert _define(header, "LETHE_FLAG_MEMGUARD_BIND") == container.FLAG_MEMGUARD_BIND == 0x800
    others = [v for k, v in vars(container).items()
              if k.startswith("FLAG_") and isinstance(v, int)
              and k not in ("FLAG_MEMGUARD_EVICT", "FLAG_MEMGUARD_BIND")]
    for bit in (container.FLAG_MEMGUARD_EVICT, container.FLAG_MEMGUARD_BIND):
        assert all(bit & other == 0 for other in others)


def test_loader_accepts_the_flags_only_with_memory_guard() -> None:
    loader = _read("pe_loader.c")
    assert "LETHE_FLAG_MEMGUARD_EVICT |" in loader
    assert "LETHE_FLAG_MEMGUARD_BIND))" in loader
    assert ("(cpi->flags & (LETHE_FLAG_MEMGUARD_EVICT | LETHE_FLAG_MEMGUARD_BIND)) &&\n"
            "        !(cpi->flags & LETHE_FLAG_MEMGUARD)") in loader.replace("\r\n", "\n")


def _parsed():
    return SimpleNamespace(
        is_dll=False, requires_paged_vm=False, sections=[], imports=[], tls=None,
        pdata_count=0, pdata_rva=0, reloc_blob=b"", image_base=0x140000000,
        size_of_image=0x2000, oep_rva=0x1000, load_config=None, rsrc_rva=0,
        rsrc_bytes=b"")


def test_payload_sets_the_flags_and_requires_memory_guard() -> None:
    art = payload.build_payload(_parsed(), SimpleNamespace(
        memory_guard=True, memory_guard_evict=True, memory_guard_bind=True))
    assert art.flags & container.FLAG_MEMGUARD_EVICT
    assert art.flags & container.FLAG_MEMGUARD_BIND
    plain = payload.build_payload(_parsed(), SimpleNamespace(memory_guard=True))
    assert not plain.flags & (container.FLAG_MEMGUARD_EVICT | container.FLAG_MEMGUARD_BIND)
    for option in ("memory_guard_evict", "memory_guard_bind"):
        with pytest.raises(ValueError, match="require memory_guard"):
            payload.build_payload(_parsed(), SimpleNamespace(**{option: True}))


def test_defaults_stay_off_and_report_accepts_the_bits() -> None:
    assert orchestrator.PackOptions().memory_guard_evict is False
    assert orchestrator.PackOptions().memory_guard_bind is False
    args = lethe.build_parser().parse_args(["input.exe"])
    assert args.memory_guard_evict is False and args.memory_guard_bind is False
    args = lethe.build_parser().parse_args(
        ["input.exe", "--memory-guard", "--memory-guard-evict", "--memory-guard-bind"])
    assert args.memory_guard_evict and args.memory_guard_bind
    import inspect
    src = inspect.getsource(report._candidate_is_live)
    allowed = src[src.index("allowed_flags"):src.index("if info.flags & ~allowed_flags")]
    assert "container.FLAG_MEMGUARD_EVICT" in allowed
    assert "container.FLAG_MEMGUARD_BIND" in allowed
