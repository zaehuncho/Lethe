"""Pre-existing-thread TLS seeding enumerates threads with a process snapshot.

The toolhelp snapshot walks every thread on the machine (about 6 us per
thread, 48-55 ms on a host with ~9,000 threads). PssCaptureSnapshot with
PSS_CAPTURE_THREADS is a documented kernel32 API (Windows 8.1+) that
enumerates only this process. The loader tries it first and keeps toolhelp
as the fallback. The native proof is the DLL pre-existing-thread case
(`dll.tls.preexisting`) in tests/roundtrip.ps1 and tests/production_corpus.ps1.
"""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOADER = (ROOT / "stub" / "src" / "pe_loader.c").read_text(encoding="utf-8")


def _function(source: str, start: str, end: str) -> str:
    return source[source.index(start):source.index(end, source.index(start))]


def test_process_snapshot_is_tried_before_toolhelp() -> None:
    existing = _function(LOADER, "static void tls_initialize_existing_threads(",
                         "static void tls_invoke_callbacks(")
    first = existing.index("tls_seed_threads_from_process_snapshot(")
    fallback = existing.index("CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)")
    assert first < fallback
    # The template is staged before either walk and wiped on every exit.
    assert existing.index("tls_copy_template_to_storage(staged, recipe);") < first
    assert existing.count("pl_zero(staged, sizeof(staged));") == 4


def test_process_snapshot_walk_is_documented_and_fails_over() -> None:
    walk = _function(LOADER, "static int tls_seed_threads_from_process_snapshot(",
                     "static void tls_initialize_existing_threads(")
    for api in ("PssCaptureSnapshot", "PssWalkMarkerCreate", "PssWalkSnapshot",
                "PssWalkMarkerFree", "PssFreeSnapshot"):
        assert f'"{api}"' in walk
    assert 'GetModuleHandleW(L"kernel32.dll")' in walk
    assert '"NtGetNextThread"' not in LOADER                # never resolved
    assert "PSS_CAPTURE_THREADS, 0, &snapshot" in walk      # no VA clone, no contexts
    assert "PSS_THREAD_FLAGS_TERMINATED" in walk
    assert "entry.ThreadId == current_thread_id" in walk
    # Only a walk that reached the end counts; anything else falls back.
    assert "return rc == ERROR_NO_MORE_ITEMS ? 0 : 1;" in walk


def test_both_walks_seed_through_the_same_idempotent_helper() -> None:
    helper = _function(LOADER, "static void tls_seed_thread_id(",
                       "typedef DWORD (WINAPI *LethePssCaptureSnapshotFn)")
    assert "OpenThread(THREAD_QUERY_INFORMATION, FALSE, thread_id)" in helper
    assert "tls_seed_existing_thread(process, thread, nt_query, staged);" in helper
    seed = _function(LOADER, "static void tls_seed_existing_thread(HANDLE process, HANDLE thread,\n"
                     "                                     LetheNtQueryInformationThreadFn nt_query,\n"
                     "                                     const uint8_t *staged)\n{",
                     "static void tls_invoke_callbacks(")
    # A thread whose anchor is already initialized is never rewritten, which
    # makes a toolhelp fallback after a partial process-snapshot walk safe.
    assert "existing_state.initialized)\n        return;" in seed
