"""Pin the production bytecode page size (owner decision, round 2).

Selected-function bytecode is sealed in 1 KiB authenticated pages. Measured
with tools/bench/bench_vm_exe.py on real lifted x64 routines, 1 KiB keeps a
typical lifted loop body inside one page (5-instruction loop: 4,018 ns per
iteration at 256 B vs 472 ns at 1 KiB) at about 2% more cost per page open.
The trade-off is plaintext residency: one decrypted 1 KiB page per running VM
call instead of 256 B. Changing the size is a security/performance decision,
so it must be made here deliberately.
"""
from __future__ import annotations

from packer import bytecode_pages, virtualize


def test_production_page_size_is_the_measured_1kib_choice() -> None:
    size = virtualize._PAGED_PROGRAM_SIZE
    assert size == 1024
    assert size & (size - 1) == 0
    assert bytecode_pages.MIN_PAGE_SIZE <= size <= bytecode_pages.MAX_PAGE_SIZE


def test_page_size_keeps_large_programs_within_the_page_count_limit() -> None:
    # page_count <= MAX_PAGE_COUNT, so the largest sealable program grows with
    # the page size: 1 MiB at 256 B pages, 4 MiB at 1 KiB pages.
    assert virtualize._PAGED_PROGRAM_SIZE * bytecode_pages.MAX_PAGE_COUNT == 4 << 20
    envelope = bytecode_pages.seal_program(
        bytes(3000), bytes(32), program_id=bytes(16),
        page_size=virtualize._PAGED_PROGRAM_SIZE, salt=bytes(16))
    view = bytecode_pages.parse_envelope(envelope)
    assert view.page_size == 1024 and view.page_count == 3
    assert bytecode_pages.open_program(envelope, bytes(32)) == bytes(3000)
