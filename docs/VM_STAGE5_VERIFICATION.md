# VM Stage 5 red-team verification

This document records an adversarial re-check of the block-envelope Daedalus VM.
It deliberately separates three threat models:

- the old RT-8/RR-4 tracer, which assumed one shared dispatch, fixed
  `DaedalusVM` offsets, and resident plaintext pages;
- a modern local debugger that can use hardware breakpoints and scan the
  unpacked process;
- owner-assisted checks, used only to prove implementation invariants that a
  pure attacker cannot see directly (seed derivation, layout, and env-folded
  AEAD behavior).

The result is intentionally not "tracing is impossible."  The redesign removes
the old free full-program capture and the fixed-offset tracer contract.  A
patient local debugger can still observe each block at its fault-in boundary.
The measured residual is per-block, not per-program.

## Commands run

```powershell
cmake --build stub/build --config Release
<repo>/.venv/Scripts/python.exe -m pytest `
  tests/test_lifter_win64_thunk.py -q --basetemp=.pv1
LETHE_RUN_NATIVE_VM_CORPUS=1 LETHE_ENABLE_EXPERIMENTAL_VIRTUALIZATION=1 `
  <repo>/.venv/Scripts/python.exe -m pytest `
  tests/test_native_virtualization_corpus.py -q --basetemp=.pv2
<repo>/.venv/Scripts/python.exe -m pytest `
  tests/test_block_envelope.py -q --basetemp=.pv3
ctest --test-dir stub/build -C Release -R '^LetheEnvKey$' --output-on-failure
<repo>/.venv/Scripts/python.exe `
  tools/vm_stage5_seedproof.py --output .stage5-seedproof.json
<repo>/.venv/Scripts/python.exe `
  tools/vm_stage5_trace.py <packed-owner.exe> <outdir> --max-blocks 256
```

Observed gate results:

- `test_lifter_win64_thunk.py`: **5 passed**; the verbose run included
  `test_generated_thunk_matches_native_leaf[plain|rolling]`, which invokes
  `--negative-entry-child`, `--fail-child`, and `--zero-base-child`.
- `test_native_virtualization_corpus.py`: **1 passed** with both required
  environment gates set.
- `test_block_envelope.py`: **62 passed**.
- `LetheEnvKey`: **passed**.
- `vm_stage5_seedproof.py`: exited **0**, `"incompatible": true`.
- `vm_stage5_trace.py`: see the capture table below.

## Owner corpus used for the runtime attack

The proof target was a temporary block-envelope pack of the native VM corpus.
The six selected corpus routines were virtualized in `blocks-v1` form; the
entry routine stayed native and was given a short sleep so the debugger-side
memory locator could run before the first VM block fault-in.  A second variant
changed only the successful `ExitProcess` status to 42 and produced:

```text
rc=42
narrow=1122334455666634 select=20/29 carry=0000000000000000 bswap=04030201 wide=ce8ece0ece8ecfad fp=6011984964c0bdd6/5fa0
stderr: 0 bytes
```

That run proves the expected stdout and owner-chosen exit code under the block
runtime.  The standard repository gate remains the byte-identical corpus test
above.

## Findings by verification requirement

### 1. Old RT-8/RR-4 tracing recipe: defeated

The unchanged static locator was run against the new block pack:

```powershell
python redteam-runtime/redteam/antidebug/poc/devirt_scripts/vmlocate.py `
  vm_corpus.slow.block.packed.exe --json .stage5-old-vmlocate.json
```

It failed before producing `vm.json`:

```text
RuntimeError: expected one UNMAP table, found ['0x38d70', '0x3a0a0']
```

That is already fatal to the old pipeline: `vmtrace.py` cannot arm its one
hardware execute breakpoint without the single canonical dispatch address from
`vm.json`.  The deeper invariants are also gone:

- there is no central per-instruction fetch to break on;
- the threaded spine duplicates the fetch tail in every fragment;
- `DaedalusVM` field order is generated per build;
- wire opcode numbering and operand masks are per build;
- the old paged cache and resident plaintext page are absent;
- `PC`, `SP`, `VM_CODE`, `VM_LOCALS`, `PC_BLOB`, `PC_PAGE`, and `PC_IDX` no
  longer name a stable production ABI;
- `--force-pages` has no full-program plaintext page to force.

**Verdict: defeated for the unchanged RT-8/RR-4 attack.**

### 2. Adapted local-debugger attack: bounded, not impossible

`tools/vm_stage5_trace.py` is the adapted PoC.  It does not use owner symbols
or fixed `DaedalusVM` field offsets.  It:

1. creates the process under `DEBUG_ONLY_THIS_PROCESS`;
2. clears `PEB.BeingDebugged` and the heap-debug bits in `NtGlobalFlag`;
3. uses an execute breakpoint after the ntdll stub's feature check and spoofs
   ProcessDebugPort, ProcessDebugObjectHandle, and ProcessDebugFlags without an
   INT3/E9 patch;
4. lets the unpacker advance, suspends the worker, and scans executable memory
   for the threaded spine's `mov rcx,rbx; call dvm_spine_step_in` fan-in;
5. follows the first call from `dvm_spine_step_in` to the block fetch path and
   its second call to `dvm_block_cache_open`;
6. breaks at block-fault-in entry and return, and at the AES-GCM call site;
7. derives the fixed `DvmBlockCache` window pointer through the one
   self-referential `spine_window` field, then dumps `window[0:current_size]`.

On the non-anti-debug slow corpus pack the observed run was:

```json
{
  "exit_code": 0,
  "step_in_va": "0x1400247b0",
  "block_open_va": "0x140014970",
  "aes_gcm_va": "0x140014cc4",
  "block_faultins": 110
}
```

Capture accounting:

- 213 resident-window snapshots (before and after each fault-in; intentionally
  includes duplicates);
- 85 distinct block `code_offset` values;
- 77 distinct plaintext hashes;
- 28 distinct block indices touched;
- maximum observed resident plaintext block: **369 bytes**;
- 110 per-block derived key/nonce pairs observed at the AES call site.

The instantaneous residue is still one block in `DvmBlockCache.window`.  The
format bound is at most 64 KiB; this corpus's observed maximum was 369 bytes.
Captured key material is likewise scoped to one block index, not a master key
or full-program key. That holds for a tracer that watches block keys go by.
It does not hold against a memory dump: the VM's master is the pack's master
key, which stays resident while the VM runs, so one dump opens every block,
executed or not (red-team pass 3, R3-M-1, R3-M-2).

The PoC's capture bound should be stated carefully:

- it demonstrates **at most the currently resident plaintext block** at each
  fault-in plus that block's derived key/nonce;
- over time it can accumulate every block that actually executes;
- it did **not** recover nonexecuted blocks, the sealed table, the VM master
  key, or a stable full-program decoder (a memory dump does; see above);
- it did **not** reconstruct the original x64 function or produce a canonical
  full-program trace;
- source-aware lifting, emulation, hypervisors, and hardware tracing remain
  outside the claimed protection boundary.

**Verdict: bounded.**  The strongest demonstrated local-debugger adaptation
captures the live basic block at fault-in and its block-scoped key material;
the old single-breakpoint whole-program capture does not carry over.

### 3. Anti-debug/env-key behavior: defeated for this tracer, proven by ctest

The separate anti-debug-enabled pack was run visibly and then with the PoC's
PEB/NQIP spoofing enabled.  Both runs terminated before the corpus VM output
and before any `dvm_spine_step_in` hit:

```text
exit_code=0
block_faultins=0
captured_blocks=0
stdout: no corpus line
```

The exit status is 0 because the runtime fails closed rather than promising a
specific process status; the important observable is absence of the expected
VM output and zero block fault-ins.

The end-to-end key-fold proof is `ctest -R '^LetheEnvKey$'`, which passed.  Its
harness sets the child's PEB `BeingDebugged` byte, shows the identical sealed
bytes fail authentication, restores the byte, and shows clean execution again.
Envelope-level tests additionally pin that blocks sealed for env word 0 fail
under every nonzero env word.

The PoC did not claim to defeat every anti-debug channel.  Its ntdll execute
breakpoint preserves the `4C 8B D1 B8` stub shape and spoofs all three query
channels, but the anti-debug-enabled target still terminated before VM use.
The most plausible residual cause is the debugger-visible side effects outside
those three channels, including the PoC's own hardware breakpoints and process
state.  The result is reported as a defense success rather than assumed to be
one specific detector.

**Verdict: defeated for this adapted tracer.**  A dirty environment is folded
into block-key derivation and the anti-debug-enabled packed sample did not
yield a block under either visible or spoofed operation.

### 4. Entry authorization and page forcing: defeated/obsolete

The thunk gate was exercised by `test_lifter_win64_thunk.py` (5 passed).  The
native harness's negative child covers both relevant bypasses:

- a fabricated direct `call daedalus_x64_enter_common` must return status 1
  before VM state is built;
- `CreateThread(..., daedalus_x64_enter_common, ...)` must also return status
  1;
- the faulted/zero-base children fast-fail with `0xC0000409`.

These checks passed in the required gate.

The old `--force-pages` technique is obsolete rather than merely refused: the
block VM has no full-program plaintext page and no legacy `pc -> page` cache
shape to redirect.  pc remains semantic state; the fetch window is validated
against the current block extent and changes only through the audited block
fault-in path.

**Verdict: defeated for direct entry, and page forcing is obsolete under
`blocks-v1`.**

### 5. Seed incompatibility: proven

`tools/vm_stage5_seedproof.py` derives two complete build personalities from
independent 32-byte master seeds and assembles `push_imm8 0x2a; halt` under
seed A.  Observed summary:

```json
{
  "seed_a_result": 42,
  "seed_b_decode_error": "DaedalusError: unknown opcode 0xC3 at 0x0000",
  "opcode_wire_same_count": 0,
  "opcode_wire_total": 104,
  "unmap_same_count": 78,
  "unmap_total": 256,
  "operand_masks_equal": false,
  "value_masks_equal": false,
  "layout_equal_offsets_count": 0,
  "layout_fields": 31,
  "x64_fragment_order_equal": false,
  "x64_fragment_same_positions": 1,
  "x64_fragment_count": 104,
  "handler_variants_equal": false,
  "incompatible": true
}
```

For these two seeds, every one of the 104 real opcodes received a different
wire byte; all five operand masks and the resident value encoding differed;
all 31 generated VM layout offsets differed; and the generated x64 fragment
order was different.  The seed-B decoder rejected the seed-A program on its
first wire byte.

**Verdict: proven.**  A decoder/pack for one metamorph seed is incompatible
with the other seed in opcode numbering, operand masks, resident value
encoding, VM layout, and fragment ordering.

## Residual attack surface and limits

The remaining honest capture model is time-bounded:

- one block plaintext at a time while resident;
- block-scoped AES-GCM key/nonce material visible at the decrypt call;
- repeated fault-ins can reveal every *executed* block;
- a debugger can still observe host-register state at native boundaries;
- an emulator/hypervisor or source-aware lifter can go further and remains out
  of scope.

The redesign nevertheless changes the attack economics materially:

- no single dispatch breakpoint exists;
- no old `vm.json` contract exists;
- no fixed VM layout exists;
- no plaintext program page exists;
- a decoder with one build's opcode table and masks hard-coded does not
  decode another build (one that reads them from the file does: red-team
  pass 3, R3-S-1);
- anti-debug-enabled operation stopped the adapted tracer before the first
  block fault-in.

## Files added

- `tools/vm_stage5_trace.py` -- adapted local-debugger block-residue tracer.
- `tools/vm_stage5_seedproof.py` -- two-seed incompatibility proof.

Temporary pack, trace, pytest basetemp, and JSON artifacts were used only for
verification and are not part of the committed design surface.
