# Daedalus VM redesign (RT-8, RR-4) — architecture decisions

This is the design record for the internal VM redesign work list. It exists
because the five stages interlock: the block format chosen in stage 1 decides
what threaded dispatch can do in stage 2, and both decide what per-build
generation means in stage 3. v1 ships nothing of this; the doc is written so
each stage can land without redesigning the previous one.

## What the tracer has, and what each mechanism must cost it

RT-8/RR-4 economics: one hardware execute breakpoint on `dvm_run`'s dispatch
yields every executed instruction's plaintext, the VM state, and the whole
resident plaintext page (including paths that never ran). Page forcing
(pc redirect) and thread entry fill in the rest in minutes. Four hardware
breakpoints exist per thread; INT3 patching is caught by the image measurement
(code-hash key binding), so a tracer that cannot patch code is limited to
four observation points per thread.

The redesign therefore does not need to make tracing impossible — it needs to
push the cost past four observation points that a *pre-written* tracer can use,
and to deny the free captures (resident pages, canonical decode). The accepted
limits, unchanged: an emulator or hypervisor tracer still traces; someone with
the source writes a lifter for one build.

## Decision 1 — block-chained at rest, block-resident at runtime (stage 1)

The paged envelope (AES-GCM per 1 KiB page) is replaced as the production
format for lifted functions and stub programs by a **block envelope**
(canonical layout — both sides build to this exactly):

```
+0   magic[4] = 'DVSB'
+4   u16 version=1, u16 header_size=160
+8   u32 flags
+12  u32 block_count
+16  u32 plaintext_size
+20  u32 max_block_size        (sizes the resident window)
+24  u8 program_id[16]
+40  u8 salt[16]
+56  u8 chain_seed[16]
+72  u32 table_off, +76 u32 table_size, +80 u32 data_off, +84 u32 data_size
+88  u8 table_sha256[32]
+120 u8 metadata_tag[16]
+136..159 reserved zeros      → header_size = 160, canonical table_off = 160
records at table_off, canonical, sorted by code_offset, 28B each:
  {u32 code_offset, u32 plain_size, u32 ct_offset, u8 tag[16]}
ciphertext at data_off; canonical data_off = table_off + table_size
```

Domain bytes: the four existing `dvm_*` markers are reused
(`dvm_meta_info`/`dvm_meta_aad` for the header layer,
`dvm_page_info`/`dvm_page_aad` for the per-block layer). They are per-pack
random and the two envelope formats never coexist in one pack, so a parallel
`dvm_blk_*` marker family would grow the marker struct for no separation
gain. Per-block key+nonce: `HKDF(master, salt, dvm_page_info ‖ program_id ‖
u32le block_index)` → 44B — identical KDF to per-page. Per-block AAD:
`dvm_page_aad ‖ header[0:72] ‖ u32le block_index ‖ u32le plain_size ‖
u32le ct_offset ‖ u32le code_offset`. Metadata tag: AES-256-GCM over empty
plaintext, AAD = `dvm_meta_aad ‖ header[0:160]` with the tag field zeroed.

Per-block key: `HKDF(master, salt, domain ‖ program_id ‖ u32 block_index)` —
same construction as today's per-page keys, so `bytecode_pages.c`'s KDF and
its pinned vectors carry over. The chain seed feeds the execution-time key
chaining below; the table is canonical and SHA-256'd exactly like the page
table, so the tamper tests port.

Runtime geometry replaces the page cache: a one-block window (blocks are
small — tens to hundreds of bytes; the window is sized to the largest block
in the program, stored in the header). Entering a block decrypts it into the
window; leaving the block wipes it. Plaintext resident at any instant is one
basic block, not 1 KiB of unrelated code. Code that never runs is never
decrypted — not by the loader, and not for the tracer.

**Execution-time binding — two mechanisms, kept separate.** A block reached
from two predecessors must decode under ONE key, so the AEAD key itself can
never be path-dependent. The design therefore splits binding into:

1. **Static per-block AEAD keys** (correctness under joins — unchanged above).
2. **A carried tape register** in VM state: at every block exit,
   `tape = rotl-fold(tape, block_index ‖ ct_digest ‖ env_words)`. Tape is
   attestation state, not key material in stage 1 — but stage 4 designates
   *join-free stretches* (single-predecessor paths, computed from the static
   CFG) whose block keys derive as `HKDF(block_key_i, tape ‖ leader)` —
   correct because single-predecessor entry makes tape deterministic.
   Forcing pc into the middle of such a stretch skips the prefix blocks'
   tape accumulation, so the forced block's key cannot be derived.
3. **Uniform env folding** (stage 4): `enter_key(i) = HKDF(block_key_i ‖
   env_vector)` where `env_vector` is the current anti-debug/tamper
   measurement — the same at every block regardless of path, so joins stay
   correct and *any* execution under a detected debugger yields garbage.
   This is the mechanism that closes RR-4: its tracer hides from branches,
   but a folded key has no branch to patch. Its strength is exactly the
   detection strength of the anti-debug layer — which is why anti-debug
   hardening is sequenced with this work.

A v2-style precomputed chain array is also carried for avalanche semantics:
`chain[i]` over ciphertext blocks in static order, verified at entry —
mismatch means ciphertext was patched and every later block faults, even
untouched ones (v2's property, moved to runtime).

**What this defeats in stage 1 alone:** the resident-page capture (nothing
decrypted but the executing block), static inspection of non-executed paths at
runtime, and naive byte-flip patching of ciphertext (chain avalanche + AEAD).
It does not yet defeat the dispatch breakpoint — that is stage 2's job.

## Decision 2 — pc model and jump semantics survive unchanged

Jumps stay absolute u32 offsets into the logical program; the block table is
sorted by code offset, so `pc → block` is a binary search (or a direct-mapped
small cache — programs are small). `ret_stack` keeps storing code offsets.
Every existing behavioral pin — range checks taken or not, HALT contract,
allowlists, step budget — is unchanged because dispatch semantics are
unchanged. The format pins in `test_bytecode_pages.py` /
`test_daedalus_vm_robustness.py` that name the old container move to the new
envelope in the same commit; the semantic pins (fault behavior, KAT-style
derivations where the construction is shared) are preserved deliberately.

## Decision 3 — threaded dispatch as per-handler MASM fragments (stage 2)

MSVC has no computed goto, and `return handler(vm)` tail-chaining is a
correctness-critical reliance on undocumented compiler behavior (if the
sibling call does not optimize, the stack grows one frame per VM
instruction). Both are rejected. The design:

- Handler *semantics* stay in C — the tested bodies for 100+ opcodes are not
  rewritten. Each becomes a `static` function with a uniform signature.
- The dispatch spine is generated MASM: one **fragment per opcode** (~15
  instructions), laid out in per-build order. Each fragment calls its C
  semantic, then performs the decode-and-transfer inline: fetch successor
  bytes, unmap the opcode, index the per-build handler table, `jmp` — never
  `call` — to the next fragment.
- Fetch is inlined per fragment for the flat case (block window is memory —
  no shared fetch helper exists for a breakpoint to live on). The slow paths
  (block entry/decrypt, cross-block windows, faults) are C calls from the
  fragment; they are per-block events, not per-instruction, so they do not
  re-create a per-instruction capture point.

Result: dispatch happens at N distinct sites (N = opcode count in use), one
per fragment, at per-build positions. One breakpoint covers one opcode.
Four breakpoints cover four. There is no shared fetch, no trampoline, no
central loop for the tracer to sit on.

## Decision 4 — per-build generation deepens what exists (stage 3)

The shuffle machinery already varies wire bytes, decoys, handler variants and
program assembly per seed. Stage 3 adds: fragment layout order and padding,
the handler table permutation, operand encoding (a per-build additive/rotate
mask on immediate operands, decoded inline in the fragment), state layout
permutation (DaedalusVM field offsets via generated struct macros), and
encoded guest values (per-build affine mask on push/pop, folded in the
helpers). `--canon` on a second seed then fails by construction: no wire
value equals the canonical opcode anywhere.

**Landed — operand encoding (xor masks).** Every inline operand (jump/call
u32 targets, push immediates, the u8 index operands, the u16 window/offset
operands, the tier-2 fault operands) is XORed with a nonzero per-build,
per-width mask before it enters the wire format; the interpreter XORs it
back off exactly once per consumption (`dvm_dec_*` beside the `dvm_rd_*`
helpers in daedalus_vm.c, ahead of every range check and push). Masks
derive from the build master seed in the `operand-encoding/v1` HKDF domain
family (`daedalus/operand_masks.py`), ship inside
`daedalus_opcodes_shuffled.h/.py` as `DVM_OPMASK_*`/`OPERAND_MASKS`, and
ride the manifest provenance chain as `dvm_operand_masks_sha256` next to
the shuffle seed. Canonical-map harnesses keep nonzero deterministic masks
derived from the canonical layout master (`generate_fragments.py
--opmasks-header` emits `daedalus_opmasks.h`); only genuinely shuffle-off
builds compile the all-zero identity encoding. A decoder written against
one build's format with the masks hard-coded reads wrong targets and
immediates on the next. That is all it does: the masks are constants in the
stub's code and the opcode table is plain data in every packed file, so a
decoder that recovers them from the file (red-team pass 3, R3-S-1, did so
from the bytecode alone) works on every build. The per-build variation gives
each build its own wire format, not secrecy from a static reader. The masks live in the plaintext instruction layer — orthogonal to
the block-envelope AEAD — and xor is bijective per width, so the reference
VM (`RefVM(masks=)`) and the differential suite pin exact agreement.

**Landed — encoded guest values (rotl + xor residency encoding).** Every
slot resident in `vm->stack[]` is stored as
`rotl64(v, DVM_VROT) ^ DVM_VMASK64`, so a memory scan of a live
`DaedalusVM` — the state a dispatch breakpoint hands the tracer — sees no
plaintext operand. `dvm_push` applies the encode and `dvm_pop` removes it
(the only two funnel points); the handlers that read or rewrite slots in
place (the f64 ops, udiv128/sdiv128, lzcnt64, cmpxchg, cpuid, xgetbv,
rep_stos, load128a/store128a, pick) decode on read and re-encode on write
through `dvm_vdec`/`dvm_venc`, preserving each opcode's fault-commit
ordering exactly. The decoy bodies need no change: every one is an
identity transform on whatever word it touches, and identity transforms
are encoding-agnostic. Material derives from the build master seed in the
`value-encoding/v1` domain family (`daedalus/value_masks.py`), ships as
`DVM_VMASK64`/`DVM_VROT` beside `DVM_OPMASK_*` in both generated headers,
and rides the manifest provenance chain as `dvm_value_mask_sha256`.
Canonical-map harnesses get deterministic nonzero material from the
layout master; only genuinely shuffle-off builds compile mask 0 / rot 0,
which folds both helpers to the identity. Construction note: rotl+xor was
chosen over affine multiply — the mask differs per build (it is not
secret: it is in the build's code, see Decision 4), so what remains to deny
is a same-build plaintext scan, and the rotation
(which a pure xor lacks) moves every plaintext bit off its own position at
one cycle; the stronger multiply stays available under a later domain
version if measurement justifies it. The reference VM models the same
encoding under `RefVM(vmask=)` and the differential suite pins agreement;
the underflow harness in `test_lifter_native_fp_runtime.py` now proves
residency itself — the raw words it dumps decode to the expected operands
rather than equalling them.

**Deliberately unencoded in this pass:** `vm->locals`, `vm->args`,
`ret_stack`, and the tier-2 scope/cleanup stacks stay plaintext. `locals`
are the bridge contract — the x64 call-out service, the gpr/flag/XMM
import-export path, and the fault-presentation layer all read and write
them by raw byte offset (no single funnel exists), so encoding them is a
separate, wider audit. `args` are caller-supplied inputs, `ret_stack`
holds code offsets not guest values, and the scope/cleanup stacks hold
u16 scope ids. None carry the operand intermediates this pass targets.

## Decision 5 — entry checks become key inputs, not branches (stage 4)

The bridge (`daedalus_x64_enter_common`) checks its caller: entry must come
through the generated shim's call site, not a thread start — the return
address must land inside the shim's own bytes, and the shim descriptor is
authenticated. Thread-start entry (the tracer's capture path) is refused.

The VM-entry runtime checks (tamperguard's gate, anti-debug state) stop being
branches. Their results fold into decode keys two ways (Decision 1): a
uniform env_vector entering every block key, and env_words accumulating into
the carried tape that join-free stretches are keyed by. A hidden debugger, a
patched check, or a suspended monitor yields wrong key material — and the
affected blocks decode to garbage. There is no branch to patch because the
check output is key material; the tracer cannot fix it up without knowing
what the clean value would have been, and forcing entry mid-program lacks
the accumulated tape. This is what finally closes RR-4's 20-minute tracer
adaptation, insofar as software can close it (limits documented honestly).

## Decision 5 addendum — environment key folding (implemented)

The first half of Decision 5 is implemented: the uniform environment
measurement is key material for every envelope derivation. The tape-keyed
half is deferred — rationale below.

**The measurement.** `antidbg_env_word()` (antidebug.c) returns 0 for a
clean environment and a nonzero bitmask otherwise — bit 0 PEB.BeingDebugged,
bit 1 PEB.NtGlobalFlag, bit 2 debug-channel disagreement, bit 3 ntdll
syscall-stub shape, bit 4 tamperguard heartbeat staleness, bit 5 tamperguard
suspicion at threshold. It is measurement-only, reentrant, and microsecond
cheap.

**The exact wire construction.** Both indexed derivations — per-page and
per-block, python packer and C stub — are now:

```
HKDF-SHA256(master_key, salt,
            dvm_page_info ‖ program_id ‖ u32le(index) ‖ u64le(env_word))
```

expanded to 44 bytes (32 key + 12 nonce). The environment word is the
trailing slot. The packer always seals with `env_word = 0`: a pack is built
for a clean environment, full stop. The header-metadata derivation is
unchanged (`dvm_meta_info ‖ program_id`, no index, no environment word) —
it authenticates the envelope header before any execution decision and is
not part of the enforcement surface. Known-answer pins: the independent
HKDF reproduction in `tests/test_block_envelope.py` fixes the info layout
byte for byte; envelope sha256, key material, and chain values are pinned
in both python envelope suites.

**The consumption.** Every x64 VM entry measures the word once, before the
first key derivation of the run. The sealed entries (`dvm_prepare_paged`,
`dvm_prepare_blocks`) copy it into the page/block cache, and every fault-in
derivation — first entry, mid-execution cache miss, spine step-in —
consumes the cache copy unconditionally. There is no `if` on the value
anywhere in the derivation or execution path: a nonzero measurement simply
derives wrong key material, the GCM open never authenticates, and the
execution faults closed exactly like a corrupted pack. Entry proceeds
identically either way, so there is no abort branch for an attacker to
patch — the check output is key material. The nonzero case additionally
feeds `tamperguard_suspicion_add` once per entry at weight 1 (the
documented low-signal weight, same as the syscall-shape and lateness
channels) so the monitor's ordinary escalation also sees what the keys are
already enforcing.

**What is not folded.** The flat VM context executes plaintext lifted code —
there is nothing to bind, so it carries no fold; its entry still measures
and feeds the scoring, so no execution mode escapes the monitor. The RefVM
is a reference oracle and stays as-is. Unit harnesses that compile
`daedalus_vm.c` resolve an `/alternatename` fallback measuring the constant
clean zero (exactly what their sealed vectors are keyed for); the
behavioral proof links the real `antidebug.c`.

**Proofs.** `stub/tests/daedalus_env_key_test.c` (ctest `LetheEnvKey`) is
the end-to-end behavioral proof: linked against the real measurement, the
parent process executes the vector cleanly in-process, then a child process
sets its own PEB.BeingDebugged byte before touching the VM — the genuine
measurement is nonzero and the identical bytes fault closed, frame
untouched — then restores the byte and executes cleanly again in the same
process. Envelope-level native proofs loop every block/page: sealed for
env 0, every GCM open fails under a nonzero word, a single bit suffices,
and hit/miss semantics are pinned (an authenticated resident page serves
without re-deriving; the next miss derives with whatever the cache carries
and faults closed — sound because the word is fixed per execution).

**Why the tape half is deferred.** The design text also envisaged env_words
accumulating into the carried tape so that join-free stretches would be
keyed by it. That half is deliberately not in this change. The chain + tape
already binds execution flow (which blocks ran, in which order); the
environment word binds the environment, orthogonally. Keying blocks by the
tape reintroduces the multi-predecessor problem the block design explicitly
eliminated — a join block would need one key per incoming path, or the
tape would need a canonical-form rule at joins, and either answer couples
the keying schedule to control-flow analysis the envelope format currently
never performs. The environment fold already closes the tracer adaptation
it was meant to close: a hidden debugger yields wrong keys for every block
from the very first fault-in, with no branch to patch. Tape-keyed blocks
remain available as future hardening if the multi-predecessor question ever
gets a clean answer.

## Integration with the shard-server monitor

This branch grew its own tamper monitor (QPC heartbeat, suspicion scoring,
two-word stop ritual) while `feat/shard-server` grew another (heartbeat gate
with a revive wait, keyed self-check, idle-gated schedule check, load
tolerance, one shared fail-closed path). The integration keeps the
shard-server monitor and memory guard and gives the VM the API it calls:

- `tamperguard_heartbeat_tick/_stale` and `tamperguard_suspicion_add/
  _at_threshold` now live on the shard-server monitor. Staleness reads its
  heartbeat and is true only past the longest wait `tamperguard_vm_gate`
  allows (its loaded deadline). The worker fails closed at the suspicion
  threshold (3), through `lethe_fail_closed`.
- Every VM entry calls `tamperguard_vm_gate()` **before** it measures the
  environment, so a monitor that is merely starved by load is waited out
  instead of being folded into the keys.
- `antidbg_env_word` no longer folds `ANTIDBG_ENV_PEB_NTGLOBALFLAG` (the heap
  bits outlive a detached debugger and follow heap-debugging settings, the
  reason the red-team lane removed the check) or
  `ANTIDBG_ENV_NTDLL_SYSCALL_SHAPE` (security products hook those stubs on
  clean machines). Their bits stay reserved. In the key, a false positive is
  every virtualized call failing with nothing to tune.
- The stub-shape suspicion weight is 0 for the same reason: at weight 1 the
  battery reached the threshold in three ticks on such a machine.
- The install self-test is this branch's integrity-MAC KAT (`tg_kat`), since
  the markers now carry it instead of the CRC vector.
- `ProcessDebugFlags` is sticky after a `DEBUG_ONLY_THIS_PROCESS` launch, so
  on its own it no longer counts as "debugged" or as a channel disagreement.
  It only corroborates the debug port or object. Native test
  `test_detach_at_loader_breakpoint_runs_normally` caught this (exit 13
  instead of 42 after a detach at the loader breakpoint).
- All three x64 entries, `daedalus_vm_exec_x64_blocks` included (it had no
  wait), finish through `dvm_exec_result(rc, env_word)`. A failed call first
  waits for a fail-closed already under way. A failure under a nonzero
  environment word is the detection itself, so it ends through
  `lethe_fail_closed` with exit 13 and a reason, not the shim's
  `0xC0000409`.
- The monitor reads the OEP thread's debug registers through this branch's
  private pool (suspend, read, resume) instead of the shard-server reader.
  The pool's resume failure goes through `lethe_fail_closed`.

Not carried over: the QPC heartbeat, the lateness weight (the idle-gated
schedule check covers that evidence without the load false positive) and the
two-word stop ritual (the `g_tg_stopping` check already makes an outside
`SetEvent` fail closed; native test `test_stop_event_signalled_from_outside_fails_closed`).

## Costs measured (finalization slice A)

Measured on the development host (Windows 11 build 26200, Ryzen 7 5800X,
Visual Studio 2022 x64 Release). The owner corpus is the six-function
fixture built by `tests/test_native_virtualization_corpus.py`; the packed
stub was `stub/build/Release/lethe_stub_x64.dll` (build seed
`cca8d0a0314d0b67e5c0e001c9d218579796f210588acad9255f03ee1f87e39b`). Timing
uses `PackResult.elapsed_ms` for packing and process wall time for running.
The temporary measurement driver called `orchestrator.pack_file` on the
corpus with `use_block_vm=False` and `True`, three interleaved runs per
format, then executed each output five times. The microbenchmark is the
`tools/bench/bench_vm_exe.py` fixture packed through the same production
path; its correctness accumulator matched native on both formats.

### Packing and size

| metric | paged (`DVPG`) | block (`DVSB`) | block - paged |
|---|---:|---:|---:|
| pack `elapsed_ms`, 3-run median | 62.514 ms | 63.610 ms | +1.096 ms (+1.8%) |
| raw `elapsed_ms` runs | 76.802 / 62.416 / 62.514 | 63.610 / 63.346 / 67.507 | — |
| packed output bytes | 241,152 | 243,200 | +2,048 (+0.849% of paged output) |

Both outputs pack the same corpus source and stub; the +2,048-byte file
delta is attributable to the block format. PE section/file alignment rounds
the raw envelope growth up, so the file-level delta is larger than the sum
of per-block record bytes alone.

### Runtime

Corpus process wall time (median of five) was 8.532 ms paged and 8.083 ms
block. The corpus is too small for process wall time to separate VM cost
from loader noise; the native-call benchmark below is the useful number.
All medians are nanoseconds per virtualized-function call.

| routine | native | paged | block | block / paged |
|---|---:|---:|---:|---:|
| `vmb_leaf` | 1.05 | 11,853.5 | 23,104.2 | 1.95x |
| `vmb_loop`, 16 iterations | 10.2 | 22,240.2 | 213,929.4 | 9.62x |
| `vmb_loop`, 1024 iterations | 635.0 | 690,665.0 | 12,300,670.0 | 17.81x |
| `vmb_mix` | 2.3 | 17,279.6 | 65,941.6 | 3.82x |

Medians pool every internal repetition sample of three executions per
binary; the correctness accumulator `81296f57ab1da5c` was identical for
native, paged, and block. Repeat runs drift by roughly ±10% with system
load; the ratios are the stable part.

Subtracting the 16- and 1024-iteration loop calls gives 0.62 ns/native
iteration, 663.12 ns/paged iteration, and 11,990.81 ns/block iteration —
132.62 ns and 2,398.16 ns per lifted x64 instruction respectively. No
shipped harness isolates `dvm_block_step_in`, so 11.328 µs/iteration is the
measured upper bound for the block/spine path over the paged legacy loop in
this fixture, not a pure crypto number. A block fault-in still costs one
HKDF-SHA256 expansion to 44 bytes, one AES-256-GCM open of at most the
64 KiB resident window, one chain-link verification, and the tape fold;
blocks smaller than the window cost proportionally less.

### Envelope overhead

For plaintext code size `C` split into `N` blocks, canonical `DVSB` size is
`160 + 28N + C` bytes and therefore `160 + 28N` bytes of envelope overhead:
160-byte header (including its 16-byte metadata tag), one 28-byte record per
block (12 bytes of geometry + 16-byte AEAD tag), and ciphertext exactly `C`
bytes. Per-block HKDF+GCM cost is a runtime cost; it does not add bytes
beyond the per-record tag.

### CPU requirements

The redesign adds no new CPU feature requirement. The generated spine uses
ordinary x64 integer/control-flow instructions plus `endbr64`; `endbr64` is
a NOP where CET is absent, and `/CETCOMPAT` metadata remains optional as
before. The SSE2 scalar-double opcode leaves already required the x64
baseline's SSE2. Crypto acceleration remains runtime-selected AES-NI /
PCLMULQDQ and SHA-NI with the portable fallback; no new CPUID gate exists.

## Test plan per stage

Every stage: `test_daedalus_vm_robustness.py`, `test_bytecode_pages.py` (as
renamed/extended for the block envelope), the lifter suite, native VM tests
with `LETHE_NATIVE_STUB_PATH`, and the crypto KAT (derive_key runs on the VM
on every unpack). Stage 5 adds the tracer scripts — `vmtrace.py` (first red
team) and `vmtrace_stealth.py` (runtime red team) — which must fail to
produce a usable trace, `--canon` failure on a second seed, forcing/thread
entry refusal, and the owner sample at exit 42 with everything on.

## Decision 3 addendum — stage 2 fragment architecture (implementation spec)

Worked out against the real constraints before implementation; this is the
spec stage 2 builds to.

**No computed goto, no tail-call reliance.** The spine is MASM — not because
of preference but because MSVC cannot express indirect threading in C without
relying on sibling-call optimization, which is not contractual. Handler
semantics stay in C; only decode-and-transfer lives in asm.

**Generated, not handwritten.** Even stage 2's fixed-layout fragments number
100+ (one per opcode). They are mechanical, so `daedalus/generate_fragments.py`
emits `daedalus_fragments.asm` at build time beside the shuffle/progen
custom commands. Stage 3 then permutes layout/padding/encodings through the
same generator — the infrastructure is shared.

**Register discipline inside the spine** (asm-internal, invisible to C):
- `rbx` = `DaedalusVM *vm` (or the arch-appropriate nonvolatile)
- `rsi` = window pointer to the current instruction's first byte (valid at
  fragment entry, maintained by the dispatch tail)
- C semantic signature: `void dvm_op_X(DaedalusVM *vm, const uint8_t *ip)`
  where ip points at the opcode byte; operands live at ip+1

**Dispatch tail** — duplicated inline at the end of every fragment, ~25
instructions. Given `vm->pc` pointing at the next opcode byte in code-offset
terms:
1. compare pc against resident block extent (`cache.window` + tracked
   `[blk_start, blk_end)`) — a miss calls the C step-in helper
   (`dvm_block_step_in`: binary search, GCM fault-in, chain verify, tape
   fold, watchdog bookkeeping for cross-block transitions); on return,
   residency holds and the tail restarts
2. read opcode byte at `window + (pc - blk_start)` into a scratch reg
3. unmap through `DVM_OPCODE_UNMAP` (or the stage-3 per-build decode)
4. length = `dvm_fetch_length[canonical]`; verify `pc + len <= blk_end` —
   else fault (block edges are hard, same rule as the stage-1 loop)
5. `rsi = window + (pc - blk_start)`; `vm->pc += len`
6. `jmp qword ptr [handler_table + canonical*8]` — never `call`

**The allowlist becomes the table.** Entries for opcodes illegal in the
program's context point at shared fault fragments; there is no runtime
allowlist branch in the tail. Decoy entries point at no-op fragments.
`DVM_MAX_STEPS` for the stub context is a counter increment + compare in
the tail of stub-context builds (two instructions — measured in the cost
report).

**CET/CFG.** Every fragment entry starts `endbr64` — the stub declares
`/CETCOMPAT` and the indirect jmp targets must be branch targets the same
way the x64 bridge entries are. CFG instrumentation is already disabled for
the measurement binding, so intra-stub indirect jmps need no target
registration beyond what the load-config recipe already covers — VERIFY
this in stage 2 against `register_load_config_targets` rather than
assuming.

**Semantic extraction is phase A.** Before the spine exists, handlers are
mechanically extracted from the `dvm_run` switch into `static` functions
with the uniform signature, called from the same switch — a pure refactor
with zero behavioral delta, gated by the full VM suite. Phase B replaces
the switch with the spine for real. The flattening means `dvm_run`'s loop
body becomes: (block-context fetch primes rsi/pc once) then `jmp` into the
table — the loop never regains control.

**What one breakpoint now buys the tracer.** Dispatch happens at N distinct
tail sites (N ≈ opcodes in use), positions per-build. One DR covers one
fragment — the opcodes that fragment handles — not the trace. Four DRs
cover four. There is no shared fetch: the hot path is inline in every tail,
and `dvm_block_step_in` fires per-block, not per-instruction, so breaking
it captures block transitions, not instruction plaintext.

## Decision 3 addendum 2 — spine choreography (exact)

Written before implementation; phase B builds to this.

**Semantic contract — unchanged, no migration.** The extracted semantics
advance or overwrite `vm->pc` exactly as the legacy switch did, and the
spine tail NEVER advances pc. The tail computes `fetch_length[canonical]`
only to validate `pc + len` against the resident extent (a spanning
instruction faults as a malformed encoding). This is deliberate: fault
presentation and guest-fault resume (REP_STOS element retries, the x64 EH
machinery's continue handler) depend on `vm->pc` pointing at the faulting
instruction — a pre-advancing dispatcher would resume at the wrong
instruction, and compare-based advance detection breaks on jmp-to-self.
Since semantics already own pc correctly in every case (verified in the
code: only absolute overwrites and static-length advances exist), the
threaded design adopts the contract as-is: semantics return `0` continue,
positive halt-status (HALT only, direct legacy encoding), negative fault.

**Register discipline (spine-internal, x64):**
- `rbx` = `DaedalusVM *vm` — nonvolatile, saved in the entry trampoline
- `rsi` = window pointer to the current instruction's opcode byte, valid
  at fragment entry, maintained by the dispatching tail
- `r12d` = step counter, `r13d` = step budget (stub-context family only)
- semantic ABI: `int dvm_op_X(DaedalusVM *vm /*rcx*/, const uint8_t *ip /*rdx*/)`
  — normal Win64 calls with shadow space; rsp is constant across the spine

**New VM fields:** `spine_window` (u8* resident plaintext base),
`spine_base` (u32 code offset of window[0]), `spine_end` (u32 exclusive),
`spine_table` (u64* fragment table for the context). Flat mode initializes
window=code, base=0, end=code_size once and never misses; block mode
updates them on every fault-in. The tail is mode-agnostic through these
fields — but the FAMILIES are specialized anyway because of the watchdog
(see below), so mode checks cost nothing extra.

**VM state layout is generated too.** `daedalus/vm_layout.py` groups the
unconditional `DaedalusVM` fields by alignment, permutes group and member
order under the `state-layout/v1` metamorph domain, and inserts bounded
padding fields. `daedalus_vm.h` includes that generated body rather than
maintaining a fixed struct, while `generate_fragments.py` emits the
`VM_PC`/`VM_SPINE_*` constants from the same `VmLayout` object; typedef
guards in `daedalus_vm.c` then prove those constants equal `offsetof`.
Configuration-gated caches stay behind the unconditional core, so one spine
binary remains valid with or without paged/block/rolling state. Canonical
harnesses use the same generator and a deterministic canonical seed; they
pin only `stack` at offset 0 for the existing underflow box probe, while
production layouts permute it too.

**Dispatch tail** (duplicated at the end of every fragment, after the
semantic call):

```
    test eax, eax
    js   FAULT_FRAGMENT          ; negative: semantic faulted
    jnz  HALT_FRAGMENT           ; positive: halt-exit
    mov  eax, [rbx + VM_PC]
    cmp  eax, [rbx + VM_SPINE_BASE]
    jb   STEP_IN
    cmp  eax, [rbx + VM_SPINE_END]
    jae  STEP_IN                 ; boundary or miss: per-block slow path
    mov  rcx, [rbx + VM_SPINE_WINDOW]
    mov  edx, eax
    sub  edx, [rbx + VM_SPINE_BASE]
    lea  rsi, [rcx + rdx]        ; ip for the next semantic
    movzx r8d, byte [rcx + rdx]  ; wire opcode byte
    movzx r8d, byte [DVM_OPCODE_UNMAP + r8]
    movzx r9d, byte [DVM_FETCH_LEN + r8]
    lea  r10d, [eax + r9d]
    cmp  r10d, [rbx + VM_SPINE_END]
    ja   FAULT_FRAGMENT          ; instruction spans a block edge
    ; (no pc write — the semantic advances or overwrites pc itself)
    mov  r11, [rbx + VM_SPINE_TABLE]
    jmp  qword [r11 + r8*8]      ; threaded — never call
```

STEP_IN is a C helper (`int dvm_spine_step_in(DaedalusVM*)`): binary-search
the block table, GCM fault-in, chain verify, tape fold, update the three
spine fields; returns nonzero on failure (→ FAULT_FRAGMENT). It fires at
block transitions only — there is no per-instruction shared plaintext
touch, which is the point.

**Watchdog: two fragment families, not a runtime branch.** The
stub-context table points at fragments whose tails increment+compare
r12d/r13d before decode; the x64-context table points at tails without it
(guest loops are unbounded by design). Families are also mode-specialized:
stub programs are flat, lifted programs are block-sealed — the step-in
helper branches on `vm->blocks` internally either way.

**The allowlist is the table.** Table entries for opcodes illegal in the
context point at FAULT_FRAGMENT; no allowlist compare exists in the tail.
Decoys point at a no-op fragment. Reserved opcodes fault the same way.

**Entry trampoline** (`dvm_spine_enter` in the generated asm, exported to
C): save nonvolatiles; rbx=vm; load r12d/r13d for the stub family;
jump into a fresh tail expansion for the first instruction (control never
returns here except via the exit fragments). **Exit fragments** (fault /
halt): restore nonvolatiles, `ret` to the C exec wrapper, which reads the
outcome from vm state exactly as today.

**endbr64 everywhere.** Every fragment entry starts `endbr64`; the stub is
/CETCOMPAT and every indirect jmp target must be a valid branch target.
CFG registration is not needed for intra-module jumps (instrumentation is
disabled for measurement), but VERIFY against register_load_config_targets
during implementation rather than assuming.

**Linkage.** Semantics move to `stub/src/daedalus_vm_ops.c` (non-static,
internal header `daedalus_vm_ops.h`) — the asm needs real symbols, and the
move also sets up stage 3's per-build variant generation. `daedalus_vm.c`
keeps state, fetch, exec entries, legacy paths.

**Coverage note.** The spine serves flat (stub programs) and block (lifted
functions) modes. Paged/rolling stay on the legacy loop behind their
defines as test scaffolding; production migrates to blocks, and the legacy
loop's production use is deleted in the same pass that flips the default.

**Finalization decision (slice A).** The default flip has now landed:
`PackOptions.use_block_vm` defaults to True and the CLI exposes
`--virtualize-paged` as the escape hatch. The measured cost above is the
price: block dispatch plus fault-in is ~18x the paged legacy loop on tight
loops (12.0 us vs 663 ns per iteration of the 5-instruction benchmark
loop). That cost is inherent to one-block residency — a loop body crosses
basic-block boundaries every iteration — not an implementation accident,
and it is accepted: virtualization is an opt-in hardening feature, callers
select functions deliberately, and `--virtualize-paged` remains for
hot-loop selections where the cost is prohibitive. Because the paged
envelope remains a supported compatibility format rather than test
scaffolding, the legacy loop's production use is **not** deleted in this
pass; its deletion is deferred until the paged format itself is retired.
