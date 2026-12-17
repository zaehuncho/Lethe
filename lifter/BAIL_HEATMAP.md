# Bail Heatmap — `OrionNative.exe`

Source: `tools/virtualization_report.py <exe> --format json` over a private
production target (`OrionNative.exe`, 3,634,176 bytes, SHA-256
`93C7915E807A2C48EC9823FEA7FB0257BB353D41507004537C4511FF31783F69`, the
newest local build on 2026-11-16). The earlier version of this file was taken
on a different build (4,874 candidates) and is superseded.

4,950 candidates (4,949 `.pdata` runtime functions + 1 export without a range).

| | before (`hardening/native` d81c888) | after (lane/virt-coverage) |
|---|---|---|
| liftable | 4 | 1,008 |
| liftable with a passing direct-control proof (starter manifest) | 0 | 1,008 |
| global direct-control analysis | rejected: undecodable runtime function at RVA 0x1CD7C | passed |
| liftable functions using native call-outs | n/a | 1,004 |

## Rejections after this lane, ranked

| Rank | Bucket | Functions | % of 3,942 |
|---|---|---|---|
| 1 | exception_bearing EHANDLER\|UHANDLER | 2,054 | 52.1% |
| 2 | exception_bearing UHANDLER | 974 | 24.7% |
| 3 | exception_bearing CHAININFO | 597 | 15.1% |
| 4 | JMP/Jcc leaves the declared extent (tail jump, or jump into a chained fragment) | 170 | 4.3% |
| 5 | indirect `jmp` in the extent (switch dispatch / `jmp [rip+disp]` tail call) | 38 | 1.0% |
| 6 | SIMD/FP (`movups` 26, `xorps` 14, `movsd` 8, `movaps` 6, `movdqa` 2, `movd` 2, `subsd` 1, `vmovd` 1) | 60 | 1.5% |
| 7 | extent does not end in RET / in-extent JMP / INT3-after-CALL (falls into a chained fragment) | 18 | 0.5% |
| 8 | 64-bit DIV/IDIV | 4 | 0.1% |
| 9 | untracked stack-pointer write (dynamic alignment / alloca) | 4 | 0.1% |
| 10 | LOCK / atomic memory forms (`lock inc`, `lock xadd`, memory `xchg`) | 6 | 0.2% |
| 11 | guest frame deeper than the 0x800-byte reservation (0xCB8) | 4 | 0.1% |
| 12 | other (unsupported control flow 3, EHANDLER-only 3, gs: segment 2, recursion 1, `bsr` 1, `cpuid` 1, export without range 1, too small 1) | 13 | 0.3% |

Rejections before this lane (same binary): exception_bearing 3,628;
cross-extent CALL 537; indirect CALL 522; branch target "not an instruction
boundary" 170 (all of them were really jumps *leaving* the extent; the message
now says so); does not end in RET 43; indirect jmp 38; SIMD 4; other 4.

## What unlocked the 1,004

* Direct `call rel32` out of the extent and `call qword ptr [rip+disp]` (every
  indirect call in the non-EH set of this binary has that form, all through
  `.rdata` slots) lift to native call-outs (`lifter/README.md` Cut 12).
* INT3 padding after a no-return CALL now closes an extent (33 functions).
* The global direct-control proof decodes the six runtime functions with
  MSVC switch tables embedded in their range (recursive descent, table sizes
  proven by the bounds check, every byte explained) instead of rejecting the
  whole binary.

## What would unlock the most next

1. **Exception-bearing functions (3,628, 92% of what is left).** The call-out
   machine frame + retained source RUNTIME_FUNCTION already present the
   original function to the unwinder; UHANDLER-only C++ frames (974) are the
   next step (`lifter/EXCEPTION_FRAME_DESIGN.md` §11.3).
2. **Tail jumps and chained fragments (170 + 18).** 81 are `jmp` to another
   function (64 of them to one no-`.pdata` thunk at RVA 0x1C9230); the rest jump
   into CHAININFO fragments of the same function, which needs multi-range
   selection.
3. **Scalar SSE moves (60).** Mostly `movups`/`xorps` struct copies/zeroing.

## Round 2 (r2/vm, 2026-11-16): same binary

| | lane/virt-coverage | r2/vm |
|---|---|---|
| liftable (all with a passing direct-control gate) | 1,008 | 3,307 |
| of which carry a language handler (Tier 1) | 0 | 2,191 (GS_EH4 1,098, FH4 840, GS 253) |
| default selection (`tools/virtualization_select.py`) | n/a | 3,255 functions, 11.6 MB bytecode, 13.2 MB sealed (256-byte pages) |

Rejections after r2, ranked (1,643):

| Rank | Bucket | Functions |
|---|---|---|
| 1 | CHAININFO fragment records (lifted only with their primary: not done) | 597 |
| 2 | `lock xadd` (atomic refcounts; needs an atomic VM opcode) | 208 |
| 3 | SSE scalar/vector moves (`movsd` 162, `xorps` 80, `movd` 66, `movaps` 61, `movups` 55, `movdqa` 11) | 435 |
| 4 | Jcc into a chained fragment of the same function | 158 |
| 5 | guest frame 0x848..0xF98 bytes (> 2 KB bridge reservation) | 107 |
| 6 | native call returns into an epilogue of a handler-bearing function | 37 |
| 7 | LOCK inc/dec, `xchg` with memory | 23 |
| 8 | extent falls into a chained fragment | 19 |
| 9 | recursion 7, untracked RSP 6, invalid decode 6, 64-bit DIV 5, `lzcnt` 4, other | ~40 |
| 10 | handler can resume in the function (try/catch 3, `__except` 3), `RtlCaptureContext` call 2 | 8 |

## Round 3 (main b546547, 2026-12-04): new build

The round-1/2 binary is no longer on disk. Round 3 measures
`OrionNative.exe` 3,634,176 bytes, SHA-256
`84328D70C6DBAF79261B54FCB75FF657A8CDA81A80D3B29BB4A3CC3F339B69AE`, with the
same report run twice: at `530c696` (before XMM moves, atomic RMW opcodes, the
doubled guest-frame headroom and multi-range chained fragments) and at
`b546547`. Chained fragments are now one candidate with their primary, so the
candidate count drops.

| | `530c696` | `b546547` |
|---|---|---|
| candidates | 4,895 | 4,328 |
| liftable (all pass the direct-control proof) | 3,523 (72.0%) | 3,693 (85.3%) |
| of which carry a language handler | 2,514 | 2,598 |
| liftable bytes | 1,255,487 | 1,329,489 |
| rejected | 1,372 | 635 |

Rejections at `b546547`, ranked by the first blocker each function hits (a
function can hold more than one, so unlocking a bucket is an upper bound):

| Rank | Bucket | Functions |
|---|---|---|
| 1 | `movsd` with a memory operand (load or store of a scalar double; register form is supported) | 339 |
| 2 | native call returns into an epilogue of a handler-bearing function | 132 |
| 3 | `cvtdq2pd` (int32 to double; always exact, no rounding mode) | 81 |
| 4 | `psrldq` (byte shift of a 128-bit lane) | 18 |
| 5 | recursion 8, invalid decode 8, 64-bit DIV/IDIV 6, `comisd` 6, untracked RSP 4, indirect branch 4, `lzcnt` 4, `cvtsi2sd` 4 | 44 |
| 6 | everything else (`rep`, `andps`, `lock` forms, `subsd`, `cvttsd2si`, `cpuid`, `__except`/catch resume 4, `RtlCaptureContext` 1, ...) | 21 |

Every round-2 bucket for CHAININFO (597), Jcc or fall-through into chained
fragments (158 + 19), `lock xadd` (208), deep frames (107) and the non-`movsd`
XMM moves is gone. The epilogue bucket grew from 107 to 132 because grouped
chained fragments now reach that check.

What would unlock the most next:

1. **`movsd` memory forms (339, 53% of what is left).** Same shape as the
   supported `movq xmm, m64` / `movq m64, xmm`: a 64-bit load that zeroes the
   high lane, or a 64-bit store. Cheapest large win.
2. **Call-outs returning into an epilogue (132).** The tombstoned return site
   would make the native unwinder skip the handler. Needs the return address
   presented outside the epilogue (or the epilogue reproduced), see
   `exception_policy.return_starts_epilogue`.
3. **`cvtdq2pd` + `psrldq` (99).** Both exact integer-domain operations; no
   MXCSR rounding to model.

## Round 4 (`movsd` memory forms, 2026-12-04): same binary as round 3

`movsd xmm, m64` (load, high lane zeroed) and `movsd m64, xmm` (low-qword
store) now lift. The string `movsd` (`A5`), `fs:`/`gs:` and 32-bit
addressing still fail closed.

| | `b546547` | `movsd` memory forms |
|---|---|---|
| candidates | 4,328 | 4,328 |
| liftable (all pass the direct-control proof) | 3,693 (85.3%) | 3,806 (87.9%) |
| of which carry a language handler | 2,598 | 2,687 |
| liftable bytes | 1,329,489 | 1,407,438 |
| rejected | 635 | 522 |

Only 113 of the 339 functions came through: most of the rest load a double
in order to do arithmetic on it, so their first blocker is now an SSE2
scalar-FP instruction.

| Rank | Bucket | Functions |
|---|---|---|
| 1 | SSE2 scalar double arithmetic: `comisd` 88, `addsd` 67, `subsd` 31, `mulsd` 17, `ucomisd` 5, `divsd` 2, `maxsd` 1 | 211 |
| 2 | native call returns into an epilogue of a handler-bearing function | 138 |
| 3 | `cvtdq2pd` | 79 |
| 4 | `psrldq` | 18 |
| 5 | recursion 8, invalid decode 8, `xorps` with memory 6, 64-bit DIV/IDIV 6, `cvtsi2sd` 6, `unpcklpd`/`unpckhpd`/`punpcklqdq` 7, untracked RSP 4, indirect branch 4, `lzcnt` 4 | 53 |
| 6 | everything else (`__except`/catch resume 4, `lock` 3, `rep` 2, `andps` 2, `cpuid`, `cvttsd2si`, `RtlCaptureContext`, ...) | 23 |

What would unlock the most next:

1. **Scalar double arithmetic (211, 40% of what is left).** This is the
   `simd_sse2_scalar_fp` track in `EXTENSION_PLAN.md`. `addsd`/`subsd`/
   `mulsd`/`divsd` round under MXCSR.RC and raise MXCSR status flags, and
   `comisd`/`ucomisd` set ZF/PF/CF and differ only in QNaN signalling. The VM
   needs IEEE-754 double opcodes. Executing the host's own SSE2 instruction is
   the cheapest exact route, and the Unicorn oracle already diffs XMM state.
2. **Call-outs returning into an epilogue (138).** Unchanged from round 3.
3. **`cvtdq2pd` + `psrldq` (97).** Still exact integer-domain operations.

## Round 5 (`cvtdq2pd`, `psrldq`/`pslldq`, 2026-12-04): same binary

`psrldq`/`pslldq xmm, imm8` lift as a lane split fixed at lift time.
`cvtdq2pd xmm, xmm/m64` builds each double's bits with integer ops: the
top set bit comes from a five-step binary search, and the exponent and
mantissa follow from it. Every int32 is an exact double, so nothing depends on
MXCSR. Tests compare against Unicorn and against Python's own IEEE encoding.

| | round 4 | round 5 |
|---|---|---|
| liftable (all pass the direct-control proof) | 3,806 (87.9%) | 3,887 (89.8%) |
| of which carry a language handler | 2,687 | 2,759 |
| liftable bytes | 1,407,438 | 1,453,323 |
| rejected | 522 | 441 |

| Rank | Bucket | Functions |
|---|---|---|
| 1 | SSE2 scalar double arithmetic: `comisd` 89, `addsd` 68, `subsd` 32, `mulsd` 22, `ucomisd` 6, `divsd` 6, `maxsd` 1 | 224 |
| 2 | native call returns into an epilogue of a handler-bearing function | 140 |
| 3 | recursion 8, invalid decode 8, `xorps` with memory 6, 64-bit DIV/IDIV 6, `cvtsi2sd` 6, `unpcklpd`/`unpckhpd`/`punpcklqdq` 7, untracked RSP 4, indirect branch 4, `lzcnt` 4, `lock` 4 | 57 |
| 4 | everything else (`__except`/catch resume 4, `rep` 2, `andps` 2, `cpuid`, `cvttsd2si`, `RtlCaptureContext`, ...) | 20 |

Scalar double arithmetic (51% of what is left) and the epilogue bucket (32%)
are now nearly everything. Both are larger pieces of work: IEEE-754 VM
opcodes for the first, and a presented return address outside the epilogue
for the second.

## Round 6 (scalar double, kept return-site epilogues, 2026-12-05): same binary

Two lanes, merged together:

- **SSE2 scalar double.** `addsd`, `subsd`, `mulsd`, `divsd`, `maxsd`,
  `minsd`, `sqrtsd`, `comisd`, `ucomisd`, `cvtsi2sd` and `cvttsd2si` lift to
  twelve VM opcodes. The stub runs the host instruction under the thread's
  live MXCSR, so results and status flags are the CPU's own. The reference
  VM is an exact model held to a hardware recording.
- **Native calls that return into an epilogue.** When a handler-bearing
  function's native call returns to a canonical `add rsp, N; pop ...; ret`
  epilogue, those bytes stay in the image, so the unwinder sees the same
  epilogue it would see natively. On this binary that is 1,546 bytes across
  140 functions. The unwinder's epilogue test is modelled byte for byte and
  compared with `ntdll!RtlVirtualUnwind`.

| | round 5 | round 6 |
|---|---|---|
| liftable (all pass the direct-control proof) | 3,887 (89.8%) | 4,244 (98.1%) |
| of which carry a language handler | 2,759 | 3,091 |
| liftable bytes | 1,453,323 | 1,620,690 |
| rejected | 441 | 84 |

The scalar-double lane alone adds 216 of its bucket's 224 and the epilogue
lane all 140. One more function needed both, so the merged gain is 357. The
other seven stop at a later instruction.

| Rank | Bucket | Functions |
|---|---|---|
| 1 | packed and logical SSE: `andps` 10, `unpcklpd`/`unpckhpd`/`punpcklqdq` 9, `xorps` with memory 8, `sqrtpd` 1, `cvtss2sd` 1 | 29 |
| 2 | integer instructions: 64-bit DIV/IDIV 6, `lzcnt` 4, `lock cmpxchg` 4, `rep stosw` 2, `cpuid` 1 | 17 |
| 3 | control flow the analysis refuses: recursion 8, indirect branch 4, indirect call 2, state bound 2, unsupported control flow 2 | 18 |
| 4 | not code or not provable: invalid decode 8, untracked RSP 4, call alignment 1, export without an exact range 1, `RtlCaptureContext` 1, shorter than five bytes 1 | 16 |
| 5 | `__except` or catch resumes in the function | 4 |

Buckets 1 and 2 (46 functions) are ordinary lifts. Bucket 5 needs the
in-function resume design. Most of bucket 4 can never lift.

The report tool's `--format json` output for this binary is about 1.7 GB and
can fail with `MemoryError` on a loaded machine; these numbers come from the
same discovery call counted in memory.

## Round 7 (128-bit logical operations and qword unpacks, 2026-12-05): same binary

`pand`/`andps`/`andpd`, `por`/`orps`/`orpd`, `pandn`/`andnps`/`andnpd` and
the existing XOR family lift with a register or 128-bit memory source, and so
do `unpcklpd`/`punpcklqdq` and `unpckhpd`/`punpckhqdq`. Each is one or two
integer VM operations per 64-bit lane, with no dependence on MXCSR. The
legacy encodings fault on an unaligned memory operand, so memory sources go
through the VM's aligned 128-bit load, which raises the same fault. Tests
compare with Unicorn and with the instruction's definition.

| | round 6 | round 7 |
|---|---|---|
| liftable (all pass the direct-control proof) | 4,244 (98.1%) | 4,269 (98.6%) |
| of which carry a language handler | 3,091 | 3,109 |
| liftable bytes | 1,620,690 | 1,637,492 |
| rejected | 84 | 59 |

25 of the 27 functions in the bucket came through; one now stops at `paddq`
and one at the epilogue rule for XMM6-XMM15.

| Rank | Bucket | Functions |
|---|---|---|
| 1 | integer instructions that need a new VM opcode: 64-bit DIV/IDIV 6, `lzcnt` 4, `lock cmpxchg` 4, `rep stosw` 2, `cpuid` 1 | 17 |
| 2 | control flow the analysis refuses: recursion 8, indirect branch 4, indirect call 2, state bound 2, unsupported control flow 2 | 18 |
| 3 | not code or not provable: invalid decode 8, untracked RSP 4, call alignment 1, export without an exact range 1, `RtlCaptureContext` 1, shorter than five bytes 1 | 16 |
| 4 | `__except` or catch resumes in the function | 4 |
| 5 | `paddq` 1, `sqrtpd` 1, `cvtss2sd` 1, epilogue return in a function that uses XMM6-XMM15 1 | 4 |

## Round 8 (integer VM opcodes, 2026-12-13): same binary

Thirteen VM opcodes at canonical `0xD0..0xDC` (lifter/README.md, Cut 15)
carry 64-bit DIV/IDIV, LZCNT and 64-bit BSR, CMPXCHG with a memory
destination, CPUID, XGETBV and STOS/REP STOS. Each is checked against
Unicorn and, on the development machine's CPU, against the native
instruction; the #DE and mid-`rep stosw` fault paths are presented as natively.

| | round 7 | round 8 |
|---|---|---|
| liftable (all pass the direct-control proof) | 4,269 (98.6%) | 4,286 (99.0%) |
| rejected | 59 | 42 |

All 17 functions in bucket 1 came through. The four `lzcnt` functions first
stopped at their pre-LZCNT fallback (`bsr rcx, rdx`) and the `cpuid` one at
`xgetbv`; both are lifted now. The remaining 42 are buckets 2-5 of round 7,
unchanged (18 control flow, 16 not code or not provable, 4 resuming handlers,
4 single-instruction leftovers). Counted with
`function_discovery.discover_functions` on the binary in memory, as in round 7.

## Round 9 (single precision, `ptest`, 32-bit `bsr`, bit strings, 2026-12-15)

Measured on `OrionNative.exe` 3,634,176 bytes, SHA-256
`93C7915E807A2C48EC9823FEA7FB0257BB353D41507004537C4511FF31783F69`, which is not
the round-3 build, with `function_discovery.discover_functions` on this branch.
It finds 4,353 candidates, so the totals are not comparable with round 8's
4,328; both columns below are this binary, before and after this round.

New lifts:

* `paddq`/`psubq` (wrapping per 64-bit lane) and `sqrtpd` (the host SQRTSD
  per lane), with integer and existing f64 opcodes only.
* `cvtss2sd` and `cvtsd2ss`/`cvtpd2ps` through two new host-executed opcodes,
  `f32tof64` (0xCC) and `f64tof32` (0xCD). The CPU's own instruction runs
  under the live MXCSR, as for the other f64 opcodes. The float32 models in
  `daedalus_fp` match this CPU on every case of their corpora (every rounding
  mode, DAZ and FTZ, overflow, tininess after rounding, NaN payloads); the
  corpora are kept out of the recorded fixture, whose hash is unchanged.
* 32-bit `bsr` through `bsr32` (0xDD), the host's own `bsr r32` on the full
  register: with a zero source the CPU decides the upper half.
* `movss` (all three forms) and `ptest`, with integer VM operations.
* `bt`/`bts`/`btr`/`btc` on memory with a register bit offset: the signed
  offset addresses a bit string, and the element is found from it; the IP is
  always published, since the access can lie outside any stack window. The
  locked form still bails.

| | before | after |
|---|---|---|
| candidates | 4,353 | 4,353 |
| liftable (all pass the direct-control proof) | 4,297 (98.71%) | 4,301 (98.81%) |
| rejected | 56 | 52 |

The `paddq` and `sqrtpd` functions came through directly. The `cvtss2sd` one
then stopped at `cvtpd2ps` and the `bsr` one at `ptest`, then `btr [rax], edi`;
all four lift now.

| Rank | Bucket | Functions |
|---|---|---|
| 1 | recursion: every case calls its own entry; each VM entry keeps its state (over 64 KB with the block window) on the native stack | 11 |
| 2 | `__chkstk` frames (`mov eax, N; call __chkstk; sub rsp, rax`), 4.8 KB to 68 KB, past the bridge's fixed 4 KB guest stack window (6 untracked RSP, 1 call alignment); about 95 KB of code | 7 |
| 3 | not code: invalid decode | 6 |
| 4 | `__except` or catch resumes in the function, or a catch funclet | 7 |
| 5 | control flow: `jmp rcx` 3, indirect call 2, state bound 2, `RtlCaptureContext` 2 | 9 |
| 6 | CRT fail-fast stubs (`int 29h`) | 3 |
| 7 | AVX (`vmovdqu ymm` 2, `vmovd` 1) and SSE4.2 string compares (`pcmpestri`/`pcmpestrm` 2) | 5 |
| 8 | native call returns into an epilogue of a function that uses XMM6-XMM15 | 2 |
| 9 | export without an exact range 1, shorter than five bytes 1 | 2 |

Buckets 1 and 2 are the large ones and both are stack-layout decisions in the
VM bridge, not lifter work: moving the VM state off the native stack, and
reserving a larger guest window for probed frames.

## Round 10 (`__chkstk` frames, the large bridge entry, 2026-12-15)

Same binary and method as round 9.

The second bridge entry, `daedalus_x64_enter_common_large`, reserves 96 KB
(`GUEST_STACK_BYTES_LARGE`) instead of 4 KB, and its validator commits the
whole frame page by page, in order, before the entry builds anything below
its RSP. Only a function whose prologue is the exact MSVC idiom
`mov eax, imm32; call __chkstk; sub rsp, rax` uses it, and only when the
CALL target's bytes are the CRT `__chkstk` byte for byte
(`x64_lifter.MSVC_CHKSTK_X64`). Neither the CALL nor the SUB may be a
branch target, so RAX at the SUB is the immediate. The VM does not run the
probe; the probe changes no register, and the SUB overwrites the flags it
leaves. Every other function keeps the 4 KB entry and its two-probe frame,
and a frame over 4 KB without a proven probe still bails. A native call-out
from a deep frame copies at most the 4 KB argument window: Win64 callees
address only their home space and stack arguments. A stub without the large
export refuses only the functions that need it.

| | before | after |
|---|---|---|
| candidates | 4,353 | 4,353 |
| liftable (all pass the direct-control proof) | 4,301 (98.81%) | 4,308 (98.97%) |
| rejected | 52 | 45 |

All 7 bucket-2 functions lift (frames 0x1330 to 0x10A20 bytes, about 95 KB
of code). No new rejections. Remaining buckets are unchanged: recursion 11,
invalid decode 6, exception resume 7, control flow 9, `int 29h` stubs 3,
AVX/SSE4.2 5, XMM6-XMM15 epilogue returns 2, export/size 2.

Proof: `tests/test_lifter_stack_probe.py` (Unicorn runs the real `__chkstk`,
the lift skips it, with and without the probe touching pages; fail-closed
shapes; planning) and the opt-in `tests/test_native_large_frame_vm.py`
(`LETHE_RUN_NATIVE_VM_E2E=1`): an MSVC function with a 40 KB frame, packed
and virtualized, matches the original on the main thread, on a fresh thread
whose stack grows through the guard page during the large entry's probe,
and when it faults inside `__try` and unwinds through its own probed frame.
