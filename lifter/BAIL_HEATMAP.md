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
