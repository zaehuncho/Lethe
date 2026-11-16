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
