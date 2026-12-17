# Anti-debug + tamperguard hardening (RR-4 follow-on)

Design record for the post-VM-redesign hardening lane. Input: the runtime red
team's RR-4 tracer (`vmtrace_stealth.py`) which defeats every current
protection with 34 lines, and their AD-1..AD-5 remediation notes. This doc
splits hardening into what stands alone (detection strength) and what only
works once VM stage 4 lands (key folding). The two are sequenced but one
design — the detections built now are the env words folded later.

## The tracer's four moves, and what actually answers each

1. **PEB write before loader init** (BeingDebugged/NtGlobalFlag/heap flags
   never set). These are one-shot startup facts — no re-read recovers them.
   Answer: not a detection problem but a dependence problem. If keys depend
   on a *clean* startup state that the tracer had to corrupt to survive,
   execution under it yields garbage (stage 4). Detection-side marginal
   gain: re-read the PEB at VM entry — a *late* debugger attach (the common
   case for interactive work) still shows.

2. **INT3 on NtQueryInformationProcess, answers spoofed.** ntdll is outside
   measurement coverage by design; scanning all of ntdll is not the answer.
   Two answers, both cheap: (a) verify the *prologue shape* of exactly the
   small set of ntdll stubs the runtime consumes (NtQIP, NtQIT, and any
   other direct consumers) — `mov r10,rcx (4c 8b d1); mov eax,imm32` is
   shape-invariant across Windows builds even though the syscall number is
   not; an 0xCC first byte or a jmp-hook prologue mismatches. The tracer
   can adapt by restoring the byte and filtering the debug event — but the
   filtering logic must then distinguish the checker's reads from its own,
   and stage 4 folding makes the *answer* the key input: a spoofed clean
   answer when the environment is dirty yields wrong keys. (b) cross-check
   the same fact through independent channels (ProcessDebugPort vs
   ProcessDebugObjectHandle vs ProcessDebugFlags disagree under
   single-class spoofing — the PoC only handles two classes).

3. **DR0 cleared during the probe window** — the probe is fingerprintable
   at CREATE_THREAD by its `endbr64;jmp` pad. This is the strongest of the
   four attacks because it exploits *predictability of the measurement
   channel*, not the measurement. Answers:
   - Move DR reads off dedicated threads onto the **threadpool**
     (`TpAllocWork`/`TrySubmitThreadpoolCallback`): no CREATE_THREAD event
     fires for a pooled callback, so there is nothing to key on. The
     callback suspends+reads the VM/main thread's DRs.
   - Make probe cadence random and frequent relative to tracer convenience.
     The end state the tracer is forced into: keep DRs permanently clear —
     but then it cannot use hardware breakpoints *at all*, and hardware
     breakpoints are the entire basis of its instruction-grain trace. This
     is the one hardening item that attacks the tracer's method rather than
     its hiding.
   - Retain the dedicated-thread probe as a decoy channel (its detections
     are bonus, its compromise costs nothing once it's no longer the only
     channel).

4. **Monitor suspended at CREATE_THREAD** (start-RVA fingerprint). Hiding
   the worker is a losing game — the RVA is per-build relocatable but
   re-derived in minutes. The winning move is AD-2: **the protected program
   must depend on the monitor's liveness**. See heartbeat below.

## Tamperguard hardening

- **TG-H1 heartbeat.** The worker publishes `heartbeat_tick` (u64) and
  `heartbeat_qpc` (u64) into the locked TamperCtx on every tick — atomic
  writes. Consumers (VM-entry gate now; key folding in stage 4) read both:
  staleness beyond a bound derived from the maximum jittered interval =
  suspended/frozen monitor. This is the single most important structural
  change: it converts monitor liveness into observable state.
- **TG-H2 lateness discrimination.** The worker also records the *expected*
  next wake time; a tick that fires much later than scheduled indicates
  freeze-and-resume (the external tg_probe suspend mode). Late tick ≠ proof
  (scheduling jitter is real) so lateness feeds suspicion accumulation, not
  instant fail — see scoring below.
- **TG-H3 stop-event ritual.** `tamperguard_shutdown` writes a ritual
  sequence (two distinctive values in order, interlocked) before signalling
  `stop_evt`. The worker treats a wake without the completed ritual as
  tamper and fails closed. External `SetEvent` on a duplicated handle (the
  documented attack) then kills the process instead of disabling it.
- **TG-H4 keyed integrity.** CRC32 → keyed SipHash/xxh64-style MAC over
  .text, keyed with material derived from the pack key chain. Extends
  coverage per AD-4 to stub .rdata constants that feed control flow
  (handler tables once generated, the PackInfo-critical fields) — scoping
  exactly what is measured lands in implementation, because every measured
  byte is a byte the tracer cannot patch.
- **TG-H5 baseline provenance.** Self-integrity baselines are captured at
  install; the RR-8 cave work already closed most pre-patch entry — verify
  in implementation that measurement ordering means baselines can't be
  captured post-patch (keybind lane property, confirm don't redo).

## Anti-debug hardening (detection strength)

- **AD-H1 threadpool DR channel** (above) — the centerpiece.
- **AD-H2 ntdll stub-shape verification** for consumed syscalls (above).
- **AD-H3 cross-channel agreement** for debug state (above).
- **AD-H4 VM-entry battery.** The full anti-debug battery runs at every
  x64-bridge VM entry on the VM's own thread — the red team's exact
  recommendation (AD-1 fix). Cost is per-VM-entry not per-instruction;
  virtualized functions are coarse enough that this is negligible.
- **AD-H5 parent/name/instrumentation heuristics stay opt-in** (documented
  false-positive surface unchanged — the safe-defaults proposal stands).

## Suspicion scoring vs instant fail

New low-confidence signals (lateness, shape mismatch on a syscall we might
have mis-profiled, cross-channel disagreement) must not hard-fail a clean
user — false positives are worse for the product than a missing detection
is for the threat model. Design: a per-process suspicion accumulator in the
guarded context. High-confidence signals (DRs armed, debug port non-null,
stop-event without ritual) score instant-fail. Low-confidence signals add
weight; crossing threshold fails closed. All of it is *also* exported as
env words — because in the end state (stage 4) the accumulator itself is
key material and there is no fail branch left to patch anyway.

## What this does not claim

Emulator/hypervisor tracers still trace. A tracer that never uses hardware
breakpoints and perfectly hides the debug port still runs — the cost moves
from "34 lines, 20 minutes" to "write a hypervisor or a full emulator."
That is the honest ceiling for software anti-debug and it is the same
ceiling the VM redesign documents.
