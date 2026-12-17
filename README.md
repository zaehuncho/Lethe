# Lethe

**Build-time protection tooling for first-party x64 Windows executables.** Lethe
transforms an unmanaged EXE into a protected PE and raises the cost of casual
reverse-engineering and tampering. Every output still requires application-level
validation; Lethe makes no universal compatibility, security, or antivirus claim.

It is a **build-time** tool: you run it on binaries you own to produce the
shipping artifact. It is not a general-purpose packer-for-hire and it deliberately
excludes AV/EDR-evasion tricks — it is defensive IP protection and security
research. Current Defender scanning is a required release gate, not a permanent
property of the tool.

> Lethe is a cost multiplier, not a security boundary. Any code that executes on
> a user-controlled machine can ultimately be observed. See
> [Scope and limits](#scope--limits) before adopting it.

**Current state:** [`docs/STATUS.md`](docs/STATUS.md) lists what is built and
verified, what is experimental, and what is not finished. The v1 release
profile is green (27 of 27 rows); the status file records what that covers.

## The suite

Lethe is the umbrella brand; the engines have their own codenames so each stays a
clean, separable component.

| Component | What it is |
|-----------|------------|
| **Lethe** (`packer/`, `stub/`) | The PE packer: per-section deflate + **AES-256-GCM**, a **code-hash-bound key**, reloc/TLS/`.pdata`/`.rsrc` handling, optional anti-debug checks, cosmetic anti-dump header clearing (see [Scope and limits](#scope--limits)), and an experimental VEH **memory-guard**. The supported release path is unmanaged x64 EXEs. |
| **Kalypso** (`cipher/`) | **ChaCha20** (with an RFC 8439 ChaCha20-Poly1305 mode) plus a per-build sigma and output-word permutation. An inner obfuscation/diffusion layer and the memory guard's page cipher; AES-256-GCM provides the security. With canonical parameters it matches RFC 8439 vectors and the `cryptography` library. |
| **Daedalus** (`daedalus/`, `stub/src/daedalus_*`) | A custom stack-machine **VM** for protector routines and explicitly selected application functions. Production-selected programs store bytecode as per-basic-block AES-256-GCM envelopes (`DVSB`) with per-block chained keys, keeping one small block decrypted at a time and executing through a per-build threaded dispatch spine of permuted MASM fragments rather than a fixed central interpreter loop. The older authenticated 1 KiB page envelope remains available as `--virtualize-paged`; per-build opcode shuffle and build-bound handler variants apply in both modes. The shuffle and operand masks change the bytecode between builds but do not slow a static reader: the opcode table and the masks are recovered from the packed file, so a decoder written once works on every build (red-team R3-S-1 in pass 3). Rolling bytecode remains a separate, off-by-default obfuscation mode for hand-authored VM programs; its seed is stored in the container, so it does not keep bytecode secret from a static reader. |
| **x64 lifter** (`lifter/`) | A from-scratch **x64 → Daedalus** lifter for selected-function virtualization. It covers scalar integer code, calls out to native code, exception frames whose handlers never resume inside the function, and tail jumps, each checked against a Unicorn differential oracle; anything unsupported rejects the whole selected function. `tools/virtualization_report.py` inventories candidates and blockers; `tools/virtualization_select.py` ranks them and emits a selection. |
| **Obfuscation** (`obfuscation/`) | A custom LLVM pass (control-flow flattening + opaque predicates + MBA + bogus control flow, per-build seed). On Windows it runs as the standalone `lethe-obf` driver between two clang-cl steps; built and oracle-tested against LLVM 18.1.8. See its README for cost and limits. |
| **bind** (`bind/`) | **Not enforced: a reference manifest tool only.** It writes and checks a hash manifest of first-party DLLs, but nothing embeds the manifest in a packed EXE and no stub verifier exists, so a swapped DLL still runs. The verifier is planned work; the design it must meet is in `bind/lethe_bind.py`. |
| **tracing** (`tracing/`) | **Not implemented.** A seed-derivation and registry prototype only: no packed output carries a per-customer mark, so a leaked build cannot be traced to a customer. Planned work; `tracing/lethe_tracing.py` lists what a real design needs. |

## Highlights

- **Crypto with explicit test oracles.** Kalypso's canonical ChaCha20-Poly1305
  behavior is checked against RFC 8439 vectors and the `cryptography`
  implementation. Those checks show the implementation is ChaCha20; they are
  regression evidence, not a formal proof or external audit, and they say
  nothing about the per-build variant, which is obfuscation rather than added
  strength.
- **A real virtual machine + a real lifter.** Daedalus runs selected scalar x64
  bodies as VM bytecode. Production materialization replaces the complete native
  extent with a Win64 thunk and stores bytecode as per-basic-block AES-256-GCM
  envelopes (one small decrypted block resident per running VM call);
  wrong keys, block swaps, truncation, descriptor mismatch, and modified block
  metadata fail closed. Unicorn differential tests remain the semantic oracle.
- **Per-pack marker variance.** Keys and optional opcode mappings can differ
  between builds. The stub's marker constants — PackInfo magic, HKDF/AAD
  domains, envelope magics, section names, env-knob names — are drawn fresh
  per pack and patched into its marker block at pack time (see
  `docs/MARKER_VARIANCE.md`). This removes fixed literals, not
  recognisability: the stub's code, its import set and the pack's layout
  still identify a Lethe pack, and no per-customer mark is embedded (tracing
  is not implemented). Treat it as defense-in-depth only, not as a guarantee
  that analysis will not transfer.
- **Constrained AV posture.** Known high-noise primitives such as
  `ThreadHideFromDebugger`, `int 2d`/`int 3`, and RWX memory are avoided, and
  the stub never writes its own code. The protected program's code is
  written once at unpack (writable, then executable, never both at once) and,
  with `--memory-guard`, page by page on first use and after eviction. The
  stub's loader does resolve imports through a PEB walk with API-name hashing.
  Release qualification requires a clean-VM scan and smoke test.

## Quickstart

```powershell
# check that this checkout can pack, and with which features
python lethe.py doctor

# terminal UI, and an MCP server for AI tools (optional groups: tui, mcp)
python cli/tui.py
python cli/mcp_server.py

# pack a supported unmanaged x64 EXE
python lethe.py --v1-release yourapp.exe yourapp.packed.exe

# inventory exact function candidates and lift blockers without modifying input
python tools/virtualization_report.py yourapp.exe --format table

# install to pack: exactly the locked versions, no test or development tools
uv sync --frozen --no-dev

# install the development toolchain and run the core suite. Also needed for
# selected-function virtualization (the lifter uses iced-x86) and its
# pack-time lift verification (Unicorn, GPL-2.0, never shipped with Lethe)
uv sync --frozen --group dev
uv run pytest -q -p no:cacheprovider `
  --ignore=tests/test_lifter.py `
  --ignore=tests/test_lifter_internal_calls.py `
  --ignore=tests/test_lifter_native_runtime.py `
  --ignore=tests/test_lifter_scalar_batch.py
uv run pytest tests/test_lifter.py tests/test_lifter_internal_calls.py `
  tests/test_lifter_native_runtime.py tests/test_lifter_scalar_batch.py `
  -q -p no:cacheprovider -p no:faulthandler
```

The packer ships a prebuilt stub (`stub/prebuilt/lethe_stub_x64.dll`), so packing
itself needs **no compiler**. Ordinary native builds stay under `stub/build` and
do not overwrite the tracked prebuilt. See
[`docs/RELEASE_CHECKLIST.md`](docs/RELEASE_CHECKLIST.md) before promotion.
The adjacent manifest pins the tracked DLL's hash and provenance. Default packing
fails closed unless that manifest records a matching clean-source build; use
`--stub-path` while validating an unpromoted candidate.

## CLI

```
python lethe.py INPUT [OUTPUT] [--anti-debug {on,off}]
                               [--memory-guard] [--process-hardening [--strict-dll-search]]
                               [--tamper-monitor]
                               [--keep-overlay] [--level N]
                               [--virtualize-function NAME:RVA:SIZE]
                               [--virtualize-all] [--virtualize-blocks]
                               [--virtualize-paged]
                               [--enable-experimental-virtualization]
                               [--stub-path PATH] [--verbose] [--json]
python lethe.py identify|audit|select|report|doctor|commands ...
```

`pack` is the default command; the others identify Lethe output, audit a pack
for leaks, choose and report virtualization, and check the checkout. Every
command takes `--json` and prints only JSON on stdout, with documented exit
codes and stable error codes, so scripts and AI agents can drive it
unattended: see [docs/CLI.md](docs/CLI.md).

| flag | default | meaning |
|------|---------|---------|
| `OUTPUT` | `<input>.packed<ext>` | packed output path |
| `--dll` | off | force DLL mode (DLLs are detected from the PE header without it). Plain DLL packing is part of `--v1-release`; the memory guard, `--process-hardening` and `--tamper-monitor` are EXE-only |
| `--anti-debug` | `off` | approved opt-in (allowed with `--v1-release`): debugger checks, reviewed for false positives on clean machines ([docs/ANTIDEBUG_FALSE_POSITIVES.md](docs/ANTIDEBUG_FALSE_POSITIVES.md)). Any attached debugger ends the program, including a just-in-time debugger after a crash. On detection an EXE exits with code 13 after one `OutputDebugString` line starting `Lethe:`; a DLL fails its load. The checks stop casual debugging, not a tracer written with this source ([docs/ANTIDEBUG_DESIGN.md](docs/ANTIDEBUG_DESIGN.md)) |
| `--memory-guard` | off | approved opt-in, EXE only: on-demand page decryption of the program's code. Costs startup time on large programs and has known gaps ([docs/MEMGUARD_COMPATIBILITY.md](docs/MEMGUARD_COMPATIBILITY.md)) |
| `--memory-guard-evict` | off | approved opt-in, requires `--memory-guard`: background re-encryption of idle guarded pages |
| `--memory-guard-bind` | off | approved opt-in, requires `--memory-guard`: fold stub-code integrity (and, with `--anti-debug on`, debugger-attach state) into page keys |
| `--process-hardening` | off | approved opt-in: irreversible EXE process mitigations and restricted default DLL search directories (System32 and the application folder; no PATH, current directory or `SetDllDirectory`), applied before the program's imports load. Imports that exist in System32 are loaded from System32 even if the application folder has a DLL of the same name. A `LoadLibrary` the program makes later by bare name still searches the application folder first (the publisher's install folder; the PreferSystem32Images policy this option sets is inert when set at run time); `--strict-dll-search` removes that ([docs/PROCESS_HARDENING.md](docs/PROCESS_HARDENING.md)). Unavailable for DLL mode |
| `--strict-dll-search` | off | approved opt-in, EXE only, requires `--process-hardening`: once the program's imports are loaded, DLLs loaded by bare name come only from System32. The program's own app-folder imports still load; its own DLLs that are not loaded yet need `LoadLibraryEx` with `LOAD_LIBRARY_SEARCH_APPLICATION_DIR \| LOAD_LIBRARY_SEARCH_SYSTEM32` or a full path, and delay-loaded app-folder DLLs fail. Turn it on only after checking how your program loads its own DLLs |
| `--tamper-monitor` | off | approved opt-in, EXE only (not yet tested with third-party overlays or security products): a background worker re-runs the debugger-attach checks, a keyed integrity check of the stub's own `.text` and read-only data (not its import table, which overlays and compatibility shims may hook) and, with `--memory-guard`, the guarded pages' checksums. Virtualized functions refuse to run if the worker is stopped, suspended or starved. It does **not** cover the program's own code or data or the Daedalus bytecode, and it does not stop a tracer written with this source. Exits with code 13 on detection |
| `--keep-overlay` | off | append the input's overlay (data after its last section: appended archives, launcher scripts, installer payloads) unchanged to the output. Without it, an input with an overlay is refused instead of silently broken. Overlay bytes are not encrypted, and only programs that find them relative to end-of-file keep working. A COFF symbol and string table (unstripped MinGW builds) is not overlay: the packer drops it, says so, and the output has no symbols |
| `--virtualize-function NAME:RVA:SIZE` | none | select one exact first-party function extent; repeatable |
| `--selection-args PATH` | none | load build-bound function selections from the [selector](lifter/README.md#choosing-what-to-virtualize) |
| `--selection-map PATH` | none | verify the linker MAP used to generate the saved selection |
| `--virtualize-all` | off | approved opt-in: virtualize every function the lifter and its proofs accept, instead of a chosen selection. Functions it cannot lift stay native. Expect a much larger file and interpreted speed for everything selected; cannot be combined with `--selection-args` or `--virtualize-function` |
| `--virtualize-blocks` | default | compatibility alias, accepted and redundant — selected functions use authenticated basic-block envelopes (`DVSB`, descriptor v5) by default |
| `--virtualize-paged` | off | approved opt-in: use the older authenticated 1 KiB page envelope for selected functions instead of the block default. About 18 times faster per loop iteration than the block format, which keeps less code decrypted at a time |
| `--virtualize-exclude TOKEN` | none | with `--virtualize-all`: a name glob or `0x` RVA to leave native; repeatable |
| `--virtualize-hot-list FILE` | none | with `--virtualize-all`: performance-critical functions to leave native, one name glob or `0x` RVA per line |
| `--acknowledge-padding-gaps` | off | with `--virtualize-all`: acknowledge coverage gaps verified to be nothing but `int3`/`nop` filler; any other gap still needs `--virtualization-gap` |
| `--max-output-bytes BYTES` | none | cap the final packed file size before signing |
| `--enable-experimental-virtualization` | off | outside `--v1-release` only: acknowledge virtualization without the release profile (needed there, with an explicit fresh `--stub-path`, for any virtualization and for `--skip-lift-verification`) |
| `--level N` | `6` | deflate compression level (0–9); 9 is about 0.5% smaller and much slower to pack |
| `--stub-path PATH` | tracked prebuilt | use a fresh stub without promoting it |
| `--verbose` | off | stream builder/stub progress |

Selected-function virtualization is approved opt-in for `--v1-release` builds,
for the functions the lifter accepts. Pick functions with
`tools/virtualization_select.py --emit-args sel.args yourapp.exe`, check the
coverage gaps it prints, then:

```powershell
uv sync --frozen --no-dev --group virtualize
python lethe.py --v1-release yourapp.exe yourapp.packed.exe --selection-args sel.args --acknowledge-unproven-indirect-targets --virtualization-gap RVA:SIZE:REASON
```

A function the lifter cannot handle is refused, never half-virtualized, and
every selected function is run against its original x64 at pack time
(`lifter/lift_verify.py`); a disagreement refuses the pack. The bundled stub
is used unless `--stub-path` names another. The `virtualize` group installs
the lifter's decoder and Unicorn, the x64 reference engine for that check.
Unicorn is GPL-2.0; it runs inside the packer only and is never part of a
packed program. Virtualized code runs far slower than native code (see
[docs/STATUS.md](docs/STATUS.md#virtualization)): virtualize functions that
hold logic worth hiding, not hot loops. The bundled stub's VM opcode layout is
public (its build seed is in its manifest); a publisher who wants a layout of
their own builds and promotes their own stub with a private seed.

`--virtualize-all` virtualizes every function the lifter accepts instead of a
selection (`--virtualize-exclude` and `--virtualize-hot-list` leave some
native; `--acknowledge-padding-gaps` acknowledges gaps that hold only
`int3`/`nop` filler). On a large program it adds megabytes and runs much of
the program interpreted: measure before shipping it.

Without `--v1-release`, virtualization is the experimental path: it needs
`--enable-experimental-virtualization` and an explicit fresh stub. The default `DVSB` envelope keeps one basic
block resident instead of a 1 KiB page, folds the VM-entry environment
measurement into every block key, and dispatches through generated per-opcode
MASM fragments rather than a fixed central interpreter loop. `--virtualize-paged`
keeps the older page envelope when compatibility requires it; `--virtualize-blocks`
is accepted as a compatibility alias for the default.

Inputs whose load config carries CFG instrumentation without the `GUARD_CF`
header bit (MSVC CRT objects linked without `/guard:cf`, the common case for
MSVC, Rust, and Node builds) are packed with CFG off, exactly as Windows runs
them. Exception tables that are valid but not sorted (the Go linker) are
registered sorted. An input's Authenticode signature does not carry over.
Publishers who choose to sign do so on the packed output.

Managed/.NET assemblies are refused up front. Unmanaged x64 EXEs and DLLs are
both release paths: `--v1-release` accepts either. It also accepts the
approved opt-in options (`--anti-debug`, `--memory-guard` with
`--memory-guard-evict` or `--memory-guard-bind`, `--tamper-monitor` and
`--process-hardening`, `--strict-dll-search`) and virtualization
(`--virtualize-function` or `--selection-args`, `--virtualize-paged`,
`--virtualize-all`), each off unless you ask for it and each proved on clean
Windows on its own, and refuses the experimental ones. Compile-time
obfuscation (`obfuscation/`, the `lethe-obf` driver) is approved for release
builds too: obfuscate your own source when you compile it, then pack the
result with `--v1-release`; the release gate proves an obfuscated build
packed this way on clean Windows. The v1 release gate qualifies a packed EXE and a packed DLL
side by side (native evidence for both, and a clean-Windows capture of each).
A packed DLL serves dynamic (`GetProcAddress`) and static import consumers,
forwarded exports, TLS, C++ unwind, attach, detach, unload and reload, a
missing entry point, a `DllMain` that refuses to load, offset-root resources
and delay-loaded dependencies. The server shard stays experimental in both
modes. Experimental behavior must not be used for release artifacts.

### Server shard mode

Server shard mode is an experimental integration and is disabled by default. It
requires `--server-shard --enable-experimental-server-shard`, an HTTPS
`--shard-url`, a `--shard-reason`, a local Ed25519 release key whose PEM path
is in `LETHE_SHARD_PUBLISH_SIGNING_KEY_PEM`, and the shard server's KR2 release
public key (`--shard-release-pubkey`), which makes the build launch-bound. The
static (VSG3) mode without a release key is deprecated and obfuscation-grade:
anyone who captures one 40-byte frame can run the build forever with no
server, so the CLI refuses it unless `--allow-static-server-shard` is given.
The packer signs the build's mode into the publication, and the backend serves
each build only through the endpoint for its mode (`shard_server/README.md`).
The shard is per build; licence and device checks belong to the backend's grant
path, not the upload. It is not a supported release path until a versioned
backend contract and signed end-to-end deployment test are available.

No production backend or broker ships in this repository. For local testing,
`tools/dev_shard_gate.py` implements the store contract on loopback (in memory,
no KMS, no customer checks) and `tools/dev_shard_broker.py` fetches the shard
and launches the packed EXE; `tests/test_dev_shard_gate.py` runs the whole chain.
A sharded EXE receives the shard as its entire stdin, so the program itself
cannot read stdin.

The packer publishes the output only after the server accepts its 32-byte shard
and echoes the matching `build_id`. That ID is a signing-stable SHA-256 PE
content ID: the mutable checksum, certificate directory entry, and Authenticode
certificate bytes are excluded so the launcher identifies the same artifact
after signing.

## Repo layout

```
lethe.py            CLI front-end (pack, and dispatch to the other commands)
cli/                the other commands' JSON contract, `doctor`, the TUI and the MCP server
packer/             the packer core (container ABI, PE analysis, payload, assemble, orchestrator)
stub/               native no-CRT C stub (manual PE loader + crypto + inflate + anti-* + Daedalus VM)
cipher/             Kalypso (kalypso.py/.c/.h) + the red-team crackme generators
daedalus/           the Daedalus VM: assembler, disassembler, reference interpreter, MBA, rolling, shuffle
lifter/             x64 -> Daedalus lifter + the Unicorn differential oracle
obfuscation/        custom LLVM obfuscation pass + lethe-obf driver (LLVM 18.1.8)
bind/               dependency manifest reference tool (not enforced; verifier planned)
tracing/            tracing prototype (not implemented; planned)
tests/              pytest suite (packer ABI, cipher, VM, lifter, bind, tracing, report)
docs/               release checklist, security notes, loader-coverage audit
```

Component deep-dives live in `lifter/README.md` and `obfuscation/README.md`.

## Scope & limits

No client-side packer makes code unbreakable. The protected instructions and
keys eventually exist on a machine controlled by the operator, and a sufficiently
capable observer can recover them. Lethe is therefore defense-in-depth for
authorized first-party software, not a substitute for server-side authorization,
secure update design, or platform mitigations.

Concrete, honest limitations of the offline layer:

- **Non-shard packs are not confidential at rest.** Without server shard mode
  the code-hash key binding is an integrity mechanism only. Every input to the
  key derivation (PackInfo, the marker block, the stub's code) is in the file
  in clear, so the master key and every original section can be recovered
  statically in milliseconds, without running the file. Only server shard
  mode keeps part of the key out of the shipped file. Per-pack variation
  (section names, keys, the VM opcode shuffle and operand masks) gives each
  pack its own identity; it costs an unpacker that already exists nothing.
- **A launch-bound build stops people without a license, not a licensed
  user with a memory dump.** The file alone cannot be decrypted, but every
  licensed launch holds the key in memory. With the memory guard or the VM
  the master key stays in the process for the whole run (page and block
  keys are derived from it later), and one dump of a running build rebuilds
  it in under a second: that decrypts every section and VM block from the
  file, code that never ran included, and lets the user rewrite the build so
  it runs with no server. Without those options the key is wiped after
  unpacking, but a dump of the running program still rebuilds into an EXE
  that runs with no server, starting from the dumped state. This is the
  accepted limit for dumping by a licensed user; it is not defended against.
- **Stub string encryption is light obfuscation.** The DLL, API and
  debugger-tool names the stub hides are XOR-encoded with keys that are fixed
  in the source and identical in every build, the names can be recovered from
  the file without those keys, and some also appear in clear. It hides nothing
  from an analyst.
- **Anti-dump is cosmetic.** Base packing is dumpable once unpacked in RAM.
  Anti-dump preserves the loader-facing PE/section geometry required by
  resources, DLL exports, and host APIs, and clears the DOS stub, Rich header,
  entry point, checksum and the outer header's import/debug/bound-import/IAT
  entries; those entries describe the stub, not the original program. Every
  original section is in memory verbatim after unpack, with its import tables,
  `.reloc`, `.pdata`, TLS, load config and any CodeView record (including the
  PDB path), and the section table keeps the original names, RVAs and sizes.
  An automatic dumper rebuilds a runnable EXE in under a second. With the
  memory guard, code pages not yet executed stay encrypted, but an analyst
  can still reconstruct executable pages after they activate.
- **Native memory-guard activation is monotonic by default.** First touch streams
  an executable section (GCM tag verified first, then decrypt + inflate in small
  chunks, each page re-encrypted under its own derived key as soon as it is
  complete), so the whole section is never plaintext at once; activated pages
  then stay immutable RX, and a long-running process can eventually expose every
  page it has executed via memory snapshot. Page keys are derived on demand from
  the scattered master key and wiped; no page-key table is resident. The
  scatter keeps the master key out of a plain byte scan, not out of a dump:
  its descriptor table sits in the stub's data, and a dump rebuilds the key
  from it with no per-build knowledge (see the launch-bound limit above). The
  experimental `--memory-guard-evict` option bounds the resident plaintext
  without host cooperation: idle pages first go NOACCESS with their plaintext
  untouched (a touch restores them for the cost of one fault), and pages still
  idle a sweep later are re-encrypted with every other thread frozen (threads
  suspended, Rips checked, any thread that still cannot be suspended parked
  inside the guard). Default cadence is ~1 s, idle
  threshold ~3 s (`LETHE_MEMGUARD_IDLE_MS` overrides the cadence, clamped to
  100 ms..60 s). Pages a program keeps executing remain plaintext while hot; a
  patient analyst taking repeated snapshots still collects every page the
  program uses. `memguard_get_activation_stats()` and
  `memguard_evict_idle_cooperative()` are stub-internal and are not reachable
  from a protected program. Design and measurements live in
  `docs/MEMGUARD_CYCLING_DESIGN.md`. Selected VM bytecode keeps even less
  resident: one small basic block at a time, because the interpreter owns
  every fetch.
- **Memory guard must stay first in the vectored exception chain.** Programs
  that register their own first-in-line vectored exception or continue handler
  (Node, the Go runtime) are supported when they import
  `AddVectoredExceptionHandler` / `AddVectoredContinueHandler` normally, or
  obtain them through their imported `GetProcAddress`: the loader routes those
  imports, and `GetProcAddress` results, through a wrapper that re-registers the
  guard ahead of them. A pointer obtained any other way (`LdrGetProcedureAddress`,
  a manual export-table walk) or a first-in-line handler registered by another
  module is not intercepted and can break a guarded program.
- **Memory guard fails closed when it cannot freeze the program.** Decrypting a
  page rewrites it in place, so it runs only with every other thread suspended.
  A program thread whose DACL denies suspension is handled: the process owns it,
  so the guard briefly grants itself suspend rights, takes a handle and restores
  the DACL exactly. A thread it still cannot suspend (one injected by an elevated
  or SYSTEM process, a DACL whose OWNER RIGHTS entry takes away the owner's
  right to change it; the console control thread is not measured) blocks the
  freeze while it is outside the guard, even if it is idle: its instruction
  pointer cannot be read. The next decrypt of a cold page then
  exits with code 13 after 5 s instead of decrypting unfrozen, so a program
  that ran fine unpacked can stop under `--memory-guard`. Page integrity uses keyed
  per-page MACs (a new tag per encryption); every guarded section's stored
  blob is GCM-checked at startup.
- **Memory-guard limits.** A system call that reads a guarded page that is not
  resident (for example `WriteFile` from a code page) fails, because the kernel
  raises no user exception. A program that makes its own cold code page
  executable with `VirtualProtect` runs ciphertext; hot-patching guarded code
  fails closed. The guard's fault handler needs a few KiB of the faulting
  thread's stack. Activation cost grows with the number of threads. An outside
  process can still make the guard decrypt every page, so treat it as
  anti-snapshot only. See `docs/MEMGUARD_CYCLING_DESIGN.md` §8.
- **Memory guard with GuardCF inputs is proven on one machine.** The loader
  registers the exact call targets while guarded pages are no-access, and the
  guard brings pages up executable with `PAGE_TARGETS_NO_UPDATE`, so CFG stays
  exact. Native proof on Windows 11 build 26300 only
  (`tests/test_memguard_soak_native.py`, `cfg_*`); other Windows builds are
  unmeasured.
- **Memory guard adds startup cost on large runtimes.** Every page activation
  briefly suspends the program's other threads. A Node script that takes
  0.15 s unpacked (0.35 s packed) takes about 1.25 s with `--memory-guard`;
  before the per-process thread walk it took 24.5 s on the same machine. See
  `docs/MEMGUARD_CYCLING_DESIGN.md` §7.
- **Supported GuardCF load-configs are preserved, not downgraded.** The output
  publishes a loader-visible load config, relocations, GFIDs, restored support
  slots, volatile metadata, CastGuard/GuardMemcpy slots, and runtime target
  registration. Current MSVC GuardCF/XFG-slot and delay-import fixtures run with
  exact behavior parity. Dynamic-value-relocation, CHPE, CodeIntegrity, return-flow
  guard, hotpatch, enclave, UMA, suppressed GFIDs, and CET-specific metadata remain
  fail-closed rather than silently stripped. Selected-function virtualization of
  an XFG-enabled input preserves each function's 8-byte XFG hash: the source hash
  at `function_rva - 8` is lifted into the preservation plan, cached per thunk
  RVA, and re-emitted at `thunk_rva - 8` in the generated `.lvtx` section (each
  thunk keeps an 8-byte pre-prologue hash slot and stays 16-byte aligned). The
  path still fails closed when any generated thunk has no readable source hash
  slot.
- **Packing disables crash-dump/support triage** on protected binaries. Pack last,
  after live sign-off, and canary an unpacked build before packed goes wide.
- **The code-hash key binding raises cost, not certainty** — a debugger can still
  recover the key at runtime. The stub measures everything its loader trusts
  before the first import call: the whole mapped stub `.text` (page-rounded,
  so file slack an editor could hide code in is covered), the mapped headers
  with the entry point, data directories and section flags, the TLS directory
  and callback array, the import descriptors with their DLL names, lookup
  thunks and hint/name entries, and the base-relocation table. The stored key
  term, the shard term on server-shard builds and that measurement enter one
  HKDF together, and the metadata envelope's AES-GCM AAD binds the measurement
  again. The one-step repair is dead: patching the stub and rewriting the
  stored key term no longer produces a running build, because the measurement
  is inside the KDF input (a preimage problem, not an XOR) and because the
  re-derived key cannot re-seal the metadata to the edited image. On a
  server-shard build the mask cannot even be computed without the shard. What
  remains possible, and is the accepted limit: a non-shard build can be fully
  decrypted offline and re-packed by someone willing to do the whole job, and
  code that replaces the derivation with the already-recovered key is not
  caught. The measurement is taken once, before any IAT call, and the tamper
  monitor and memory guard validate the `.text` against that derive-time
  measurement rather than a snapshot of live, possibly already-patched memory.
- **Known runtime differences** (red-team pass 3,
  `docs/PE_UNIVERSAL_READINESS.md` §15a): a packed EXE does not export what
  the original exported (plugins that import from their host, Node native
  addons and the `NvOptimusEnablement` GPU hint stop working); headers the
  program reads about itself describe the packed image; debugger stack walks
  stop at the first frame; and a few opt-in options change exit behaviour.
- **Status of components:** the included tests cover the implemented packer core,
  Kalypso, Daedalus, the supported lifter subset, and the LLVM pass. They do not
  establish universal PE compatibility. Selected functions have a native Win64
  thunk and VM entry path, can call native code, and can carry exception frames
  whose handlers never resume inside the function. SIMD/FP, atomics, chained
  function fragments, catch blocks that resume inside the function, and
  register-indirect calls remain unsupported. A fault inside the VM reaches
  frame handlers, filters and WER with the original instruction's address and
  registers; vectored exception handlers still see the interpreter. The full
  list is in `docs/STATUS.md`.

## Acceptable use

Lethe is for protecting software you wrote or have the right to protect. It is
not for hiding malware or getting anything past security products, and its
design works against that use:

- Every pack carries a documented identity record, and anyone can check a
  file with `lethe.py identify` or the YARA rule in `tools/rules/lethe.yar`.
  There is no option to leave the record out.
- A pack names the stub build that made it, which ties it to a Lethe release.
- The project gives its identification tools, and samples, to security
  vendors.

Lethe output should be judged by who signed it, so sign what you ship. To
report Lethe output used in malware, see [`SECURITY.md`](SECURITY.md).

## AV / Authenticode

- **AV posture:** persistent false positives are a release blocker. Always scan
  and smoke-test the exact packed output on a clean Defender VM before shipping.
- **False positives are fixed with the vendor, never by evasion.** When a
  security product flags a legitimate pack, report it to that vendor as a
  false positive and sign the output. A change whose purpose is to stop a
  security product from recognising Lethe output is not accepted.
- **Authenticode:** Signing is the publisher's decision and is not required:
  Lethe does not sign, and an unsigned packed EXE qualifies for release. It is
  recommended, because a signed and timestamped file gets fewer SmartScreen
  and antivirus warnings. Sign after packing. Lethe preserves `.rsrc` (icon,
  version info, manifest) at its original RVA for Windows to read.

## Development

```powershell
uv sync --frozen --group dev
uv run pytest -q -p no:cacheprovider `
  --ignore=tests/test_lifter.py `
  --ignore=tests/test_lifter_internal_calls.py `
  --ignore=tests/test_lifter_native_runtime.py `
  --ignore=tests/test_lifter_scalar_batch.py
uv run pytest tests/test_lifter.py tests/test_lifter_internal_calls.py `
  tests/test_lifter_native_runtime.py tests/test_lifter_scalar_batch.py `
  -q -p no:cacheprovider -p no:faulthandler
```

Python 3.12 is the supported tooling runtime. Dependencies are recorded in
`pyproject.toml` and locked in `uv.lock`. Unicorn intentionally handles Windows
access violations internally; disabling pytest's faulthandler for these four
Unicorn-backed files prevents misleading megabytes of fatal-exception diagnostics
without dropping coverage.

## License

Copyright (c) 2026 zaehuncho. Licensed under the Apache License 2.0.
See [`LICENSE`](LICENSE) and [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
