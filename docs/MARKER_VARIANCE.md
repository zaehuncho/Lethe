# Per-pack marker variance

Status: implemented (see `packer/variance.py`, `stub/src/markers.[ch]`,
`tools/fingerprint_audit.py`, `tests/test_marker_variance.py`).

## Problem

Every Lethe-packed output used to carry identical identifying bytes: the
`LETHE01` PackInfo magic, the `LetheDvm*`/`LETHE-META-AAD2` HKDF/AAD
domains, `DVPG`/`VSG3`/`LCFGRT1` envelope magics, the `.l*` section-name
scheme, the `lethe_stub_x64.dll` export residue, `LETHE_MEMGUARD_IDLE_MS`,
and the tamperguard self-test vector. One YARA rule named every build, and
each literal told an analyst where the key structures live.

## Decision: per-pack patching, not per-build recompiling

Two architectures were considered.

**A. Recompile the stub per pack** with generated constants. Maximum
variance, but every pack needs an MSVC toolchain, the prebuilt-stub UX
dies, and promotion gating (`tools/promote_stub.py`) becomes meaningless
when the binary is rebuilt per pack.

**B. Ship one stub, patch a marker block per pack** (chosen). The stub
compiles every two-sided constant into a 320-byte `g_lethe_markers`
struct behind a 16-byte compile-time sentinel (`LETHE_MARKERS_SENTINEL`).
The packer scans the *source* stub for the sentinel — the same mechanism
`g_packinfo` already used — generates fresh random bytes per field, and
patches them in. The sentinel itself never appears in output.

B wins because: constants were the literal fingerprint surface (code
bytes are discussed under "Code-shape variance" below); zero rebuilds;
`tests/test_marker_variance.py` pins the C↔Python ABI byte-for-byte so
the mirror cannot silently drift.

## What varies per pack

| Field | Was | Now |
|---|---|---|
| `pi_magic` | `LETHE01` | 8 random bytes, also the stub's magic tripwire |
| HKDF infos | `LETHE-KR2-*`, section-binding info | 12–14 random bytes each |
| `meta_aad` | `LETHE-META-AAD2` | 16 random bytes |
| `dvm_*` | four `LetheDvm*` domains | 16–22 random bytes each |
| `dvpg`, `vsg3`, `lcfg_recipe` | `DVPG`, `VSG3`, `LCFGRT1` | 4/4/8 random bytes |
| `kr2_hello_magic`, `kr2_grant_magic` | `VSH4`, `VSG4` | 4 random bytes each |
| `kr2_anchor_domain`, `kr2_salt_domain`, `kr2_info_domain` | `lethe-kr2-anchor`, `LETHE-KR2-HKDF-SALT`, `LETHE-KR2-RELEASE-SHARE-AES256GCM` | seed-derived byte strings |
| `LKR2ANCH` anchor magic | fixed sentinel in `g_kr2_anchor` | packer overwrites it with a seed-derived tag + the release pubkey |
| `lcfg_section_name`, `unwind_section_name` | `.lcfg`, `.lpd*` prefix | random ≤8-char names, stub does full-name compares |
| `env_name` | `LETHE_MEMGUARD_IDLE_MS` | random name; byte[0]==0 disables the knob entirely |
| `tg_input`/`tg_crc` | fixed contract string | random input + its CRC32 |
| Generated sections | `.lcfg .lvdvrt .lrel2 .ldbg .limp .rdata2 .lvtx .lvtd` | random ≤8-char names |
| Grafted stub sections | `.ltext .lrdata .ldata` … | random ≤8-char names |
| Export residue | six names + module name | zeroed at graft (`_zero_stub_edata`) |
| `derive_key` bytecode info | baked `info_enc` constant | scan-patched: `random ^ 0xA5` placeholder |

`PackOptions.variance` carries the drawn `Variance` object; when unset,
`Variance.generate()` draws a fresh seed per pack. `generate(seed)` is
deterministic for reproducible builds/tests.

## Validation under variance

`report.validate_packed*` and `keyed_validation` no longer scan for one
fixed magic. Order: expected magic (when the caller has the variance
object) → placeholder `container.MAGIC` (unpatched/synthetic fixtures)
→ structural fallback (offset+8 == `container.FORMAT_VERSION`), which
locates a container whose magic is random.

## Residual literals (kept deliberately)

- `VR`/`VS` rolling magics — consumed inside baked bytecode where parity
  is with generated code, not stub literals.
- `LCFGIDX1` — baked-program parity, same reason.
- `--shard-license-id` — operator-chosen; pick opaque IDs.

## The KR2/server-shard path (ABI v2)

Launch-bound and static-shard builds put a second party in the loop — the
broker — so varying the wire constants is only half the job. The broker
must also *find* the build's magics without scanning for a fixed literal.
The packer therefore emits `<exe>.vsg.json` next to every server-shard
build: its mode, the per-pack `vsg3`/`hello`/`grant` magics and the two KR2
HKDF domains, hex-encoded. Launch-bound or static is decided by the sidecar's
mode alone; there is no `LKR2ANCH\x04` image scan, and all three brokers
(`lethe_broker.exe`, `tools/shard_broker.py`, `tools/dev_shard_broker.py`)
refuse a build with no sidecar rather than guess. `--vsg` lets an operator
point at a config stored elsewhere; a named config that does not exist is an
error. A sidecar over 64 KiB, or one that repeats a name, is refused by both
readers (`packer/launch_config.py`, `broker/src/codec.c`).

The broker stays a pure translator: `parse_hello`/`grant_frame`/
`vsg3_frame` take the magic as a parameter, so the standalone fuzz
harness keeps compiling `broker_frames.c` without `markers.c`. The
stub-side parse entry points read the fields out of `g_lethe_markers`.

HKDF salt/info domains are two-sided with the *server*, not the packer —
so the broker relays them in the `/api/shard/v3/release` JSON body and
`shard_server/service.py` uses them when sealing the release. A server
that predates this change ignores the fields and the placeholder domains
apply, which still matches an old placeholder stub.

`bootstrap/key_release_crypto.c` compiles into both bootstrap and stub;
only the stub consumes the KR2 derive, so the marker reads live behind
`LETHE_KR2_MARKERS` (defined on the stub target only) and bootstrap keeps
the placeholder literals.

The marker block grew to ABI v2, 384 bytes; `kr2_anchor_tag` is *not* a
marker field (nothing C-side reads it) — it exists only on the Python
`Variance` so `find_magic_rva`'s single-hit contract on `LKR2ANCH` keeps
pointing at the real anchor global.
- `HKDF_INFO_SHARD` — now a marker field; the dead module constant
  remains only as a no-variance fallback.

## Code-shape variance (the hard floor)

Marker patching cannot change `.text` bytes — the grafted stub code is
byte-stable across packs apart from already-seeded regions (DVM opcode
tables, handler order, tamper seed under `DVM_SHUFFLE_SEED`) and the
`derive_key` info constant: the stub's VM programs sit in `.text`, and the
packer writes that constant before it takes the code hash. Options in
order of cost:

1. **Variant pool**: ship N prebuilt stubs compiled under different
   seeds, pick per pack via `--stub-path`. Cheap, coarse.
2. **lethe-obf stub path**: compile the stub through the obfuscation
   pipeline with a per-build seed. Real polymorphism from machinery we
   own; needs a clang-cl toolchain in stub CMake.
3. **Pack-time `.text` mutation**: rejected — fabricated code with no
   runtime purpose crosses the no-decoys line.

Because the stub's measured image state (`.text`, headers, TLS, imports,
relocations) is bound into the payload key (`assemble.py` code-hash key
binding), any code variation rotates the key schedule for free.

## What marker variance does not do

Marker variance removes fixed literals, not recognisability. The 2026-12
runtime red-team review found that structural properties of a pack (among
them the stub's byte-stable code, the stub's import set, and the pack's
section and header layout) each identify every pack in its corpus with no
false positives, for every option set and stub seed tested. So it is not
true that no fixed constant or property identifies a Lethe pack; what
variance removes is the fixed *marker literals* listed above. It also puts no
per-customer mark in a pack: tracing is not implemented
(`tracing/lethe_tracing.py`).

## The gate

`python tools/fingerprint_audit.py packed.exe` fails on any historical
marker literal. It checks literals and byte divergence between two packs,
not the structural properties above, so passing it does not mean a pack is
unrecognisable. `--divergence other.exe` asserts two packs share no
marker bytes and differ beyond a threshold (default 5%). Run in CI on
every release candidate; also `--stub` mode audits the source stub
(sentinel legitimately present there only).
