# Server Shard v3 — complete design (2026-11-03)

**Status:** complete architecture spec. P0 pipe protocol qualified on
commit cfb1912; P1–P5 rollout defined below.

The current shard v3 ships as an experimental three-process pipe handoff.
This document finalizes the full licensing architecture that sits around
it: layered shard composition, HWID vector with grace policy, lifecycle
(issue/verify/rotate/revoke/migrate), negative-path matrix, operational
observability, KMS integration, audit log, and the rollout to a supported
release path.

The companion threat model lives in `docs/SHARD_V3_THREAT_MODEL.md`.
The OpenAPI contract lives in `docs/shard_backend_v3.yaml`.
The attestation layer that sits on top is `docs/ATTESTATION_HYBRID_DESIGN.md`.

---

## §1 Layered shard composition

Today's shard is a monolithic envelope binding device + license. The P2+
model is **layered** — each layer independently rotatable, so a time
expiry doesn't force a device re-issue and a feature upgrade doesn't
force an HWID recheck.

```
┌─ Shard envelope v2 (packed, Ed25519-signed) ──────────────────────────┐
│ Header                                                                 │
│   magic           : 8 bytes "LTHSHARD"                                 │
│   envelope_vsn    : u16 = 2                                            │
│   layer_count     : u16                                                │
│   total_size      : u32                                                │
├────────────────────────────────────────────────────────────────────────┤
│ Layer: Device Shard                                                    │
│   type            : u16 = 0x0001                                       │
│   length          : u16                                                │
│   license_id      : 16 bytes (UUID)                                    │
│   hwid_vector_hash: 32 bytes (SHA-256 of HWID vector, see §2)          │
│   hwid_components : u8 bitmap (which components contributed)           │
│   device_pubkey   : 32 bytes (Ed25519, used for attestation signing)   │
│   issued_at       : i64 (unix ms)                                      │
├────────────────────────────────────────────────────────────────────────┤
│ Layer: License Shard                                                   │
│   type            : u16 = 0x0002                                       │
│   length          : u16                                                │
│   grant_set       : variable (tier + capability bits)                  │
│   license_vsn     : u32 (monotonic per license grant)                  │
├────────────────────────────────────────────────────────────────────────┤
│ Layer: Time Shard                                                      │
│   type            : u16 = 0x0003                                       │
│   length          : u16                                                │
│   not_before      : i64 (unix ms)                                      │
│   not_after       : i64 (unix ms)                                      │
├────────────────────────────────────────────────────────────────────────┤
│ Layer: Feature Shard (optional)                                        │
│   type            : u16 = 0x0004                                       │
│   length          : u16                                                │
│   capabilities    : u64 bitmap                                         │
├────────────────────────────────────────────────────────────────────────┤
│ Layer: Rotation Shard (required)                                       │
│   type            : u16 = 0x0005                                       │
│   length          : u16                                                │
│   rotation_counter: u64 (strictly monotonic per license_id)            │
│   previous_hash   : 32 bytes (SHA-256 of previous envelope; chain)     │
├────────────────────────────────────────────────────────────────────────┤
│ Signature                                                              │
│   kms_key_id      : u32 (which KMS signing key)                        │
│   signature       : 64 bytes (Ed25519 over all layers)                 │
└────────────────────────────────────────────────────────────────────────┘
```

Independent rotation cadence:

| Layer | Typical rotation | Trigger |
|---|---|---|
| Device | Yearly | HWID vector drift beyond grace, user-initiated migration |
| License | On grant change | Admin tier upgrade/downgrade, revocation |
| Time | Per license tier | Daily / weekly / monthly / yearly |
| Feature | On entitlement change | Capability add/remove |
| Rotation | Every issue/rechallenge | Monotonic counter prevents replay |

---

## §2 HWID vector composition

The current single-HWID-hash model is brittle — any component change
invalidates. The composite vector tolerates realistic hardware churn
while catching device swap.

### 2.1 Component weights

| Component | Weight | Grace window after change | Rationale |
|---|---|---|---|
| CPU model (brokers hash `Win32_Processor` Name\|Manufacturer\|Description) | 20 | None | Same on every machine with that CPU model: corroborates, never identifies |
| Motherboard UUID (SMBIOS) | 30 | 72h | Covers board replacement under RMA |
| OS install SID (`Software\Microsoft\Cryptography\MachineGuid`) | 25 | Permanent during OS lifetime | OS reinstall is a legitimate device event; forces re-register |
| Primary drive serial (first NVMe/SATA by index) | 15 | 7d | Drive swap under RMA scenarios |
| MAC address (primary adapter) | 10 | 24h | Laptops dock-switch frequently; low weight |

These were 30/25/20/15/10 (CPU first) until the 2026-12 red-team review
(RT-30) showed `cpu_id` is a model string, so a same-model machine scored
55 with warm grace windows. The CPU now weighs less than the OS SID, the
per-machine component without grace, so a CPU-only match scores at most 47
(fail). 20 is the lowest CPU weight that keeps a board-plus-onboard-NIC
replacement (40) and a new system drive with a fresh OS (40) inside the
server's default `hwid_drift` budget of 40 per window. The weight bytes
inside the vector hash (§2.2) did not change.

**Total possible: 100.** Match thresholds:

- **Score ≥ 70:** pass
- **Score 50–70:** silent re-issuance (returns fresh envelope using `rechallenge_token`)
- **Score < 50:** fail-closed, prompt user to re-register

### 2.2 Vector hash

```
hwid_vector = canonical(
  cpu_id        : 32 bytes (SHA-256 of Win32_Processor "Name|Manufacturer|Description",
                  a model string shared by every machine with that CPU),
  mb_uuid       : 16 bytes (SMBIOS UUID, zero-filled if unavailable),
  os_sid        : 32 bytes (SHA-256 of MachineGuid),
  drive_serial  : 32 bytes (SHA-256 of first-drive serial, zero if unreadable),
  mac_primary   : 32 bytes (SHA-256 of primary MAC, zero if unreadable),
  weights       : 5 bytes, fixed {30, 25, 20, 15, 10} (the original §2.1
                  weights; a wire constant the brokers also hash, not the
                  current scoring weights)
)

hwid_vector_hash = SHA-256(hwid_vector) → 32 bytes
```

Zero-fill of unreadable components is critical — the hash commits to
*which* components were readable at issue time. If a formerly-readable
component becomes unreadable later, the score drops by that weight,
triggering grace or rechallenge appropriately.

### 2.3 Scoring at verify

```
score = 0
for each component c:
  if read(c) == bound[c]:
    score += weight[c]
  elif within_grace_window(c):
    score += weight[c] * 0.5   # half credit during grace
  else:
    score += 0

if score >= 70: pass
elif score >= 50: rechallenge
else: re-register
```

Half-credit during grace is the critical design choice — a single
component change still passes, but a *combination* of changes (two
components drifted simultaneously) correctly triggers rechallenge.

### 2.4 Grace semantics

Grace windows are **server-tracked, not client-tracked** — the server
records "component X last matched exactly at timestamp T; grace expires
at T + window." Client cannot shift the clock to extend grace.

---

## §3 Lifecycle

### 3.1 Issue (install / first-run)

```
Client → Server (POST /api/shard/v3/issue):
  license_id         : UUID
  hwid_vector        : the 5-component tuple (not just hash)
  client_pubkey      : Ed25519 pubkey (freshly generated client-side; privkey never leaves device)
  client_build_id    : stub build hash for compat check
  nonce              : 32 bytes

Server:
  validates license_id (grant table lookup)
  computes hwid_vector_hash
  signs envelope with KMS key
  stores (license_id, hwid_vector_hash, rotation_counter, issued_at) in device_bindings
  issues rechallenge_token (12h validity, server-stored, HKDF of signing key + request_id)
  returns envelope + rechallenge_token

Client:
  generates Ed25519 keypair with BCryptGenRandom (platform CSPRNG)
  stores envelope at %LOCALAPPDATA%/<app>/shard.v3.bin
  stores rechallenge_token separately (DPAPI-wrapped) at %LOCALAPPDATA%/<app>/rechallenge.v3.bin
  stores privkey separately (DPAPI-wrapped) at %LOCALAPPDATA%/<app>/privkey.v3.bin
  zeroizes raw seed in memory immediately after DPAPI seal
```

**Device-key derivation — canonical decision (2026-11-03): client-generated,
DPAPI-sealed, never derivable server-side.** The Ed25519 private key is produced
on-device at issue time and sealed with DPAPI under user scope with
`CRYPTPROTECT_UI_FORBIDDEN`. The server receives and stores only the public half
(`client_pubkey` → `device_pubkey` in the signed envelope, §1). Server-side
compromise cannot recover any device's signing key because the server never held
it. See `docs/ATTESTATION_HYBRID_DESIGN.md §9.1` for the attestation layer's use
of this key and §9.2 for lifecycle coupling (shard rotation preserves the
keypair; explicit key rotation is a separate flow for compromise response and
device-migrate).

### 3.2 Verify (every launch)

```
Stub reads shard envelope.
Verifies Ed25519 signature against pinned public key.
Reads current HWID vector.
Scores against envelope's hwid_components bitmap.

  score >= 70: launch
  score 50-70: launch + queue async rechallenge
  score < 50: fail-closed with user prompt
```

Verify is **offline-first.** No network round-trip required at launch.
The attestation layer (`docs/ATTESTATION_HYBRID_DESIGN.md`) adds the
real-time authority as an async background refresh.

### 3.3 Rotate (triggered events)

| Trigger | Rotation layer | Flow |
|---|---|---|
| Time shard expiring in < 7d | Time | Server auto-rotates on next refresh |
| Admin upgrades grant | License | Admin API triggers new License + Rotation layers |
| Admin downgrades grant | License | Same + CRL entry for previous rotation_counter |
| Server detects anomaly (velocity/geo/fingerprint) | Rotation | Force rechallenge; new rotation_counter |
| Scheduled yearly key rotation (KMS) | Signature | New kms_key_id on next issue/rechallenge |

### 3.4 Revoke

CRL-style with two tiers:

- **Soft-revoke (grace week):** CRL lists rotation_counter cutoff; stub honors cached CRL; soft-revoked devices continue to work until the grace period expires (user is notified).
- **Hard-revoke (immediate):** CRL cutoff is "effective immediately"; stub refuses on next launch after CRL refresh.

CRL cache lifetime: 24h on client. If CRL fetch fails, client honors cached CRL for up to 7d (configurable), then fails-closed with user prompt.

### 3.5 Migrate (user-initiated HW swap)

```
User → Support flow → Admin API:
  grants migration_token (one-time use, 7d validity, server-signed)

Client (new device):
  POST /api/shard/v3/migrate with { migration_token, new_hwid_vector, client_pubkey }

Server:
  validates migration_token
  issues new envelope bound to new hwid_vector
  revokes previous device binding (adds its rotation_counter to CRL)
  stores audit entry with pre/post HWID vectors

Rate limit: 3 migrations per license per year (free), more via support.
```

---

## §4 Backend contract versioning

Protocol version advertised in HTTP header:

```
X-Shard-Protocol: 3.0.0
```

- **Major mismatch (3.x vs 4.x):** stub refuses — upgrade required
- **Minor mismatch (3.0 vs 3.2):** stub proceeds, logs warning (forward-compat on new optional fields)
- **Patch mismatch:** stub ignores (bugfix-only)

The in-tree `venice_server_shard_v3_qualification.json` already pins the
qualified source hashes; this header is a runtime complement.

---

## §5 Negative-path test matrix

Every row below must have a corresponding test fixture (Python or
native). Rows marked **CTest** mirror an existing native test; rows
marked **pytest** add Python-side coverage.

| # | Attack / fault | Expected behavior | Fixture |
|---|---|---|---|
| 1 | Broker digest mismatch (modified broker executable) | Bootstrap refuses, no shard produced | `test_broker_digest_mismatch.py` + CTest `broker_digest_test.c` |
| 2 | VSG3 frame malformed | Bootstrap exits, process tree dies | `test_vsg3_malformed.py` |
| 3 | VSG3 replay (old frame reused) | **Not prevented.** A static build's VSG3 frame carries nothing per launch, device or time, and there is no rotation counter on this path: a captured frame starts the build on any machine, forever, with no server and after revocation (red-team RT-4). Static mode is deprecated and obfuscation-grade (`lethe.py` needs `--allow-static-server-shard`). Launch-bound (KR2) builds refuse a replayed release: it is sealed to one launch's ephemeral key and challenge and expires after 120 s. A replayed signed grant *request* is refused server-side (nonce, ±5 min timestamp, superseded envelope) | No VSG3 replay fixture (replay succeeds by design). KR2 replay: `tests/test_shard_server.py` `test_launch_bound_release_is_sealed_to_the_stub`, `test_native_pack_publish_grant_and_launch`; request replay: `test_grant_refuses_forged_replayed_and_unentitled_requests`, `test_rechallenge_rotates_and_supersedes_the_old_envelope` |
| 4 | Trailing frame after EOF | Reject + log | `test_vsg3_trailing.py` |
| 5 | Elevated token source spoofed | Broker verifies token origin | `test_broker_token_source.py` |
| 6 | Pipe disconnected mid-frame | Clean failure, no partial state | `test_pipe_disconnect.py` |
| 7 | SHA-256 marker length ≠ 64 hex | Reject | `test_hash_length.py` |
| 8 | Clock skew > ±5 min | Time shard refuses | `test_clock_skew.py` |
| 9 | HWID component change < 30 weight | Pass with silent re-issue | `test_hwid_grace_minor.py` |
| 10 | HWID component change > 30 weight | Rechallenge | `test_hwid_grace_major.py` |
| 11 | Revoked rotation counter | Fail-closed with reason | `test_crl_cutoff.py` |
| 12 | CRL unreachable (network down) | Honor cached CRL ≤ 7d, soft-fail after | `test_crl_offline.py` |
| 13 | Builder secret rotated server-side | Old shards invalidated on next verify | `test_builder_rotation.py` |
| 14 | Concurrent launches (3 in parallel) | All verify, no double-count | `test_concurrent_verify.py` |
| 15 | Rate limit exceeded on issue | 429 with Retry-After header | `test_rate_limit_issue.py` |
| 16 | Rate limit exceeded on verify | 429 with Retry-After header | `test_rate_limit_verify.py` |
| 17 | Migration token reuse | Second use rejected | `test_migration_reuse.py` |
| 18 | Migration token > 7d old | Rejected | `test_migration_expiry.py` |
| 19 | Migration rate limit exceeded | 429 | `test_migration_rate.py` |
| 20 | License tier downgrade mid-session | Honored on next refresh | `test_tier_downgrade.py` |

Mirror relevant native cases in CTest.

---

## §6 Operational observability

### 6.1 Server-side metrics

```
shard_issue_rate            - counter, per license tier
shard_verify_rate           - counter, per outcome (pass/rechallenge/revoked/clock-skew)
shard_rechallenge_rate      - counter per cause (hwid_drift / anomaly / expired)
shard_revocation_trigger    - counter per cause bucket
shard_latency_p50/p95/p99   - histogram per endpoint
hwid_component_change_dist  - histogram keyed by which component drifted
grace_period_entries        - counter, split by tier
```

### 6.2 Client-side opt-in telemetry

```
shard_verify_latency        - histogram
hwid_vector_score           - gauge at verify time
crl_freshness_seconds       - gauge
rechallenge_reason          - counter
```

Collected only with user consent. Default off on consumer tier, default on for enterprise.

### 6.3 Dashboards

- **DAU/WAU/MAU** derived from unique license_id refreshes
- **HW churn rate** — rechallenge/issue ratio over time
- **Suspected sharing** — same license_id with distinct device_shards in short window
- **Revocation volume** — per cause bucket
- **Support-ticket correlation** — rechallenge events tagged with ticket IDs

---

## §7 KMS integration + builder-secret rotation

### 7.1 KMS wiring

Builder signing secret lives in **cloud KMS** (AWS KMS / Azure Key Vault / GCP Cloud KMS). Signing happens inside the HSM — raw key never materializes in server process memory.

```
server:
  constructs envelope bytes
  calls kms.Sign(key_id, SHA-256(envelope_bytes), Ed25519) → signature
  attaches signature + kms_key_id to envelope
```

### 7.2 Rotation cadence

- **Scheduled yearly rotation** — new key generated in KMS, previous keys retained for 2x rotation period (2 years) for in-flight verification
- **Emergency rotation** — triggered by any suspected key compromise; forces mass rechallenge via CRL
- **Audit log** every signing operation keyed by `request_id` + `license_id` + `kms_key_id`

### 7.3 Public key distribution

Pub keys baked into stub at build time. Rotation requires stub reissue — not a runtime concern (consistent with Lethe's build-time scope).

For retroactive verification of old shards signed under rotated keys, the stub carries a **key history** (up to N recent pub keys) and tries each. Rejected after key is removed from history (yearly).

---

## §8 Audit log schema

Database table `shard_audit`:

| Column | Type | Index |
|---|---|---|
| request_id | UUID | PK |
| license_id | UUID | idx |
| operation | enum (issue/verify/rechallenge/migrate/revoke) | idx |
| hwid_vector_hash | bytes[32] | idx |
| score | int (0-100) | — |
| outcome | enum (pass/rechallenge/revoked/rate_limit/clock_skew/malformed) | idx |
| source_ip_hash | bytes[32] (SHA-256(ip + salt) per GDPR) | — |
| user_agent | varchar(256) | — |
| kms_signing_key_id | u32 | — |
| timestamp | timestamptz | idx (time-series partition) |

Retention: **90 days hot** (queryable from dashboards), **2 years cold** (S3 glacier or equivalent).

GDPR considerations:
- Source IP hashed, salt rotated monthly
- `license_id` is a UUID not an email; user mapping lives in a separate PII-aware table
- Right-to-erasure handled by rewriting `license_id` to a zero UUID in the audit log while preserving aggregate metrics

**As implemented in `shard_server` (schema v3).** The `audit` table is an
append-only keyed hash chain (`shard_server/audit_chain.py`): each row stores
the previous row's hash, and `audit verify` reports edits, deletions,
reordering and tail truncation (a truncation back to an earlier, copied head
marker, or a full wipe, is caught only against a head recorded off the host:
`audit verify --expect-head`). Erasure (`audit erase LICENSE --yes`) keeps
`license_id` and instead clears the personal columns (IP hash, user agent,
HWID hash) behind a stored commitment, plus the license label and its
telemetry, and records itself as a chained row, so the chain stays
verifiable. Retention is tiered (`[audit_retention_days]`: routine, failure,
security; `audit prune`), pruned rows stay as chained skeletons until a
leading run is compacted behind a MAC'd anchor. `audit prune` runs only on a
chain that verifies, compaction re-verifies what it deletes, and the anchor
is bound to the chained retention record that justified it. The exported
head (`audit head`) carries its time, tier and the earliest time retention
could compact it away (once every row up to it has expired; never past a
chain record or a row kept forever), so `--expect-head` accepts a compacted
head only after that time. The chain
key rotates in epochs (`audit rotate-key`: a chained hand-over row MAC'd by
both keys). Operator changes (publishers, license allowances, signing keys,
the metrics token) are `admin` rows, and pre-v3 rows are chained only by an
explicit `audit backfill`, never by start-up or `audit verify`.

---

## §9 Rollout phases

| Phase | Scope | Gate |
|---|---|---|
| **P0 (shipped on cfb1912)** | V3 pipe protocol qualified, in-tree qualification file, 13 shard tests | ✓ |
| **P1** | Real native broker build with device-bound manifest + KMS wiring; first 10 rows of negative-path matrix; `OpenAPI` contract live; `X-Shard-Protocol` header | Signed e2e test green on owner rig for 2 weeks |
| **P2** | Layered envelope v2; HWID vector + composite scoring + grace policy; rechallenge endpoint | 2-week owner dogfood; HWID component change dist dashboards live |
| **P3** | Rotation counter + CRL + revocation (soft + hard); audit log complete | External security review; incident response runbook signed off |
| **P4** | Migration flow + rate limits + anomaly detection pipeline (velocity/geo/fingerprint) | 4-week dogfood; no legitimate-user false positives |
| **P5** | Flip from experimental → supported release path | Clean release gate + customer sign-off + migration from v2 envelope paths |

---

## §10 Open questions

1. **Chain of trust for migration tokens** — admin-API-only or self-serve for pro-tier? P4 decision.
2. **Multi-device support** — one license, two devices (owner's desktop + laptop)? If yes, how many? Hard cap or soft limit?
3. **Offline-first duration** — current design assumes CRL cache good for 7d; is that right for enterprise?
4. **Clock-skew tolerance** — ±5 min is generous for datacenter; could tighten to ±90s with NTP sync at launch.
5. **GDPR right-to-erasure** — zero-UUID preserves aggregates but loses forensic replay; alternative is encryption-at-rest with per-user key, destroy key on erasure.

---

## §11 Interactions

- **Attestation layer** (`docs/ATTESTATION_HYBRID_DESIGN.md`) sits on top; see that doc for the two-token model
- **Lethe packer** signs the stub binary with Authenticode outside Lethe; shard verification uses a separate Ed25519 pubkey baked into the stub at build time
- **Lethe `tracing/` module** — not implemented: it is a prototype that nothing in the packer or stub calls, so no packed output carries a per-customer mark and a leaked build cannot be traced, with or without the shard. Tracing is planned work; `tracing/lethe_tracing.py` lists what a real design needs (a keyed, collusion-resistant mark inside the decrypted payload, authenticated under a key the customer never holds)
- **Customer release** — the release's broker (`LETHE_BROKER_EXE_NAME`) is on the customer side; `LetheShardBootstrap.exe` is Lethe-side; the packed product is `LETHE_PACKED_EXE_NAME`. All names are build-time CMake settings of the bootstrap. See `docs/V3_BOOTSTRAP_COMPATIBILITY.md` for the inter-process contract

---

## §12 Cross-references

- `docs/V3_BOOTSTRAP_COMPATIBILITY.md` — three-process pipe contract
- `venice_server_shard_v3_qualification.json` — pinned source hashes
- `tests/test_server_shard_contract.py` — current contract tests
- `tests/test_shard_host_pin.py` — host-pin tests
- `tests/test_native_shard_runtime.py` — native runtime (currently skipped, un-skip at P1)
- `tools/qualify_v3_pipe_exe.py` — qualification tool
- `tools/hwid_spoofer/` — test harness for HWID binding validation (test-only tool; not shipped to customers)
- `docs/SHARD_V3_THREAT_MODEL.md` — threat model (companion)
- `docs/shard_backend_v3.yaml` — OpenAPI 3.1 contract (companion)
- `docs/ATTESTATION_HYBRID_DESIGN.md` — attestation layer sitting on top
