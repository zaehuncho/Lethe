# Attestation hybrid licensing layer — design (2026-11-03)

**Status:** design only. No attestation code exists yet. Prerequisite (Shard v3
pipe protocol) is qualified; see `docs/V3_BOOTSTRAP_COMPATIBILITY.md` and
`docs/venice_server_shard_v3_qualification.json`.
**Owner:** the maintainer.
**Scope:** first-party commercial IP protection for Lethe-protected x64 Windows
EXEs. Apache-2.0, `Copyright (c) 2026 zaehuncho`. This layer sits **on top of**
the Shard v3 architecture; it does not replace it.

---

## 0. Why hybrid

Three postures were on the table. Only the third meets the product constraints
(0 ms perceived launch **and** real-time server authority).

| Posture | Launch latency | Revocation lag | Anti-sharing | Observability | Offline |
|---------|----------------|----------------|--------------|---------------|---------|
| **Pure shard** (today) | 0 ms | hours (CRL-cached) | weak | none | yes |
| **Pure attestation** | 50–500 ms | real-time | strong | per-launch | breaks on ISP hiccup |
| **Hybrid** (this doc) | 0 ms | real-time at next refresh | strong | per-refresh | yes, until token expiry |

The hybrid uses the **Device Shard** (Shard v3) as the offline identity anchor —
device + license, verified locally with no network — and a short-lived
**Session Token** (24 h / 4 h / 1 h by tier) refreshed **asynchronously** in the
background. Launch never blocks on the network: the stub verifies the shard and
runs, then reconciles with the server out of band. Server authority becomes
effective at the next refresh. Observability and anomaly compute are paid
**per refresh**, not per launch, so infra cost is a function of active devices
per day, not of launches — a predictable, dimensionable load (see §6).

Cross-references to the parallel Shard v3 spec use the form
`SHARD_V3_COMPLETE_DESIGN.md §N`. The sections relied on are §1 Layered shards,
§2 HWID vector, §3 Lifecycle, §7 KMS.

---

## 1. Two-token model

### 1.1 Roles

- **Device Shard** — the 32-byte server-issued shard already defined by Shard v3
  (`SHARD_V3_COMPLETE_DESIGN.md §1`, delivered over the qualified `VSG3` pipe per
  `V3_BOOTSTRAP_COMPATIBILITY.md`). It is the **offline identity anchor**:
  it binds device + license and is what the stub verifies at launch. It is *not*
  a network credential and carries no expiry of its own beyond Shard v3's own
  lifecycle (`SHARD_V3_COMPLETE_DESIGN.md §3`).
- **Session Token (LST1)** — a short-lived, server-signed structure that conveys
  **real-time authority**: "this device, this license, is currently in good
  standing, with this policy, until `expires_at`." It is produced only by a
  successful challenge/response (§3) and cached locally. It is the object the
  server can let lapse (by refusing to refresh) or explicitly revoke (§6, revoke
  endpoint). The shard says *who you are*; the token says *whether you may, right
  now*.

The device keypair that signs attestation responses is **derived from the shard
seed** (§9), so possession of a valid token is cryptographically chained to
possession of a valid shard. Revoking the shard revokes attestation authority.

### 1.2 Session Token byte layout (`LST1`)

Fixed 256-byte big-endian structure, following the KR2 canonical-framing idiom in
`packer/key_release_protocol.py` (magic + version + fixed fields, strict
decoder, no trailing bytes). The **policy bundle** is delivered alongside the
token by `/respond` and referenced here by `policy_hash`; keeping it out of the
token keeps the token fixed-length.

```
off  size  field                 notes
---  ----  --------------------  ---------------------------------------------
  0     4  magic                 ASCII "LST1"
  4     1  version               0x01
  5     1  tier                  0=consumer 1=pro 2=enterprise
  6     2  flags (u16 BE)        bit0 SENSITIVE_GATE  (token authorizes sensitive features)
                                 bit1 GRACE_ELIGIBLE
                                 bit2 OBSERVE_ONLY    (P1 rollout; never fail-closed)
                                 bit3 RECHALLENGE_SOON (anomaly soft-flag)
  8    16  token_id              CSPRNG; root of the request-id chain (§6.3)
 24    32  license_id_hash       SHA-256(canonical license_id)
 56    32  device_shard_hash     SHA-256(issued device shard)        [SHARD_V3 §1]
 88    32  hwid_vector_hash      SHA-256(HWID vector snapshot)       [SHARD_V3 §2]
120    32  policy_hash           SHA-256(policy bundle in force)
152     8  issued_at  (u64 BE)   unix ms
160     8  expires_at (u64 BE)   unix ms — HARD TTL; past this the token is dead
168     8  refresh_after (u64)   unix ms — SOFT TTL; client refreshes at/after this
176    16  launch_id             correlates issue/verify/refresh (§6.3)
---       signed region = bytes[0 .. 192)
192    64  server_signature      Ed25519(server_session_key, bytes[0..192))
---       total = 256 bytes
```

Verification at launch (offline-capable): check magic/version, `expires_at > now`,
`not_before`/`issued_at <= now + skew`, and the Ed25519 signature against the
**pinned** server session public key (shipped in the build, rotated via release).
No network is needed to *use* a cached token; network is needed only to *obtain
or refresh* one.

### 1.3 Default TTLs per tier

`expires_at = issued_at + TTL`. `refresh_after = expires_at − refresh_lead`,
where `refresh_lead = min(1 h, TTL/2)`. The "< 1 h to expiry ⇒ refresh" rule in
§2 is the client floor; `refresh_after` is the server-chosen soft trigger.

| Tier | TTL (`expires_at − issued_at`) | refresh_lead | refresh_after offset | Grace (§5) |
|------|-------------------------------|--------------|----------------------|------------|
| consumer | 24 h | 1 h | issued_at + 23 h | 3 d |
| pro | 4 h | 1 h | issued_at + 3 h | 7 d |
| enterprise (sensitive features) | 1 h | 30 min | issued_at + 30 min | 30 d |

All values are **server-side policy**, delivered in the policy bundle and
re-evaluated every refresh; the table is the shipped default, not a constant in
the client. Enterprise's 1 h TTL applies to tokens carrying `SENSITIVE_GATE`;
an enterprise seat with no sensitive feature in use may be issued a longer token
by policy.

---

## 2. Launch state machine

Two concurrent tracks. The **launch track** never waits on the network. The
**reconciliation track** runs async and only ever gates *sensitive features*,
never the base launch (until P5 fail-closed enforcement — see §10).

```
                         COLD_START
                             |
                   read device shard (pipe, offline)   [SHARD_V3 §1]
                             |
                     verify shard + HWID binding        [SHARD_V3 §2]
                        /            \
                     fail            ok
                      |               |
                 SHARD_INVALID     LAUNCH  <-- app runs here, 0 ms, unconditionally
              (Shard v3 failure;      |
               not this layer)        +----------------------------------+
                                      |                                  |
                            (launch track continues)        (reconciliation track, async)
                                                                         |
                                                              read cached Session Token
                                                               /        |          \
                                                         missing   expires_at<=now   valid
                                                            |            |             |
                                                     FIRST_ATTEST     GRACE?        refresh_after<=now?
                                                       (§3)          (§5)           /          \
                                                            \          |          yes           no
                                                             \         |           |             |
                                                              \        |     REFRESH_INFLIGHT   TOKEN_OK
                                                               \       |      /    |      \     (idle; re-check
                                                                \      |   ok   fail   revoked  at refresh_after)
                                                                 \     |    |      |        |
                                                                  \    |  swap   keep    REVOKED
                                                                   \   |  token  token->  (fail-closed on
                                                                    \  | TOKEN_OK retry    next sensitive
                                                                     \ |          /backoff  gate; see §5)
                                                                      \|         /
                                                                   (sensitive-feature gate consults
                                                                    current cached token state)
```

### 2.1 Transition table

| From | Event | To | Effect on user |
|------|-------|----|----------------|
| COLD_START | shard verifies | LAUNCH | app starts immediately |
| COLD_START | shard invalid | SHARD_INVALID | Shard v3 handles; outside this layer |
| LAUNCH | cached token valid, `refresh_after > now` | TOKEN_OK | none |
| LAUNCH | cached token valid, `refresh_after <= now` | REFRESH_INFLIGHT | none (background) |
| LAUNCH | no cached token | FIRST_ATTEST | base ok; sensitive features wait on attest |
| LAUNCH | `expires_at <= now`, within grace | GRACE | banner; sensitive features per grace policy |
| LAUNCH | `expires_at <= now`, grace exhausted | FAIL_CLOSED | "reconnect to verify your license" |
| REFRESH_INFLIGHT | server returns token | TOKEN_OK | none; token swapped atomically |
| REFRESH_INFLIGHT | network/transport fail | TOKEN_OK (stale) | **none** — keep current token until its `expires_at`; retry on backoff |
| REFRESH_INFLIGHT | server anomaly rechallenge | REFRESH_INFLIGHT | none; one extra round trip (§4) |
| REFRESH_INFLIGHT | server revokes (shard/session) | REVOKED | sensitive features blocked at next gate |
| TOKEN_OK | clock reaches `refresh_after` | REFRESH_INFLIGHT | none |
| TOKEN_OK | clock reaches `expires_at`, no refresh | GRACE | enter grace (§5) |
| GRACE | refresh succeeds | TOKEN_OK | banner clears |
| GRACE | grace window elapses | FAIL_CLOSED | reconnect dialog |
| FIRST_ATTEST | attest succeeds | TOKEN_OK | sensitive features unlock |
| FIRST_ATTEST | offline / fail | FIRST_ATTEST (retry) | base runs; sensitive features stay locked |

### 2.2 The refresh-fails-while-launching path (called out explicitly)

This is the common degraded case and must be invisible when the current token is
still valid:

1. App has already reached `LAUNCH` and is running (shard verified offline).
2. Reconciliation reads a cached token that is valid but past `refresh_after`;
   it enters `REFRESH_INFLIGHT`.
3. The refresh **fails** (ISP hiccup, server 5xx, timeout).
4. The client stays on the **current cached token** and schedules a retry with
   jittered exponential backoff (base 30 s, cap 15 min). No user-visible effect:
   the token is still inside `expires_at`.
5. If retries keep failing until `now >= expires_at`, the machine transitions
   `TOKEN_OK → GRACE` (§5). Only if grace is also exhausted does the user ever
   see the reconnect dialog.

A failed refresh never downgrades a still-valid token and never blocks launch.

---

## 3. Challenge / response protocol

Transport: HTTPS with **certificate pinning** (threat model T6). Both messages
follow the KR2 canonical-framing discipline (fixed tags, increasing order, strict
bounds, reject trailing bytes). Two signature domains are in play:

- **Server session key (Ed25519)** — signs challenges and issued tokens. Public
  key pinned in the client build; private key in KMS (`SHARD_V3 §7`).
- **Device key (Ed25519)** — signs responses; derived from the shard seed (§9),
  so it is bound to device + HWID + license.

### 3.1 Server → client: challenge

| field | size | notes |
|-------|------|-------|
| nonce | 32 B | CSPRNG, single-use, bound to a server-side pending record with short TTL (default 60 s) |
| server_time | 8 B u64 | unix ms, authoritative clock |
| policy_hash | 32 B | SHA-256 of the policy bundle the server intends to issue |
| previous_rtt | 4 B u32 | last observed round-trip ms for this device (0 if unknown); feeds latency anomaly |
| challenge_id | 16 B | correlation id; echoed in response |
| server_signature | 64 B | Ed25519(server_session_key) over the above; lets the client reject injected/forged challenges before signing anything |

### 3.2 Client → server: response

| field | size | notes |
|-------|------|-------|
| challenge_id | 16 B | echo |
| nonce | 32 B | echo (replay defense, T2) |
| device_shard_hash | 32 B | SHA-256 of the in-use shard [SHARD_V3 §1] |
| hwid_vector_hash | 32 B | SHA-256 of current HWID vector [SHARD_V3 §2] |
| process_fingerprint | 32 B | SHA-256(stub_build_id ‖ orion_build_id ‖ manifest_hash) |
| ↳ stub_build_id | 32 B | Lethe stub build-id (the signing-stable PE content id already defined for server-shard mode) |
| ↳ orion_build_id | 32 B | release build-id of the customer's broker and packed product (the field keeps its historical wire name; see `attestation_v1.yaml`) |
| ↳ manifest_hash | 32 B | signed customer manifest hash |
| running_pid_count | 2 B u16 | count of live processes of this protected image |
| memguard_active_pages | 4 B u32 | from `memguard_get_activation_stats()` |
| memguard_total_pages | 4 B u32 | server computes ratio = active/total |
| tamperguard_status | 4 B u32 | bitfield: anti-debug, anti-dump, bind hash-pin (reserved: bind is not enforced in this release), process-hardening state |
| client_time | 8 B u64 | unix ms (clock-skew check) |
| device_signature | 64 B | Ed25519(device_private_key) over all preceding fields |

The three fingerprint components are sent individually **and** as the combined
hash so the server can both match exactly and tell the operator *which* component
diverged.

### 3.3 Server validation (all must pass; any hard-fail ⇒ no token)

| check | rule | fail action |
|-------|------|-------------|
| clock skew | `|server_time − client_time| < 5 min` | reject (rechallenge once) |
| nonce freshness | nonce matches an unconsumed pending record; consume on use | reject |
| signature | device_signature verifies against the registered device pubkey for this shard | reject |
| shard match | `device_shard_hash` == value issued for this `license_id` and not revoked | reject (revoked ⇒ hard) |
| HWID grace | `hwid_vector_hash` within binding grace of the registered vector (`SHARD_V3 §2`) | rechallenge / flag (§4) |
| fingerprint | `process_fingerprint` matches a currently-shipped release row | flag / reject (§4) |
| singleton | `running_pid_count == 1` | flag (concurrent instance) |
| memguard health | `active/total` ratio within policy band (not pathologically low) | flag |
| velocity/geo | not anomalous (§4) | rechallenge / flag / revoke |

On full pass the server issues an `LST1` token (§1.2) plus the policy bundle, and
records the refresh in the observability store (§8) and the velocity/geo history
(§4, §7).

---

## 4. Anomaly detection pipeline

Every refresh is scored by four independent detectors. Each emits one of four
actions; the **strongest** action across detectors wins (`revoke > flag >
rechallenge > allow`).

| Detector | Signal | Default threshold | Action ladder |
|----------|--------|-------------------|---------------|
| **Velocity** | same `device_shard_hash` refreshing from IPs implying impossible movement in a short window | 2 distinct /24s within 60 s, OR >5 distinct /24s in 1 h | 1→rechallenge, 2→flag, ≥3→revoke-candidate |
| **Geo** | country change faster than feasible travel | country A→B with Δt < great-circle / 900 km·h⁻¹ | flag; repeat within 24 h → revoke-candidate |
| **Fingerprint** | `process_fingerprint` matches no shipped build row | no match in release registry | reject refresh; repeat → flag for build-leak review |
| **HWID delta** | binding similarity score drops unexpectedly across refreshes (`SHARD_V3 §2`, 0–100 scale: pass ≥70 / rechallenge 50–70 / fail <50) | score drop > 15 points between consecutive refreshes, or any drop crossing a band boundary | rechallenge; sustained drop → flag (spoofer, §7) |

Actions:

- **allow** — issue token normally.
- **rechallenge** — issue a fresh nonce immediately; one extra round trip. Two
  consecutive rechallenge failures escalate to flag.
- **flag** — issue token (observe-only until P5) but write an `anomaly` record
  and surface it in the review queue. Flagged devices get shorter TTLs by policy.
- **revoke** — refuse the refresh and mark the session (and optionally the shard,
  via the revoke endpoint §6) revoked. A revoke on a device is always preceded by
  at least one `revoke-candidate` flag unless the signal is unambiguous (e.g.
  fingerprint matching a known-leaked build).

**Review flow.** Flags land in a queue keyed by `license_id` with the
correlating `request_id` chain (§6.3), the triggering detector, and the raw
signals. An operator can: dismiss (false positive, whitelist the pattern),
down-rank (reduce TTL, keep watching), or confirm (trigger `/revoke`). Confirmed
revokes and auto-revokes both write to the same audit log as the KR2 transcripts
(`packer/key_release_protocol.py` `encode_transcript`). No fully automatic shard
revocation ships before P3; until then the pipeline is advisory (observe-only).

---

## 5. Grace / fallback paths

The product promise is "offline launches keep working; the network is only ever
needed to *re-verify*." The grace machinery makes a transient outage invisible
and a sustained one gracefully terminal.

1. **Refresh fails (transport).** Continue on the current token until its
   `expires_at`. Retry with jittered backoff (base 30 s, cap 15 min). No UI.
2. **Token expires with no successful refresh.** Enter **grace**: the app keeps
   running, a non-modal banner explains "working offline — reconnect to verify
   your license," and sensitive features follow the grace policy for the tier
   (default: allowed during grace, logged, `RECHALLENGE_SOON` set on next token).
3. **Grace window per tier** (configurable server-side, delivered in the policy
   bundle; the client enforces whatever the last valid token carried):
   - consumer **3 days**, pro **7 days**, enterprise **30 days**.
4. **Grace exhausted.** **Fail-closed**: a user-friendly modal — *"We couldn't
   verify your license. Reconnect to the internet and reopen to continue."* —
   blocks sensitive features (and, from P5, blocks launch). The base app may
   remain in a read-only/safe state where the product allows it.
5. **Offline-first launches.** A cached, unexpired token launches with zero
   network. First-ever run (no token yet) launches the base app but keeps
   sensitive features locked until the first successful attest (`FIRST_ATTEST`).

Grace is measured from `expires_at`, not from the last failed attempt, so a
device cannot extend grace by going offline repeatedly. The grace clock is
stored in the token/cache and validated against server time at the next contact.

---

## 6. Server-side infrastructure sketch

### 6.1 Rate limits

| Scope | Default | Burst | On exceed |
|-------|---------|-------|-----------|
| per `license_id` | 1 refresh / 5 min | 10 | 429 + `Retry-After`; counted as velocity signal if sustained |
| per IP | 10 refreshes / min | 20 | 429 + `Retry-After` |
| per `device_shard_hash` | 1 refresh / 5 min | 10 | 429; repeated bursts → flag |

Limits are token-bucket counters in the cache (§6.4). Challenge requests are
rate-limited at 2× the respond limits (a challenge is cheap but must not be a
nonce-exhaustion vector).

### 6.2 Load profile and dimensioning

Steady state: `100,000 devices × 1 refresh/day = 100000 / 86400 ≈ 1.16 req/s`.
Launch-window peak at 10× ≈ **12 req/s**. Per refresh the server does: 1 Ed25519
verify (~40 µs), ~4–6 cache ops (sub-ms each), 2–4 anomaly lookups (velocity set,
geo history), 1 Ed25519 sign (~20 µs). CPU per request is dominated by the
anomaly lookups, not crypto; call it ~1–2 ms of service time.

At 12 req/s and ~2 ms service time, utilization on a single modest core is
`12 × 0.002 = 2.4%`. The system is **not** compute-bound at this scale; it is
bound by (a) availability during the peak and (b) the anomaly store's write
throughput. Recommended baseline: **2 stateless app instances** behind a load
balancer (N+1 for rolling deploys, not for throughput), one **Redis** primary +
replica for the token/rate-limit/velocity store, and the durable audit log on the
existing KR2 transcript sink. Headroom to ~1,000 req/s (≈100× the modeled peak)
without re-architecting. Alert when sustained req/s exceeds 5× steady, which
implies either growth or an attack.

### 6.3 Request-ID correlation

A single `request_id` chain ties **issue → verify → refresh** together. The
`token_id` (LST1 bytes 8–24) is the root; each challenge/respond/refresh carries
it and a monotonic step index in the `X-Lethe-Request-Id: <token_id>.<step>`
header and in the audit record. This mirrors the KR2 transcript model
(`encode_transcript` binds request+grant), extended across the token's lifetime
so an investigator can replay a device's whole session.

### 6.4 Session-token store schema (key-value / Redis)

Session tokens are short-lived and reconstructable, so the hot store is a cache,
not the system of record (the audit log is). Suggested keys:

```
session:{token_id}            HASH   tier, license_id_hash, device_shard_hash,
                                     hwid_vector_hash, policy_hash, issued_at,
                                     expires_at, flags, request_id
                                     TTL = expires_at + max(grace)      (auto-expire)
device:{device_shard_hash}:ips  ZSET  member=ip/geo, score=unix_ms      (velocity/geo; TTL 1 h)
license:{license_id_hash}:devices SET device_shard_hash                (sharing, §7; TTL 24 h)
device:{device_shard_hash}:hwid LIST last K hwid_vector_hash snapshots  (HWID delta, §4)
rl:lic:{license_id_hash}       STRING token-bucket counter             (TTL window)
rl:ip:{ip}                     STRING token-bucket counter             (TTL window)
revoked:session:{token_id}     STRING 1                                (explicit revoke; TTL=expires_at)
revoked:shard:{device_shard_hash} STRING reason                        (durable; also in audit log)
nonce:{nonce}                  STRING challenge_id                     (TTL 60 s, single-use)
```

Durable records (shard revocations, confirmed anomalies, audit transcripts) also
go to the authoritative store; Redis is the fast path, rebuildable from it.

---

## 7. Account-sharing detection

Two populations, two signatures:

- **Credential sharing (multiple machines, one license).** Multiple *distinct*
  `device_shard_hash` values refreshing against the same `license_id` inside a
  short window. Default: >1 distinct active shard per seat-count in a rolling
  1 h window. Enterprise seats encode their seat count in policy; exceeding it is
  the signal. Action: challenge all involved devices; flag the license; optional
  `/revoke` of the newest shard(s) over the seat limit.
- **HWID spoofer (one shard, shifting hardware).** The *same* `device_shard_hash`
  presenting *different* HWID vectors across refreshes beyond the binding grace
  (`SHARD_V3 §2`). This is a cloned shard on changing hardware or a spoofing tool.
  Action: rechallenge; sustained → flag → revoke the shard (which, by §9, kills
  attestation authority for every clone).

Both detectors read the `license:*:devices` set and `device:*:hwid` history from
§6.4. Both are advisory until P2 (sharing) / P3 (automated action) per §10.
Residual limits are honest: a LAN of genuinely-separate machines behind one NAT
looks like one IP (velocity under-counts), and a disciplined attacker who
refreshes one device at a time stays under the window. These are *detection*
signals that raise cost and feed review, not proofs.

---

## 8. Observability + metrics

### 8.1 Server metrics

- `attest_refresh_rate` (req/s, by tier)
- `attest_outcome` split: `success` / `fail` / `rechallenge` / `revoked`
- `attest_anomaly_fires` by category: `velocity` / `geo` / `fingerprint` /
  `hwid_delta` / `sharing`
- `attest_grace_entries` by tier
- `attest_latency_server` (handler service time), `attest_ratelimit_429` count

### 8.2 Client metrics (reported on next successful refresh, best-effort)

- `refresh_latency_ms` (round trip observed by client; feeds `previous_rtt`)
- `time_in_grace_ms` since last valid token
- `reason_for_last_fail` enum: `transport` / `timeout` / `server_5xx` /
  `rechallenge_exhausted` / `revoked`

### 8.3 Dashboards

- **DAU/WAU/MAU** derived from distinct `device_shard_hash` per period in refresh
  data (refresh is the natural heartbeat).
- **HW churn rate** from HWID-vector deltas per device over time.
- **Suspected-sharing count** from §7 detectors (licenses over seat count).
- **Support-ticket correlation** — join `reason_for_last_fail` and
  `attest_grace_entries` against the support queue to catch systemic outages
  (e.g. a region-wide ISP event) before they read as license problems.

Privacy: metrics are keyed by hashes (`device_shard_hash`, `license_id_hash`),
not raw identifiers, consistent with the hashing already used on the wire.

---

## 9. Interaction with Shard v3

### 9.1 Device key generation (client-side, DPAPI-sealed)

**Decision (2026-11-03):** the device keypair is **client-generated**, sealed on
the device, never derivable server-side. This resolves the open item previously
tracked here and in §11.7; the HKDF-from-shard-seed model is **rejected**.

The attestation device keypair is **Ed25519** — confirmed by `SHARD_V3 §1`, whose
device-layer envelope already carries `device_pubkey : 32 bytes (Ed25519, used
for attestation signing)`. Ed25519 is therefore the *shard-defined* attestation
scheme, deliberately distinct from KR2's ECDSA-P256 key-release signatures
(`packer/key_release_crypto.py`) so the two signing roles can never be confused
or cross-used.

**Generation and sealing.** At first-run (or at shard issuance, whichever happens
first on this device), the stub generates a fresh Ed25519 keypair using the
platform CSPRNG (`BCryptGenRandom` on Windows). The private key is immediately
sealed with DPAPI (`CryptProtectData` with `CRYPTPROTECT_UI_FORBIDDEN` and user
scope) and written to
`%LOCALAPPDATA%/<app>/privkey.v3.bin` per `SHARD_V3 §3` client-side storage. The
public key is registered with the server as part of the shard issue flow (the
`client_pubkey` field in `SHARD_V3 §3`'s issue request) and bound into the signed
device-layer envelope at `device_pubkey` (`SHARD_V3 §1`).

```
# At shard issue (client side):
seed32              = BCryptGenRandom(32)              # platform CSPRNG
device_private_key  = Ed25519 private key from seed32
device_public_key   = Ed25519 public key
sealed_blob         = DPAPI_Protect(seed32, scope=user, flags=UI_FORBIDDEN)
write(%LOCALAPPDATA%/<app>/privkey.v3.bin, sealed_blob)
POST /shard/issue { client_pubkey: device_public_key, ... }   # SHARD_V3 §3
# seed32 is zeroized immediately after DPAPI seal; private key is reconstructed
# on each attestation sign by DPAPI_Unprotect + Ed25519 key reconstruction.
```

**Properties this chooses.**
- Compromise is **bounded to the device**: a server-side breach cannot recover
  any device's private key, because the server never held it.
- The shard seed is **never exposed** to the stub beyond its envelope use. This
  closes the enlarged attack surface the HKDF model would have required (shard
  seed usable to re-derive the keypair implies the stub holds a secondary secret
  of equal value to the pubkey registration).
- HWID rebind preserves the keypair (see §9.2 revised).
- The private key must be re-sealed if the user profile moves between machines,
  which is correct — a cross-machine migration should force re-attestation per
  `SHARD_V3 §3` migration flow.

**Properties this gives up (and why they are fine).**
- No automatic key rotation on shard rotation. Shard rotation changes the shard
  envelope but the keypair persists. Explicit key rotation is a separate flow
  (compromise response, device-migrate, policy-driven rotation) handled via
  `/shard/migrate` + re-register. See §9.2.
- Deterministic HWID-rebind preservation (same key across HWID shifts) is now
  automatic from the fact that the key never changes except by explicit flow —
  there is no HWID-in-salt step to re-run.

### 9.2 Lifecycle coupling

- **Shard revocation ⇒ attestation revocation.** When Shard v3 revokes a device
  shard (`SHARD_V3 §3`), the server marks `revoked:shard:{device_shard_hash}`.
  Every subsequent `/respond` and refresh for that shard is refused. Existing
  cached tokens expire on their own TTL and cannot be refreshed — real-time
  authority is reasserted within one TTL.
- **Shard rotation ⇒ keypair persists.** Rotating the shard (`SHARD_V3 §3`)
  issues a new envelope but **does not** regenerate the device keypair. The
  server retains the already-registered `device_pubkey` and binds it into the new
  envelope. The sealed private key on disk is untouched. In-flight tokens remain
  valid until `expires_at` and refresh normally against the rotated shard.
- **Explicit key rotation.** Compromise response, policy-driven rotation, and
  device-migrate flows (`/shard/migrate`) regenerate the keypair: a fresh Ed25519
  pair is created client-side with the sealing procedure of §9.1, the new
  `client_pubkey` is submitted and bound into a rotated envelope, and the old key
  is retired server-side. In-flight tokens signed under the old key remain valid
  until `expires_at`, then refresh under the new key.
- **HWID rebinding.** A legitimate hardware change that Shard v3 accepts (within
  grace, `SHARD_V3 §2`) **preserves** the device keypair — the sealed privkey is
  independent of the HWID vector. The device re-registers the (unchanged) public
  key against the new HWID vector as part of the rebinding flow; this keeps the
  envelope's `device_pubkey` field consistent with the server's canonical copy.
  An *illegitimate* HWID shift fails the binding-grace check (§3) before it can
  register anything, and the sealed keypair is unaffected.

The shard remains the authoritative identity (the bootstrap contract in
`V3_BOOTSTRAP_COMPATIBILITY.md` keeps the broker's signed manifest, device
proof, and server revocation authoritative); attestation is strictly a
real-time-authority layer chained to it.

---

## 10. Rollout phases

| Phase | Gate / deliverable | Enforcement |
|-------|--------------------|-------------|
| **P0** | Shard v3 in place and qualified (`venice_server_shard_v3_qualification.json`). Prereq, done. | n/a |
| **P1** | `/challenge` + `/respond` endpoints and stub client shipped. Tokens issued and cached. `OBSERVE_ONLY` flag set on every token. | observe-only; nothing is ever blocked |
| **P2** | Grace policy + account-sharing detection (§5, §7). Grace banners live. Sharing flags populate the review queue. | advisory |
| **P3** | Anomaly pipeline (§4) live with automated rechallenge; flagged → shorter TTL; operator-confirmed revoke via `/revoke`. | semi-automatic (human in loop for revoke) |
| **P4** | Per-tier TTLs + rate limits (§1.3, §6.1) tuned from P1–P3 data. | policy tuning |
| **P5** | Fail-closed enforcement (§5.4): clear `OBSERVE_ONLY`; grace exhaustion blocks sensitive features (then launch). | enforcing |

Each phase is independently shippable and reversible by flipping the policy
bundle (and, for P5, the `OBSERVE_ONLY` bit) server-side — no client redeploy
needed to roll back enforcement.

---

## 11. Open questions

1. **Server session-key rotation cadence.** The client pins the server session
   public key. How often does it rotate, and do we ship an overlap window (two
   pinned keys) so rotation never bricks offline clients? Leaning: dual-pin with
   a release-length overlap, but this touches the release process, not just this
   layer.
2. **Clock-skew on tampered clients.** The 5-min skew check uses `client_time`,
   which a hostile client controls. `server_time` in the token and grace-clock
   validation at next contact bound the damage, but a client that both blocks the
   network *and* fast-forwards its clock can expire a token early to force grace.
   Is that a problem worth solving, or acceptable (it only *reduces* their own
   authority)? Current stance: acceptable.
3. **`running_pid_count == 1` vs legitimate multi-window apps.** Some products
   legitimately run helper processes of the same image. Is the singleton check a
   hard rule, a per-product policy, or a soft flag only? Defaulted to **flag**,
   not reject, pending product input.
4. **Seat-count source of truth.** §7 sharing detection needs the per-license
   seat count. Does it live in the licensing DB that issues shards, delivered in
   the policy bundle, or both? Assumed delivered in policy bundle; needs confirm.
5. **Nonce store durability during failover.** Nonces live in Redis with a 60 s
   TTL. A primary→replica failover could drop pending nonces and force a
   rechallenge for in-flight clients. Acceptable (one extra round trip), but worth
   confirming the replica lag is < nonce TTL.
6. **memguard_health threshold** has no empirical band yet — the ratio's normal
   distribution depends on the product's working set. P1 observe-only data should
   set the band before it gates anything in P3.
7. ~~**Device-key derivation vs. shard issue flow.**~~ **Resolved 2026-11-03:
   client-generated, DPAPI-sealed.** See §9.1 for the chosen model and §9.2 for
   lifecycle coupling under this decision. Rationale: (a) private-key compromise
   is bounded to the device — a server-side breach cannot recover any client's
   signing key, because the server never held it; (b) the shard seed is not
   exposed to the stub as a secondary secret of equal value to the pubkey
   registration — the HKDF model would have enlarged the stub's secret surface;
   (c) deterministic HWID-rebind preservation is now a free property because the
   key never changes except by explicit rotation flow. Deliberate trade-off
   accepted: shard rotation no longer rotates the signing key — a separate
   explicit rotation flow handles compromise response and device migration (§9.2).
   This is the one place the brief and the parallel shard doc genuinely disagree.
   (The *scheme* — Ed25519 — is not in question; `SHARD_V3 §1` already fixes it.)
```
