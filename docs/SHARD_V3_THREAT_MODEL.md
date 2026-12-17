# Shard v3 — threat model (2026-11-03)

**Status:** companion to `docs/SHARD_V3_COMPLETE_DESIGN.md`.

Documents in-scope threats, out-of-scope boundaries, and architectural
assumptions for the server shard v3 licensing architecture. Follows the
same structure as `docs/ATTESTATION_THREAT_MODEL.md` and interoperates
with it.

---

## §1 Assets and boundaries

### 1.1 Assets protected

| Asset | Value | Location |
|---|---|---|
| License grant integrity | Business continuity | Server-side grant table |
| Device binding | Anti-piracy | `shard_audit.hwid_vector_hash` |
| Builder signing authority | Chain of trust for all shards | Cloud KMS (HSM-backed) |
| Revocation authority | Incident response | Server-side CRL table |
| Audit trail | Forensics + GDPR | `shard_audit` table |

### 1.2 Boundaries

| Boundary | Trust | Enforcement |
|---|---|---|
| Lethe-signed envelope ← → stub verifier | Ed25519 signature | Pub key baked into stub at build time |
| Stub ← → Windows OS | Standard Windows user-mode trust | Not Lethe's concern |
| Lethe server ← → KMS | HSM boundary | Cloud provider's HSM attestation |
| Lethe server ← → audit log | Append-only commit log | Database transaction isolation |
| Issuance TLS ← → client | Public-key pinning | Stub-embedded cert pins |

### 1.3 Trust zones

```
┌────────────────────────────────────────────┐
│ TRUSTED: Lethe build pipeline               │
│   - Signing key material (never materializes│
│     outside KMS)                            │
│   - Builder-secret rotation ritual          │
├────────────────────────────────────────────┤
│ HALF-TRUSTED: Lethe server-side             │
│   - KMS calls (through HSM)                 │
│   - Audit log writes (append-only)          │
│   - CRL updates (two-person authorization)  │
├────────────────────────────────────────────┤
│ UNTRUSTED: Client device                     │
│   - Shard envelope (signed; verifier trusts │
│     signature, not content provenance)      │
│   - HWID vector read at verify (self-reported│
│     but checked against pack-time binding)  │
└────────────────────────────────────────────┘
```

---

## §2 In-scope threats

### T1 — Shard theft between devices

**Attack scenario.** User A exfiltrates their signed shard envelope and
delivers it to User B (friend, open market, etc.). User B tries to run
Lethe-packed software with User A's shard.

**Mitigation layer.** Device binding — the shard embeds a
`hwid_vector_hash` committing to User A's hardware fingerprint. User B's
device produces a different HWID vector at verify; score drops below the
pass threshold.

**Residual risk.** User B emulates User A's hardware fingerprint (HWID
spoofer). The threat is reduced to a cost calculation: the HWID vector
spans 5 components with weights 10-30, so a full spoof requires faking
CPU brand, motherboard UUID, OS SID, drive serial, and MAC — not trivial
but achievable with determined effort. The attestation layer
(`docs/ATTESTATION_HYBRID_DESIGN.md`) catches this via velocity + geo +
fingerprint signals when the spoofed shard is used in anomalous patterns.

**Test fixture.** `test_shard_theft_wrong_hwid.py` + the
`hwid_spoofer` tool's negative-case fixture.

---

### T2 — Shard replay (old envelope reused)

**Attack scenario.** User A had a license, got revoked / expired. They
hold their old envelope and try to run again.

**Mitigation layer.** Rotation counter — every issue/rechallenge produces
a strictly monotonic `rotation_counter` within a license_id. CRL
publishes a cutoff; stub rejects any envelope with counter ≤ cutoff.

**Residual risk.** If the CRL hasn't propagated to the stub (offline
device, cache stale), the stale envelope works until next CRL refresh.
Grace period for CRL staleness is 7d (default) — tight enough that most
revocations take effect quickly, loose enough that transient network
failures don't lock out legitimate users.

**Test fixture.** `test_shard_replay.py` + the negative-path matrix row
#3.

---

### T3 — Builder secret extraction

**Attack scenario.** An attacker compromises Lethe's build server and
tries to exfiltrate the Ed25519 signing key to forge arbitrary shards.

**Mitigation layer.** Signing key lives in cloud KMS, HSM-backed. Raw
key never materializes outside the HSM — signing is done via KMS API
calls that pass bytes-to-sign in and get signature-bytes out. The
compromise required is HSM compromise, not server compromise.

**Residual risk.** HSM compromise is possible but changes the threat
class to "nation-state resources" (out of scope). Audit log records
every KMS signing operation; forensic replay catches unauthorized use
within hours. Scheduled yearly key rotation + emergency rotation on any
suspicion limits blast radius.

**Implementation status (shard_server).** `shard_server/kms.py` adds AWS KMS,
Google Cloud KMS and PKCS#11 backends, selected per role in
`shard-server.toml` `[kms]`. In `kms` mode the envelope (Ed25519), release
(P-256) and device CA keys never reach the server; the data key is stored
only wrapped by the KMS (envelope encryption) and unwrapped at start. Two
honest gaps remain: Ed25519 is not available in every HSM (Cloud KMS offers
it at the SOFTWARE level only; PKCS#11 needs v3.0 `CKM_EDDSA`), in which case
the envelope key is `wrapped` (local Ed25519 key, KMS-wrapped at rest, in
memory while running); and a live server compromise can still *use* `kms`
keys while it holds the server's credentials, and reads the unwrapped data
key from memory. The default deployment (`backend = "local"`) is unchanged:
plain key files. See `shard_server/README.md`, "Keys in a KMS or HSM".

**Test fixture.** Not directly testable from Lethe code (requires live
HSM); `tests/test_shard_kms.py` drives every backend adapter against fakes of
the provider SDKs, plus an opt-in SoftHSM2 test; covered by cloud provider's
HSM attestation + the
`test_builder_rotation.py` fixture verifying old shards get invalidated
on key rotation.

---

### T4 — MITM on issuance

**Attack scenario.** Attacker intercepts the `POST /api/shard/v3/issue`
request between client and server, modifies the HWID vector or returns
a forged envelope.

**Mitigation layer.** TLS 1.3 + certificate pinning in the stub. The
stub refuses to connect to any server whose certificate doesn't match
the pinned cert. The signing key is independent of the TLS cert — even
if an attacker breaks TLS, they can't produce a validly-signed
envelope without KMS.

**Residual risk.** A compromised root CA could issue a certificate
matching the pinned CA path. Pin at the cert level, not the CA level,
to eliminate this. Rotate pins on a yearly cadence, overlapping two
pins during each rotation.

**Test fixture.** `test_cert_pin_mismatch.py` verifying the stub
rejects a mismatched cert.

---

### T5 — Revocation evasion

**Attack scenario.** Attacker blocks the client's access to the CRL
endpoint to run a revoked shard indefinitely.

**Mitigation layer.** Dual-layer:

1. CRL cache has a 7d expiry; after that, stub fails-closed (user prompted to reconnect).
2. Attestation session tokens have ≤24h-7d TTL; even if CRL is unreachable, the attestation layer refuses to issue new session tokens for a revoked license_id, so protected features degrade within one token TTL.

**Residual risk.** For revocation events that need faster-than-TTL
response (e.g. an active abuse case), the "hard revoke" tier shortens
all affected license TTLs to the minimum tier (1h for enterprise). Full
effective-immediately revocation requires network reach.

**Test fixture.** `test_crl_offline.py` + `test_hard_revoke.py`.

---

### T6 — Clock manipulation

**Attack scenario.** Attacker sets system clock to extend time shard
validity, or compresses it to force a desired rotation path.

**Mitigation layer.** Server-side clock is authoritative. Verify flow
compares `client_time` against `server_time` from attestation challenge
response; skew > ±5 minutes → fail-closed. Time shard's `not_before` /
`not_after` are compared against server-authoritative time, not client
clock.

**Residual risk.** Full offline operation relies on cached time
anchors. If the user genuinely has no network for weeks, their clock
drift accumulates. The 7d CRL cache grace indirectly bounds this.

**Test fixture.** `test_clock_skew.py` (negative-path matrix row #8).

---

## §3 Summary table

| Threat | Primary mitigation | Residual risk | Catching layer |
|---|---|---|---|
| T1 Shard theft between devices | HWID vector binding | HWID spoofing (cost-raised) | Attestation anomaly pipeline |
| T2 Shard replay | Rotation counter + CRL | CRL staleness during offline window | Attestation TTL expiry |
| T3 Builder secret extraction | KMS/HSM-backed signing | HSM compromise (nation-state) | Audit log + scheduled rotation |
| T4 MITM on issuance | TLS 1.3 + cert pinning | Compromised root CA | Dual-pin + yearly pin rotation |
| T5 Revocation evasion | 7d CRL cache + attestation TTL | Full offline operation | Hard-revoke tier for urgent events |
| T6 Clock manipulation | Server-authoritative time + ±5min skew | Multi-week offline operation | CRL cache grace indirectly bounds |

---

## §4 Out of scope

### O1 — Local on-device observation

Any code that executes on a user-controlled machine can ultimately be
observed. The signing key is NOT on-device (it lives in cloud KMS). The
shard envelope IS on-device but its signature cannot be forged without
the signing key. The HWID vector IS on-device but tampering is bounded
by the attestation layer catching anomalous patterns.

This is Lethe's overall stance (see `README.md` `Scope & limits`) and
is inherited by shard v3 unchanged.

### O2 — Shared-tenant tampering

If a user has admin rights on their own machine (standard consumer
posture), they can inspect any user-mode state including the shard
envelope's plaintext content (identifiers, HWID vector hash). They
cannot forge a signature without the server-side key. "Shared-tenant"
scenarios where multiple users share a machine with disparate trust
levels are not a scenario Lethe tries to protect against — if a user
has admin on the box, they can bypass user-level file isolation.

### O3 — Nation-state resources

Attackers with the ability to compromise HSMs, root CAs, or
infrastructure-level network capture are outside the threat model.
Standard commercial-protector stance.

### O4 — Social engineering of license transfer

If a user willingly shares their account credentials with a friend
("just use my login"), the license operates as designed. Account
sharing detection (attestation layer) catches patterns of distinct
device_shards on the same license_id, but a sufficiently coordinated
sharing scheme (two users on same account, one at a time, never
concurrent) is a product/business problem, not an architecture
problem. The attestation layer surfaces it; business decides
response.

---

## §5 Architectural assumptions

| Assumption | Rationale | Validation |
|---|---|---|
| Server-side signing authority is trusted and HSM-backed | Industry standard for commercial code signing | KMS provider's HSM attestation (FIPS 140-2 Level 3+) |
| Device clock drifts ≤ 5 minutes under normal operation | NTP is default on consumer Windows; drift beyond 5m indicates manipulation | ±5min skew tolerance; attestation layer flags larger drift |
| Primary network path is TLS 1.3 | Windows 10 1809+ supports TLS 1.3; current support matrix | Hardcoded minimum protocol version; connection failure on older TLS |
| Pub key for signature verification can be baked into stub at build time | Lethe is build-time first; stub signs post-pack | Pub key is a release artifact in `release_manifest.json` |
| Audit log is append-only and tamper-evident | Database transaction isolation + daily snapshot hashes | WORM storage for the cold tier |
| HWID components are readable from user-mode without admin rights | Standard Windows user-mode API coverage | Fail-closed if any component is unreadable (zero-fill approach) |

---

## §6 Interaction with attestation threat model

The attestation layer (`docs/ATTESTATION_HYBRID_DESIGN.md`) sits on
top of shard v3 and extends the threat coverage:

| Threat subsumed by attestation | Shard v3 handles | Attestation adds |
|---|---|---|
| Shard theft that doesn't trip HWID binding | — | Velocity + geo + fingerprint anomaly detection |
| Account sharing (distinct devices on one license) | Device binding per shard | Policy decision based on seat_count + distinct device_shard count |
| Real-time revocation (<24h response) | 7d CRL cache | Session token TTL expires revoked license tokens within TTL |
| Behavioral anomaly on legitimately-bound device | — | memguard_health + tamperguard_status in attestation response |

See `docs/ATTESTATION_THREAT_MODEL.md` for the full attestation
threats T1–T6.

---

## §7 Open items

1. **GDPR right-to-erasure vs forensic replay** — current design zeros
   license_id in the audit log; alternative is per-user encryption at
   rest with key destruction on erasure. Pick before P3 ships.
   *`shard_server` (schema v3) takes a third route:* erasure clears the
   personal columns of a license's audit rows behind a hash commitment and
   keeps `license_id`, so the tamper-evident chain still verifies (see
   `shard_server/README.md`, "Audit log").
2. **Compromised stub pub key rotation** — current design bakes pub key
   into stub at build time; rotation requires stub reissue. Document the
   procedure for a cryptographic emergency (expedited build + mass
   update push via updater channel).
3. **CRL distribution DoS** — a flooded CRL endpoint could prevent
   revocation checks. Mitigation: CDN-distributed CRL, exponential
   backoff on cache refresh, grace period on CRL fetch failure.

---

## §7a Misuse: a payload analysts cannot open

A launch-bound build releases its shard only through the server, so a copy
of the file on its own cannot be decrypted: not by a cracker, which is the
point, and not by an analyst or an automated sandbox either. That second
property is what malware would want from Lethe, and it is the strongest
reason to misuse the shard mode.

This is a property of the file, not of a run. Once the server has released
a build, the running process holds its key: a dump of a memory-guard or VM
build gives the master key and with it the whole payload, and a dump of any
build rebuilds into an EXE that runs with no server (red-team pass 3,
R3-M-1, R3-M-5; README "Scope and limits"). An analyst who can get a sample
to launch, in a sandbox the server answers, can therefore open it.

What limits it:

- The pack is still identifiable without the key. The identity record, the
  layout checks and the stub build id (`docs/IDENTIFYING_LETHE_OUTPUT.md`)
  do not depend on the payload.
- The build cannot run without a key server. The broker on each machine is
  registered with that server's address, so the server is visible on every
  machine running the build, and taking it down or revoking its builds stops
  every copy.
- An operator's server holds the release key and an audit log of grants, so
  a misused deployment is not anonymous to whoever hosts it.

Nothing in the format stops someone from running their own server for a
malicious build. This is recorded so that the risk is known, not because it
is solved.

---

## §8 Cross-references

- `docs/SHARD_V3_COMPLETE_DESIGN.md` — the architecture this threat model covers
- `docs/shard_backend_v3.yaml` — OpenAPI contract
- `docs/ATTESTATION_HYBRID_DESIGN.md` — attestation layer on top
- `docs/ATTESTATION_THREAT_MODEL.md` — attestation threats
- `README.md` `Scope & limits` — overall Lethe stance
- `docs/CODE_SIGNING.md` — Authenticode signing (orthogonal to shard signing)
- `tests/test_server_shard_contract.py` — current contract tests
- `tests/test_shard_host_pin.py` — host-pin tests
