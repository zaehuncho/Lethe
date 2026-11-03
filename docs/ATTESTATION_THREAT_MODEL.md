# Attestation hybrid layer — threat model (2026-11-03)

**Status:** design-stage threat model for the layer specified in
`docs/ATTESTATION_HYBRID_DESIGN.md`. No code exists yet.
**Owner:** Isaiah. Author: Claude.
**Companion docs:** `docs/ATTESTATION_HYBRID_DESIGN.md` (architecture),
`docs/attestation_v1.yaml` (contract), `SHARD_V3_COMPLETE_DESIGN.md` (anchor),
`docs/VENICE_V3_BOOTSTRAP_COMPATIBILITY.md` (Shard v3 delivery).

This model covers the **attestation layer only** — the challenge/response
protocol, the Session Token (LST1), and the server endpoints. The Device Shard's
own threat surface is owned by Shard v3; threats to the offline packer core are
owned by the README's "Scope & limits" and the per-component docs.

---

## Stance (consistent with Lethe overall)

> Lethe is a cost multiplier, not a security boundary. Any code that executes on
> a user-controlled machine can ultimately be observed. (README)

The attestation layer does not try to beat that physics. Its job is to make
**sharing, cloning, and stolen-credential use** expensive, observable, and
revocable in real time — not to make a single compromised endpoint impossible.
Every residual-risk line below is written in that honest register.

### Assets

- **A1 Session Token (LST1)** — conveys real-time authority until `expires_at`.
- **A2 Device private key** — Ed25519 (fixed by `SHARD_V3 §1`); signs responses.
  Either re-derived on demand from the shard seed + HWID or stored sealed on the
  device, per the derivation model still being reconciled (design §9.1, §11.7).
  Its public half is bound to the HWID vector inside the signed shard envelope.
- **A3 Server session key** — Ed25519, signs tokens/challenges; in KMS
  (`SHARD_V3 §7`). Its public half is pinned in the client.
- **A4 License/seat entitlements** — the thing sharing attacks try to multiply.
- **A5 Observability + anomaly data** — the detection substrate (design §4–§8).

### Trust boundaries

- Client device: **untrusted** (operator-controlled). The stub, its memory, the
  cached token, and the derived device key all live here and can be observed.
- Network: **untrusted**; HTTPS with certificate pinning.
- Server + KMS: **trusted**; the authoritative clock, nonce issuer, token signer,
  and revocation authority.

---

## In scope

### T1 — Session token theft

**Attack.** An attacker reads the cached LST1 token off a victim's disk/memory
(or off the wire if TLS is stripped) and replays it on another machine to get
authority without a valid shard or device key.

**Mitigations (layers that catch it).**
- The token is **bound by hash** to `device_shard_hash` and `hwid_vector_hash`
  (LST1 bytes 56–120). It is a *bearer assertion for one device*; on a second
  machine, the local shard/HWID won't match what the app re-derives, and the app
  rejects a token whose bound hashes don't match the live device
  (design §1.2 verification).
- The token is **short-lived** (24 h / 4 h / 1 h, design §1.3). A stolen token
  cannot be *refreshed* without A2 (the device key, which never leaves the
  device and isn't in the token), so authority dies at `expires_at`.
- **Explicit revoke** (`/revoke`) kills all sessions for the license within one
  TTL; velocity/geo (§T3) flags the second location on the first refresh attempt.
- TLS + cert pinning (T6) prevents on-the-wire capture.

**Residual risk.** Within the token's remaining TTL, on the *same* device, a
copied token is as good as the original — but that is the legitimate device, so
there is no privilege gain. True cross-device theft requires also stealing and
re-deriving A2 under the victim's HWID, which collapses into T5. Residual:
**low**, bounded by TTL and by the shard/HWID binding.

### T2 — Challenge replay

**Attack.** An attacker captures a valid `/respond` body and replays it later (or
in parallel from another host) to mint tokens without doing fresh work.

**Mitigations.**
- Every challenge carries a **single-use 32-byte nonce** with a short server-side
  TTL (default 60 s); the server consumes it on first use (`nonce:{nonce}` in the
  store, design §6.4). A replayed response echoes a nonce that is already consumed
  or expired ⇒ `401`/`409 rechallenge`.
- The response is **Ed25519-signed over the echoed nonce** by A2, so an attacker
  cannot graft a fresh nonce onto a captured response without the device key.
- **Clock-skew bound** (`|server_time − client_time| < 5 min`) shrinks the replay
  window even against clock games.

**Residual risk.** A replay *inside the 60 s nonce window from the same device*
is indistinguishable from a legitimate retry — and yields nothing new (same
device, same authority). Residual: **very low**.

### T3 — Account sharing

**Attack.** One license, many users: a buyer shares credentials/shard with
friends, or a reseller fans one license across machines.

**Mitigations (design §4, §7).**
- **Velocity**: the same `device_shard_hash` refreshing from distant IPs in a
  short window (default >1 distinct /24 within 60 s, or >5 /24 in 1 h) flags and
  escalates to revoke-candidate.
- **Geo**: a country change faster than feasible travel flags; a repeat within
  24 h escalates.
- **Seat-count**: more distinct active shards on one `license_id` than the
  licensed seat count (design §7) flags the license and can auto-`/revoke` the
  over-limit shards.
- **Fingerprint**: all clones share one `process_fingerprint`; combined with
  velocity, this is a strong sharing signal.

**Residual risk.** Honest limits (design §7): users genuinely behind one NAT look
like one IP (velocity under-counts), and a disciplined sharer who serializes use
to one device at a time stays under the windows. These signals raise cost and
feed human review; they are not proofs. A low-and-slow sharer across two devices
in the same city may evade automated detection indefinitely. Residual:
**medium**, intentionally — this is a detection problem, not a cryptographic one.

### T4 — Process fingerprint spoofing

**Attack.** A patched/cracked build (or an unrelated process) presents a forged
`process_fingerprint` to pass as a genuine shipped build and obtain a token.

**Mitigations (design §3.3, §4).**
- The server matches `process_fingerprint` (and its three components:
  stub_build_id, orion_build_id, manifest_hash) against the **release registry**
  of currently-shipped builds. No match ⇒ refuse the refresh
  (`fingerprint_unknown`) and flag for build-leak review.
- To forge a *matching* fingerprint, the attacker must present the exact
  build-ids of a real release — which means they are running a real, unmodified
  release (defeating the point of patching) **or** have extracted the ids to lie
  about them (T5-class: lying client).
- A fingerprint that matches a build known to be leaked/revoked is itself a
  revoke trigger.

**Residual risk.** Because the client is untrusted, a sufficiently capable
attacker can report the *true* fingerprint of a genuine build while running a
modified process in the same address space — the server cannot cryptographically
attest what code is actually executing on an untrusted host (this is the
"consistent with Lethe's stance" boundary; see Out of scope O1). What they
*cannot* cheaply do is forge a fingerprint for a build that was never shipped, or
keep a leaked-build fingerprint usable after it is flagged. Residual: **medium**,
bounded to "lying about an otherwise-genuine build," caught in aggregate by the
other detectors rather than per-request.

### T5 — HWID spoofing

**Attack.** An attacker clones one shard onto many machines (or a VM farm) and
spoofs/rotates the HWID vector to make each look like an acceptable device, to
multiply a single license.

**Mitigations (design §2, §4, §9).**
- The device public key A2 is **bound to the HWID vector inside the signed shard
  envelope** (`SHARD_V3 §1`, §2). Under the HKDF-derivation model the HWID hash is
  also in the key's derivation salt (design §9.1), so changing the HWID changes
  the key; under the client-generated model the binding is enforced at
  issue/verify instead. Either way a spoofer must re-register a public key for
  each HWID — a server-visible event.
- **HWID-delta** detection: the same `device_shard_hash` presenting HWID vectors
  whose binding-similarity score drops beyond grace across refreshes
  (`SHARD_V3 §2`) flags as a spoofer and escalates to shard revoke.
- **Shard-level revoke** (design §9.2): revoking the shard kills attestation for
  **every** clone at once, because they all chain to the same shard seed.
- Binding-grace at `/respond` (design §3.3) rejects an HWID too far from the
  registered vector before any token is issued.

**Residual risk.** A spoofer who holds the HWID vector *constant* and perfectly
cloned (one fixed fake machine identity) defeats the delta detector — but then
they have, in effect, one device identity, and velocity/geo/seat-count catch the
multiplication instead. A single cloned device that never moves and never exceeds
seat count is not distinguishable from a legitimate one. Residual: **medium**,
converging with T3; the cross-check of four detectors is what contains it.

### T6 — Server impersonation

**Attack.** A man-in-the-middle or a hostile local proxy answers `/challenge` and
`/respond`, feeding the client a forged token or a forged policy (e.g.
`observe_only: true`, infinite grace) to neuter enforcement.

**Mitigations (design §1.2, §3).**
- **Certificate pinning** on the client: the attestation endpoint's cert/public
  key is pinned in the build; a MITM cert is rejected before any request body is
  sent.
- **Ed25519 server-signed responses**: the LST1 token (bytes 192–256) and the
  challenge are signed by A3, whose *public* half is pinned in the client. A
  forged token or challenge fails signature verification even if TLS is somehow
  bypassed — two independent layers (transport pin + payload signature) must both
  fall.
- The policy bundle is covered by `policy_hash` inside the signed token, so a
  forged policy can't be substituted without A3.

**Residual risk.** Compromise of A3 (the server session private key in KMS)
breaks this entirely — an attacker who holds A3 can mint arbitrary tokens. That
is a server/KMS compromise, mitigated by `SHARD_V3 §7` KMS controls and by key
rotation (design open question §11.1), not by this layer. Pin-rotation bricking
risk is the inverse hazard (also §11.1). Residual: **low**, concentrated in A3
custody rather than the protocol.

---

## Threat → mitigation → residual summary

| ID | Threat | Primary catching layer | Residual |
|----|--------|------------------------|----------|
| T1 | Session token theft | shard/HWID binding + short TTL + revoke | low |
| T2 | Challenge replay | single-use nonce + signed echo + skew bound | very low |
| T3 | Account sharing | velocity/geo/seat-count/fingerprint (§4,§7) | medium (by design) |
| T4 | Fingerprint spoofing | release-registry match + build-leak review | medium |
| T5 | HWID spoofing | HKDF-HWID binding + HWID-delta + shard revoke | medium (→T3) |
| T6 | Server impersonation | cert pinning + Ed25519 signed token/challenge | low (KMS-bound) |

---

## Out of scope

### O1 — Local observation of client state

Reading the stub's memory, extracting A2 at runtime, dumping the plaintext token,
or observing the decrypted process on the operator's own machine is **explicitly
out of scope**, consistent with Lethe's overall stance and the README's honest
limits (code on a user-controlled machine can be observed). The attestation layer
assumes the local endpoint may be fully transparent to its operator; it defends
the *license population* (sharing, revocation, real-time authority), not the
single endpoint. This is why T4/T5 residuals accept "a lying but otherwise-genuine
client" rather than pretending to prevent it.

### O2 — Nation-state / well-resourced adversaries

Adversaries able to compromise the KMS (A3), the release signing chain, a CA to
defeat pinning in combination with endpoint control, or to mount large
distributed infrastructure to launder velocity/geo signals at scale are out of
scope. The layer raises cost against commercial-grade piracy and casual sharing;
it is not a defense against a state-level actor, and the design makes no such
claim.

---

## Notes for implementation review

- The 5-minute clock-skew check trusts `client_time`; see design §11.2. It is a
  freshness aid, not a security guarantee — the nonce TTL is the real replay
  bound.
- `running_pid_count == 1` is a **flag**, not a hard reject (design §11.3), to
  avoid false positives on legitimate multi-process products.
- All wire identifiers are hashes (`device_shard_hash`, `license_id_hash`,
  `hwid_vector_hash`), so a breach of the observability store (A5) leaks
  correlation data but not raw license keys or device secrets.
- Nothing in this layer is enforcing before rollout P5 (design §10); P1–P4 are
  observe-only, which means a bug in detection degrades to "misses a signal,"
  never "locks out a paying customer," until enforcement is deliberately enabled.
