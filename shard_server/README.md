# Lethe shard server

The production backend for Lethe's **server shard** (protocol v3). A packed EXE
built with `--server-shard` has part of its decryption key removed: 32 bytes
the stub receives at launch. A **launch-bound** build (`--shard-release-pubkey`,
mode `kr2`) accepts them only in a per-launch release sealed to the stub's own
key; a **static** build (mode `static`, deprecated, see
[Static builds](#static-builds-deprecated-obfuscation-grade)) accepts them as a
`VSG3` frame on stdin. This server holds that shard for every published build
and releases it only to a licensed, device-bound, unrevoked client, through the
one endpoint the build's publisher-signed mode allows.

It replaces `tools/dev_shard_gate.py`, which hands any shard to anyone on
loopback. The design is `docs/SHARD_V3_COMPLETE_DESIGN.md`, the threat model is
`docs/SHARD_V3_THREAT_MODEL.md`, and the wire contract is
`docs/shard_backend_v3.yaml`.

> **Status: experimental.** It is functionally complete for the paths below
> and covered by `tests/test_shard_server.py`, including a native
> pack → publish → grant → launch proof. By default the signing keys are local
> files; they can instead live in AWS KMS, Google Cloud KMS or a PKCS#11 HSM
> (see [Keys in a KMS or HSM](#keys-in-a-kms-or-hsm)), which is tested against
> SDK fakes only so far. The shard path itself is still behind
> `--enable-experimental-server-shard` in the packer.

## How it fits together

```
 vendor build machine                 shard server                      end-user PC
 ───────────────────                  ────────────                      ───────────
 lethe.py --server-shard ──store──►  builds (shard, AES-GCM at rest)
   (signed by release key)            products / publishers
                                      licenses ◄── operator CLI
                                      device bindings, CRL, audit
                                            ▲  │
                         issue / rechallenge│  │envelope (Ed25519-signed)
                                            │  ▼
                                      broker on the user's PC  (broker/ lethe_broker.exe,
                                        │  grant: device-signed,    or the reference
                                        │  HPKE-sealed shard         tools/shard_broker.py)
                                        ▼
                                      app.packed.exe  ◄── VSG3 frame on stdin
```

1. **Publish.** The packer signs each build's shard, together with the build's
   **mode** (`static` or `kr2`, and for `kr2` its KR2 HKDF domains), with the
   vendor's offline Ed25519 *release key* and uploads it to
   `POST /api/shard/v3/store`. The server accepts it only from a registered
   publisher key, refuses a publication without a mode, and stores the shard
   encrypted next to the mode.
2. **Register a device.** The broker generates an Ed25519 device key (kept
   DPAPI-sealed; the native broker seals it under a TPM key), reads a hashed
   five-component HWID vector, and calls
   `issue` with the customer's license ID. It receives a signed **envelope**
   (license, device, time window, rotation counter) and a 12-hour
   **rechallenge token**.
3. **Launch.** For each start of a launch-bound build, the broker relays the
   stub's hello to `release` ([below](#launch-bound-builds-recommended)). For a
   static build it signs a grant request — build ID, envelope hash, current
   HWID hash, a one-time X25519 key, timestamp, nonce — and calls `grant`. The
   server checks the signatures, the revocation state, the hardware score, the
   entitlement and that the endpoint matches the build's mode, then returns the
   shard **sealed with HPKE** to that one-time key, and the broker writes the
   `VSG3` frame to the packed EXE's stdin.
4. **Stay current.** `rechallenge` renews the envelope (time-window expiry,
   hardware drift, license changes); `migrate` moves a license to new hardware
   with a support-issued one-time token; the CRL publishes revocations.

## Endpoints

| Endpoint | Caller | Purpose |
|---|---|---|
| `POST /api/shard/v3/store` | packer | Publish a build's shard and its signed mode (same contract as the dev gate) |
| `POST /api/shard/v3/issue` | broker | Bind a device to a license; returns envelope + rechallenge token |
| `POST /api/shard/v3/grant` | broker | Static builds only: release the shard, HPKE-sealed, to a bound device |
| `POST /api/shard/v3/release` | broker | Launch-bound builds only: seal the shard to the stub's own per-launch key (KR2) |
| `POST /api/shard/v3/rechallenge` | broker | Fresh envelope on drift, expiry or grant change |
| `POST /api/shard/v3/migrate` | broker | Move a license to new hardware with a migration token |
| `POST /api/shard/v3/deregister` | broker | A device gives up its own binding and device slot (device-signed) |
| `POST /api/shard/v3/verify` | broker | Optional server-side opinion on an envelope |
| `POST /api/shard/v3/telemetry` | broker | Opt-in launch metrics, signed by the device |
| `GET /api/shard/v3/crl/{license_id}` | broker / CDN | Signed revocation cutoff and revoked device keys |
| `GET /api/shard/v3/health` | monitoring | Status, protocol, signing-key age |
| `GET /metrics` | Prometheus | Request counts, latency, key age, anomalies (off by default) |

Every client endpoint except `store` and `health` requires the
`X-Shard-Protocol: 3.x.y` header. There is no HTTP admin API: operators use
the CLI on the host.

## Who runs it

The shard server belongs to **the vendor who ships the protected software**,
not to Lethe. Each vendor runs their own instance, with their own release key,
signing keys, data key and customer licenses. Nothing about one vendor's builds
or customers ever reaches another vendor's server, and Lethe (the project)
never holds anyone's shards.

Supported ways to run it:

| Option | When | Notes |
|---|---|---|
| **Docker / Compose** on a Linux VM (recommended) | Any real deployment | gunicorn, non-root, read-only root FS, one volume |
| **Built-in server** (`python -m shard_server serve`) | Windows hosts, small installs, staging | Threaded stdlib HTTPS server; same app. A connection gets 10 s for its TLS handshake, request and body, and at most 256 are served at once; past that new connections are closed at once (`CONNECTION_TIMEOUT_S`, `MAX_CONNECTIONS` in `app.py`). Put it behind a proxy for anything exposed to the internet |
| **Any WSGI host** behind your own proxy | Existing infrastructure | `shard_server.wsgi:app`; set `trusted_proxy_hops` |

A hosted, multi-tenant "shard server as a service" is a possible later
offering, but it changes the trust model (one operator holding every vendor's
shards) and needs tenant isolation this version does not have.

## Quickstart (Docker)

```bash
# 1. Build the image (from the repository root)
docker build -f shard_server/Dockerfile -t lethe-shard-server .

# 2. Initialize the data volume: keys, secrets, database, private CA + TLS cert
docker compose -f shard_server/docker-compose.yml run --rm shard-server \
    python -m shard_server init --hostname shard.example.com

# 3. Start it
docker compose -f shard_server/docker-compose.yml up -d

# 4. Copy out the CA certificate that the packer and every client will pin
docker compose -f shard_server/docker-compose.yml cp shard-server:/data/tls/ca.pem ./shard-ca.pem
```

Administration runs inside the container:

```bash
alias shard='docker compose -f shard_server/docker-compose.yml exec shard-server python -m shard_server'
shard product add myapp
shard publisher add --product myapp --public-key /data/release_pub.pem   # copy it into the volume first
shard license create --product myapp --max-devices 2 --label "ACME Corp"
```

## Quickstart (Windows, no Docker)

```powershell
$shard = "$env:LOCALAPPDATA\LetheShard"
uv run python -m shard_server --data $shard init --hostname shard.example.com
uv run python -m shard_server --data $shard product add myapp
uv run python -m shard_server --data $shard publisher add --product myapp --public-key release_pub.pem
uv run python -m shard_server --data $shard serve
```

Keep the data directory under a profile (as above) or another folder that
other users cannot read, and not directly under a drive root such as
`C:\`: there every local user inherits read access to new folders. `init`
gives the data directory, `keys/`, `secrets/`, `tls/` and `shard.db` an
explicit, protected ACL (this account, SYSTEM and Administrators only;
inheritance off), and the server refuses to start while any key, secret or
the database is readable by a broad group such as Users, Authenticated Users
or Everyone. To run it as a service, `init` as the service account, or run
`keys protect` as that account afterwards; `keys protect` also repairs a
deployment made by an older version (then rotate what was exposed: `keys
rotate-data-key`, `keys rotate`). On Linux and macOS the data directory is
`0700` and the database and every secret `0600`.

## Wiring up the packer

Generate the release key pair once and keep the private half offline (or in
your CI secret store):

```bash
openssl genpkey -algorithm ed25519 -out release.pem
openssl pkey -in release.pem -pubout -out release_pub.pem
```

Register `release_pub.pem` as a publisher (above), export the server's KR2
release public key, then pack:

```powershell
python -m shard_server --data C:\ShardServer keys export-release --out shard-release.pem
$env:LETHE_SHARD_PUBLISH_SIGNING_KEY_PEM = "C:\secure\release.pem"
python lethe.py app.exe app.packed.exe --server-shard --enable-experimental-server-shard `
    --shard-url https://shard.example.com --shard-pin-pem shard-ca.pem `
    --shard-reason "release 2.4.0" --allow-unpinned-host `
    --shard-release-pubkey shard-release.pem
```

`--allow-unpinned-host` is needed until the packer's built-in host
(`_SHARD_API_HOST` in `packer/orchestrator.py`) is set to your server's
hostname. Packing fails, and deletes its output, if the upload fails, so a
build can never ship without its shard on the server.

The packer signs the build's mode into the publication: `kr2` with the pack's
KR2 HKDF domains when `--shard-release-pubkey` is given, `static` otherwise. The
server then serves a `kr2` build only through `release` and a `static` build
only through `grant` (see [Build modes](#build-modes)).

### Launch-bound builds (recommended)

Add the server's release public key and the build becomes **launch-bound**:

```powershell
python -m shard_server --data $shard keys export-release --out shard-release.pem
python lethe.py app.exe app.packed.exe --server-shard ... --shard-release-pubkey shard-release.pem
```

What happens at launch:

1. The stub makes a fresh P-256 key and a random challenge, and writes them to
   stdout as a 105-byte `VSH4` hello.
2. The broker sends them, inside a KR2 request bound to its license and
   device, to `POST /api/shard/v3/release` (authorized exactly like `grant`).
3. The server seals the shard to the stub's key, signs the whole exchange with
   its release key, and limits the release to 120 seconds.
4. The broker writes the `VSG4` frame to stdin and closes it. The stub checks
   that the request carries *its* key and challenge, that the release key baked
   in at pack time signed it, and that the time window is open, and only then
   opens the shard.

What it protects against:

- **Capture.** An honest broker relays sealed bytes and never holds the
  shard, so capturing the pipe, the broker's memory, the network or a
  release gets nothing that opens the build, and a captured release does not
  work for any other launch. A static `VSG3` frame does not open a
  launch-bound build.
- **Anyone without a license.** Every release needs a current envelope, the
  device key's signature, the hardware score and an entitlement, exactly like
  `grant`. The server refuses `grant` for a launch-bound build
  (`build_mode_mismatch`), so a broker that lost the build's `<exe>.vsg.json`,
  or was handed one that says `static`, cannot fetch the shard in plaintext.

What it does not do:

- **A licensed device can obtain the shard.** The stub's per-launch key is an
  ordinary P-256 key, and nothing in software proves to the server that a
  key came from the stub. A device with valid credentials can send a KR2
  request carrying a key of its own and open the release itself (red-team
  RT-3, route B). The server cannot prevent this; the audit row looks like a
  normal launch.
- **A leaked shard runs the build with no server.** The unpack key folds in
  HKDF-SHA256(shard, per-pack anchor domain, baked release key), which stops
  the variant that needed only a key swap (RT-23). But the stored key term
  (`aes_key_enc`) is not authenticated, so whoever has the shard can swap the
  baked release key for their own, rewrite that term to match, and run the
  original packed file from releases they sign themselves (RT-1, RT-2).
  What the shard does still buy without a leak: the shard term enters the
  key derivation as an HKDF input together with the image measurement, so
  patching the stub and re-masking `aes_key_enc` is impossible for anyone
  who lacks the shard — replaying a legitimately acquired frame no longer
  helps, because the mask for edited code cannot be computed at all (the
  RR-1/RR-2 re-mask, previously possible from the file alone, is closed).
- **A leaked shard is permanent.** Anyone with the shard and the file can
  decrypt that build offline, and the shard is fixed when the build is
  packed, so revoking the license, the device or the build does not recall
  it.

So launch-bound mode stops passive capture and unlicensed use. Against a
licensed (or compromised licensed) device it is no stronger than that
device's willingness not to leak, which is the accepted limit of any
software-only scheme.

Back up `keys/release-signing.key`: losing it means re-packing every
launch-bound build. If it is missing the server, and every command but
`init` and `keys create`, refuses to run rather than making a new one; restore
it from the backup, or, if it is really gone, `keys create release` and
re-pack. The same holds for the activation key and the device CA.

### Static builds (deprecated, obfuscation-grade)

Without `--shard-release-pubkey` the build is **static**: the broker fetches
the shard with `grant` and writes it to the stub as a 40-byte `VSG3` frame.
Nothing in that frame is per launch, per device or per time, so anyone who
captures one frame (a licensed user, or anything that reads the broker's
pipe or memory) can start the build on any machine, forever, with no server
and after revocation (`type frame.bin | app.exe`). Treat a static build as
obfuscation-grade: it keeps the build from running on a machine that never
saw a frame, and nothing more.

`lethe.py` refuses `--server-shard` without `--shard-release-pubkey` unless
`--allow-static-server-shard` is given, and then prints a deprecation
warning. The static path is kept for existing deployments.

### Build modes

The mode is part of the publisher-signed `store` message, and is recorded in
the build's row with, for `kr2`, the KR2 HKDF salt and info domains:

- `grant` serves only `static` builds and `release` only `kr2` builds; the
  other endpoint answers `403 build_mode_mismatch` and writes an audit row.
- `release` seals with the domains recorded at publish. Brokers still relay
  the domains from `<exe>.vsg.json`; relayed domains must equal the recorded
  ones or the request is refused with `400 kr2_domain_mismatch` (audited), so
  a rewritten sidecar or relay no longer yields a `pass` row for a release the
  stub will reject. A request that relays none is sealed with the recorded
  domains.
- A publication without a mode is refused (`400 build_mode_required`), and a
  build's recorded mode never changes: republishing it with another mode or
  other domains is a `409 build_conflict`.
- Builds published before schema v4 have no recorded mode, and both
  endpoints refuse them (`403 build_mode_unknown`) until the mode is
  recorded: republish the build, or run
  `build set-mode BUILD_ID static` or
  `build set-mode BUILD_ID kr2 --kr2-salt-domain HEX --kr2-info-domain HEX`
  with the values from the build's `<exe>.vsg.json`. `build list` shows each
  build's mode.

## Shipping to customers

Ship three things with the protected application:

1. `app.packed.exe`
2. a broker that speaks this protocol and launches it: the native broker
   `lethe_broker.exe` ([`broker/`](../broker/README.md): device keys in the
   TPM, WinHTTP pinned to your CA, no Python), or the reference script
   `tools/shard_broker.py` (see `shard_server/client.py`, the executable
   specification);
3. the pinned CA certificate, plus the server URL.

The customer, or your installer, registers once with their license ID:

```powershell
lethe_broker.exe register --server https://shard.example.com --pin-pem shard-ca.pem --license <license-id>
lethe_broker.exe run app.packed.exe -- <program arguments>
```

or, for a license that requires one, with an activation code instead of the
UUID (`--activation-code LTH1-...`; `--license` also accepts a code).
(`python tools/shard_broker.py` takes the same commands.)

## Operating it

| Task | Command |
|---|---|
| New customer | `license create --product P [--tier N] [--max-devices N] [--expires 2027-12-31]` |
| Change a grant | `license update ID --tier N` (add `--downgrade` to soft-revoke current envelopes; active licenses only). Tier and capabilities are recorded in the envelope for your own records; the server does not gate a build on them: any license of a build's product gets its shard |
| Pause a customer | `license suspend ID` / `license reactivate ID` |
| Revoke | `license revoke ID` (immediate) or `--soft` (grace week) |
| Hardware swap | `migration-token ID [--device KEY]` → give the token to the customer |
| Drop one device | `device revoke ID KEY`; its slot stays held until `device release ID KEY` (see below) |
| Withdraw a build | `build revoke BUILD_ID` |
| Mode of a pre-v4 build | `build set-mode BUILD_ID static` or `... kr2 --kr2-salt-domain HEX --kr2-info-domain HEX` ([Build modes](#build-modes)) |
| Yearly key rotation | `keys rotate` (`--kms-key REF` for a KMS key), restart, then `keys retire OLD` once clients have refreshed |
| Key status | `keys list` (backend, modes, keyring, plaintext leftovers) |
| New wrapping key | `keys rewrap --to REF`, then set `[kms] wrap_key` |
| New data key | `keys rotate-data-key` (re-seals every stored shard in one transaction), restart, new backup, destroy the old ones |
| Lost role key | `keys create release` / `activation` / `device-ca` (only for a key that is really lost: restore from backup first) |
| Owner-only files | `keys protect` (data directory, `keys/`, `secrets/`, `tls/`, database) |
| Investigate | `audit --license ID`, `license show ID` |
| Client health | `telemetry --hours 24` (or `--license ID`) |
| Activation code | `activation-code mint ID [--expires DATE] [--require]` (one per device), `activation-code revoke CODE` |
| Suspicious use | `anomalies [--hours N]`, `anomalies scan` |
| Check the audit log | `audit verify` (exit 1 on tampering), `audit head` (export it off the host), `audit verify --expect-head '<head>'` |
| Retention / GDPR | `audit prune` (refused if the chain does not verify), `audit erase ID --yes` |
| Audit-chain key | `audit rotate-key` (back up `secrets/` afterwards) |
| After upgrading from schema v2 | `audit backfill` (once) |
| Monitoring | `metrics-token`, then `metrics_enabled = true` |

### Dropping one device

`device revoke ID KEY` refuses that device from then on (it is listed in the
CRL's `revoked_device_keys`) and **keeps its device slot occupied**, so the
same machine cannot simply register again with a new key. It also turns on
activation codes for the license, so no new device can join with the bare
UUID. To give the seat to a replacement:

1. `device revoke ID KEY`
2. `activation-code mint ID`, and give the code to the customer
3. `device release ID KEY` to free the slot
4. the replacement registers with the code (`register --activation-code ...`)

Revoking the whole license, or a migration token, needs none of this. A
device can also give up its own binding: `POST /api/shard/v3/deregister`
(`ShardClient.deregister`), signed by its device key over its current
envelope and certificate, frees the slot at once; a broker should call it
before deleting its key (`forget`, or `register` over an existing
registration). The reference broker (`tools/shard_broker.py register`) does;
the native broker's `forget` does not yet. A registration whose keys are gone
(state deleted, `forget`, a TPM or profile reset) cannot sign it, and keeps
its slot until the vendor acts: a migration token, or `device revoke` then
`device release`.

A slot a device gave up this way is not a free seat for any machine. The next
new device on that license re-enrols freely if its hardware still matches the
device that left (a broker's `register` over its own registration); on other
hardware it is a **move** and spends the license's yearly migration budget
(`migrations_per_year`), the same budget migration tokens use. Past it the
server answers `403 migration_rate_exceeded` and the customer needs support.
Slots freed by `device revoke` / `device release` are the vendor's decision
and are not counted.

A device whose envelope was superseded (a lost response, or another copy of
its key re-issuing on its TLS key) gets `401 envelope_expired`, not
`license_revoked`, so its broker refreshes with its own key: rechallenge,
then re-issue.

### Activation codes

A license can require a signed **activation code** instead of its bare UUID
when a new device registers:

```bash
shard license create --product myapp --require-activation-code
shard activation-code mint <license-id> --expires 2027-06-30
# LTH1-0V6KQ-...-7M2PX   (about 30 groups of 5)
```

The code carries the license ID, a serial and an optional expiry, signed with
the deployment's Ed25519 activation key (`keys/activation-signing.key`, created
at `init` or on first start; back it up with `keys/`). It is Crockford base32
with a 4-character checksum, so a typo is reported as a typo; case, dashes and
spaces do not matter, and `O`/`I`/`L` read as `0`/`1`/`1`. The Ed25519
signature is why it is long: nobody can forge or alter one without the key.

- `activation_code_required = true` in `shard-server.toml` makes codes
  mandatory for every license; `--require-activation-code` (or
  `activation-code require ID`) for one license.
- Codes are needed only to bind a **new** device. A device that is already
  bound re-issues with the plain license UUID (the broker does this when its
  rechallenge token has expired), proving it holds its device key (a
  `signature` over the request, or the `tls_signature` over its TLS key).
- **A code enrols one device.** It then re-issues only for that device; the
  next device needs a new code. Mint one per seat.
- A code is refused once it expires or is revoked (`activation-code revoke
  CODE|SERIAL`). The expiry the server recorded when it minted the code
  counts, whatever a re-signed code says.
- Errors: `activation_code_required`, `activation_code_invalid` (typo, forged,
  unknown serial), `activation_code_expired`, `activation_code_revoked`,
  `activation_code_used` (it already enrolled another device).
- Rate limits: `issue:license` counts new devices, and only once the license
  or code checks out; re-issues of one device count against `issue:binding`,
  so requests that merely name a license cannot lock its devices out.

### Anomaly detection

Three detectors run inline on every request and can be re-run over history
with `anomalies scan`; thresholds live in `[anomaly]`:

| Kind | Flags | Default |
|---|---|---|
| `license_sharing` | A license used successfully from more than `sharing_max_ip_hashes` client-IP hashes, or more than `max_devices + sharing_hwid_slack` HWID hashes, in `sharing_window_hours` | 8 IPs / slack 2 / 24 h |
| `hwid_drift` | A rechallenge, re-issue, grant or release whose hardware differs from the binding's **origin** vector by more than `drift_max_changed_weight` (component weights sum to 100) within `drift_window_days`. Refused with `hwid_drift_exceeded`; the customer needs a migration token | 40 / 90 days |
| `failure_burst`, `failure_burst_ip` | More than `failure_burst_max` refused grants/releases per license or per client-IP hash in `failure_burst_window_minutes`, authentication failures included | 20 / 10 min |

Why `hwid_drift` exists: each rechallenge is scored against the *previous*
vector, so replacing one component per rechallenge would otherwise walk a
binding onto a different machine. A grant needs only a score of 50, so
grants are held to the same budget: otherwise a second machine could borrow
a binding without ever refreshing it. The origin is set at issue and
migration. Once the window has passed, the next request starts a new window
from the vector the binding holds at that point (its last refreshed vector)
and is itself checked against it, so crossing the boundary is not a free
step: each window allows at most `drift_max_changed_weight`, and slow,
genuine hardware upgrades keep working window by window.

HWID weights (out of 100): `mb_uuid` 30, `os_sid` 25, `cpu_id` 20,
`drive_serial` 15, `mac_primary` 10. `cpu_id` is a hash of the processor
model string, the same on every machine with that CPU, so it weighs less than
`os_sid` (the per-machine component with no grace window): a machine that
shares only the CPU model scores at most 47, below the rechallenge band, even
while the bound machine keeps every grace window warm. A board replacement
with its onboard NIC (40) or a new system drive with a fresh OS (40) still
fits one window's drift budget. These are scoring weights only; the weight
bytes inside the HWID hash stay at the protocol's original
`30/25/20/15/10`, so brokers and device signatures are unaffected.

Every grant or release refused after its body has been parsed and the per-IP
rate limit charged is audited, including forged or malformed envelopes, bad
device signatures, certificate mismatches, KR2 request mismatches and the
per-device rate limit, so `failure_burst` sees them. The per-IP limit
(`grant:ip`) bounds how many such rows one address can add per hour and is
itself not audited. A refusal is charged to a license only once the
envelope's server signature has verified; before that it counts against the
client-IP hash alone.

Each flag is recorded once per kind, subject and window in the `anomalies`
table and as a chained `anomaly` audit row. `auto_suspend = true` suspends a
license flagged for sharing (`license reactivate` undoes it); it is off by
default, because an office NAT or a travelling user can look like sharing.
Client IPs are HMAC'd with a monthly-rotated salt, so a window that spans a
month boundary can count one address twice.

### Audit log

A refused `issue` that has not yet proven its license (no verified activation
code, no signature by a device bound to it) is audited without a license ID:
its detail reads `claimed license <id> (not proven): ...`, so anyone naming a
license cannot write rows under it. `audit --license` shows only rows the
license's own credentials caused. Likewise `verify` charges a license's budget
and writes under it only for an envelope whose signature checks out.

Every operation is a row in an append-only, **keyed hash chain**: each row
stores the previous row's hash (HMAC-SHA256 under the audit-chain key), and
the newest row is recorded in `meta` with its own MAC. Operator commands that
change state are `admin` rows too: licenses (`license update` records each
changed field, old and new), products and publishers, signing-key rotation and
retirement, metrics-token replacement, devices and builds. `audit verify`
recomputes the chain on a read-only connection and reports any edited,
inserted, reordered or deleted row and a truncated tail; it exits 1 on any
finding. Someone who can write the database but cannot read `secrets/` cannot
edit or insert rows and still produce a chain that verifies. They can,
however, cut the tail back to a point whose head marker they copied earlier
(the old marker is still validly MAC'd), or delete every row and marker; and
someone who holds both the database and the current chain key can rewrite
anything. So copy `audit head` to somewhere off the host (a ticket, a log
service, a WORM bucket) on a schedule, and check against the latest copy with
`audit verify --expect-head '<what audit head printed>'`, which reports a chain
that no longer reaches, or no longer matches, that head.

`audit head` prints JSON: the head's `seq` and `hash`, its time and retention
tier, `retained_until_ms` and the anchor's seq. `retained_until_ms` is the
earliest time the configured retention could compact the head away.
Compaction deletes only a leading run of expired rows and never a chain
record, so that is once every row up to the head has expired, and `null`
(never) if any of them is a chain record or in a tier kept forever. Under
the default `security = 0` that is every head, since each log starts with
the product and publisher `admin` rows. `audit head` exits 1, printing
nothing to stdout, if the chain does not verify, so a broken chain's head is
never recorded as good. If the recorded head has since been compacted away,
`--expect-head` accepts that only after `retained_until_ms` and only if a
retention record in the chain covers it; otherwise, or if the anchor moved
back, it fails. The time is computed with the retention in force at export:
after shortening `[audit_retention_days]`, record a fresh head. A head
recorded the old way (`SEQ:HASH`) still matches a row, but cannot show that a
compacted head was removed by retention.

**Retention tiers** (`[audit_retention_days]`, applied by `audit prune`):
`routine` (successful client calls, 400 days), `failure` (refused calls,
400 days), `security` (anomalies, operator actions, erasure and pruning
records, kept forever with `0`). A pruned row is reduced to a skeleton
(sequence number, operation, outcome, time and a content hash) that still
links the chain; a run of skeletons at the start of the log is then deleted
and replaced by a MAC'd anchor. Each prune is itself a chained row with its
cutoffs, and a skeleton not covered by one is reported as tampering.
`audit prune` refuses to run (exit 1, nothing changed) unless the whole chain
verifies, and compaction re-verifies every row it deletes: it deletes only
skeletons that this run's retention record covers, and the anchor is bound to
that record. A row flagged pruned behind the server's back is reported, never
folded into the anchor. While the log's first rows are kept forever (the
`security` default), nothing behind them is compacted, and nothing past the
first erasure, retention or key hand-over record is either: those records
are never pruned.

**Key rotation.** `audit rotate-key` starts a new key epoch: a random key in
`secrets/audit-chain-N.key` (or `.key.wrapped` under `[kms] secrets =
"wrapped"`, rewrapped by `keys rewrap`), and a chained hand-over row that the
old key also MACs. Rows after it, and the head and anchor markers, are MAC'd
under the new key, so a copy of an older key can no longer extend or replace
the chain. Epoch 0's key is still derived from `secrets/ip_salt.key`; keep it,
and every `audit-chain-N.key`, for as long as rows of that epoch are kept, and
back up `secrets/` after each rotation. A key file for an epoch the chain never
reached is reported: rows were cut off after a rotation, or the rotation was
interrupted (run `audit rotate-key` again to finish it). Rotation is refused
if the chain does not verify. A running server picks the new key up on its
next audit write.

**GDPR erasure** (`audit erase LICENSE --yes`) removes the license's client-IP
hashes, user agents and HWID hashes from its audit rows, its label and its
telemetry, and records the erasure as its own chained row. Each row keeps a
hash commitment to the removed values, so the chain still verifies; putting
data back into an erased row, or erasing without the record, is reported.
Device bindings are kept while the license exists (they are what the license
is enforced against): revoke the license first when a customer leaves.

Audit rows written before schema v3 are chained, oldest first, by `audit
backfill`, run once by the operator after the upgrade; the chain vouches for
them only from then on. Until then `audit verify` reports them as unchained.
Neither starting the server nor `audit verify` chains anything, and backfill
is refused for a log that was ever chained (a chained row, a head or anchor
marker, or a rotated key): an unchained row there was not written by the
server, and `audit verify` keeps reporting it.

### Signed CRL and CDNs

`GET /api/shard/v3/crl/{license_id}` always answers 200 with an entry signed
by the active envelope signing key (`kms_key_id` + `signature`); a license
with nothing revoked gets cutoff 0 and tier `none`, so a cache cannot hide a
revocation behind a 404. `issued_at` is rounded down to the cache bucket and
Ed25519 is deterministic, so the body and its `ETag` stay the same until
something changes; `Cache-Control: public, max-age, s-maxage` counts down to
`next_update`, and `If-None-Match` gets a 304. The reference client
(`ShardClient(envelope_keys=load_key_history("keys.json"))`, from
`keys export-public`) refuses an entry that is unsigned, signed by an unknown
key, for another license, or past `next_update`.

The endpoint is unauthenticated, so what one request can cost is bounded:
each worker signs an entry once per license, state and cache bucket and then
answers from memory, and a license ID the server does not know gets one
shared entry (license `00000000-0000-0000-0000-000000000000`, reason
`unknown_license`, which a client refuses) per bucket. With a KMS envelope
key that is at most one Sign call per known license per bucket, never one
per request. `crl:ip` limits each client address; an IPv6 client counts as
its whole /64.

### Metrics

```toml
metrics_enabled = true
metrics_allow = ["10.0.0.0/8", "127.0.0.1"]   # and/or the bearer token:
```

```bash
shard metrics-token          # writes secrets/metrics.token, prints it once
```

`GET /metrics` (Prometheus text format) then answers allowed addresses (after
`trusted_proxy_hops`) or `Authorization: Bearer <token>`; everyone else gets
404. Series: `lethe_shard_requests_total{endpoint,outcome}`,
`lethe_shard_request_duration_seconds{endpoint}` (histogram),
`lethe_shard_signing_key_age_days{key_id}`,
`lethe_shard_signing_key_rotation_due_days`,
`lethe_shard_anomalies_total{kind}` and `lethe_shard_up`. Request counters are
kept per process: under gunicorn, scrape each worker or sum them. Key age and
anomaly counts come from the keyring and the database, so every worker agrees.
The token may also come from `LETHE_SHARD_METRICS_TOKEN`.

### TLS and pinning

`init --hostname` creates a **private CA** (10 years) and a server certificate
issued from it (397 days). The packer and every client pin the **CA**, so you
can reissue the server certificate (`tls --hostname ...`) without rebuilding
any client. Keep `/data/tls/ca.key` offline once the server certificate is
issued; you only need it to reissue.

Do not pin a public ACME certificate: Let's Encrypt rotates the leaf key on
renewal, so a leaf pin breaks every client roughly every 60–90 days.

**TLS 1.3 only.** The server, the packer's upload client and the reference
client all refuse anything older.

### Mutual TLS (device certificates)

Every `issue`, `rechallenge` and `migrate` response carries a
`client_certificate`: an X.509 certificate for the device's own Ed25519 key,
signed by the deployment's **device CA** (`keys/device-ca.key`,
`tls/device-ca.pem`, created at `init`). The broker presents it as its TLS
client certificate.

A TPM cannot hold an Ed25519 key, and Schannel will not present a certificate
signed with Ed25519, so a client may instead send a separate P-256 TLS key
(`tls_pubkey`, signed by its device key in `issue`/`rechallenge`/`migrate`; see
`docs/shard_backend_v3.yaml`). Its certificate is then on that P-256 key,
signed (ECDSA-SHA256) by the device CA's **P-256 issuer**
(`keys/device-ca-p256.key`), and carries the device's Ed25519 key in the
non-critical extension `2.25.332957310303676094815961787495707748257`.
`tls/device-ca.pem` holds the Ed25519 root and then the P-256 issuer; a
deployment initialized before this is upgraded on its next start (the root is
kept, the issuer is appended). The device is still identified by its Ed25519
key: each form is accepted only from its own issuer, and the key it carries
must be the envelope's. The native broker always uses this form.

The binding **records the P-256 TLS key** it registered with, and from then on
every certificate presented for it (`grant`, `release`, `verify`,
`telemetry`, `rechallenge`, `deregister`) must be on that key; an
Ed25519-form certificate no longer works for it. `issue` and `rechallenge`
refuse a different `tls_pubkey` (`tls_key_mismatch`) unless the request comes
over the device's current certificate, i.e. the current TLS key proves the
move; a device that has lost it needs a migration token. So a copy of the
device's Ed25519 seed alone cannot get a certificate of its own. A binding
made before this has no recorded key; it records the first `tls_pubkey` it is
issued or rechallenged with.

This binds a seat to one machine only when the P-256 key cannot be copied:
the native broker with its key in a TPM. A binding made with an Ed25519-form
certificate (the Python reference broker), or with a P-256 key kept in a file
(`--software-keys`), is a set of files; a copy of them works from a second
machine at the same time, and the HWID vector it reports is the client's word.
The server cannot see where a P-256 key lives (no TPM key attestation yet).

A rechallenge token is a bearer credential: whoever holds one can spend it and
supersede the device's envelope. That costs the device one refresh with its
own key, not its binding.

| `client_cert_mode` | Behaviour |
|---|---|
| `required` (default after `init --hostname`) | `grant`, `verify` and `telemetry` refuse a request without the device's certificate; a certificate from any other CA fails the handshake |
| `optional` | A presented certificate is checked; none is accepted |
| `off` | No client certificates (use this behind a TLS-terminating proxy) |

The handshake only *asks* for a certificate, because the packer and a
device's first `issue` have none; the per-endpoint rule is enforced after it.
The certificate must carry the same key as the envelope in the request, so
one device's certificate cannot carry another device's request, and (for a
binding with a recorded TLS key) be on that TLS key. Mutual TLS
needs the shard server to terminate TLS itself; a proxy in front would hide
the client certificate, and forwarded certificate headers are deliberately
ignored.

### Telemetry

Brokers may opt in (`shard_broker.py register --telemetry`) to send launch
metrics after each grant: latency, hardware score, rechallenge reason and
launch outcome. Each report is signed by the device key, carries a fresh
nonce and timestamp, needs a current envelope, and rides the mutual-TLS
channel, so nobody can inject or replay reports to skew the numbers. Only the
metric names and ranges in `protocol.TELEMETRY_METRICS` are accepted. Reports
are kept `telemetry_retention_days` (90) and summarized with
`telemetry [--license ID] [--hours N]`. Set `telemetry_enabled = false` to
refuse them.

### Backups

Back up the whole data directory: `shard.db`, `keys/` (including
`device-ca.key` and `device-ca-p256.key`), `secrets/` and `tls/`.
Losing `secrets/data.key` makes every stored shard unrecoverable, which makes
every published build permanently unlaunchable. Losing `keys/` invalidates
every issued envelope (clients can re-issue). Use `sqlite3 shard.db ".backup
..."` for a consistent online copy.

A backup holding `secrets/data.key` opens every shard stored under that key.
`keys rotate-data-key` re-seals every stored shard under a new key (local or
wrapped) in one transaction; afterwards take a new backup and destroy the old
ones, since the old key still opens the copies of the database they hold. A
`shard.db` and a `data.key` from different backups do not belong together:
the server refuses to start with a data key that is not the one the database
records.

With `[kms]`, the data directory backup holds only wrapped blobs and public
keys, so it is safe to store anywhere, **but it is only restorable while the
KMS keys exist**. Deleting (or losing access to) the wrapping key has the same
effect as losing `data.key`. Protect the KMS keys against deletion (AWS: a
key policy without `kms:ScheduleKeyDeletion` for the server role, and the
30-day waiting period; Cloud KMS: no `cloudkms.cryptoKeyVersions.destroy`, and
the default scheduled-destruction delay; HSMs: the vendor's backup/cloning
procedure).

## Keys in a KMS or HSM

This closes threat model **T3** (a server compromise exposes the signing keys
and the data key) as far as each provider allows. Four kinds of key material
are involved:

| Role | Algorithm | Fixed by |
|---|---|---|
| Envelope keyring | Ed25519 | the envelope format (stub/broker verify Ed25519) |
| Release signer | ECDSA P-256 / SHA-256 | the KR2 launch-bound protocol baked into the stub |
| Device CA | Ed25519, or P-256 in `kms` mode | free: only this server's TLS layer verifies it |
| Secrets (`data.key`, `ip_salt.key`, `audit-chain-N.key`) | 32 random bytes | AES-256-GCM at rest |

Each signing role runs in one of three **modes**:

| Mode | Where the private key is | What a server compromise gets |
|---|---|---|
| `local` (default) | plaintext PEM file in `keys/` | the key, forever (copy the volume) |
| `wrapped` | local key, stored only encrypted by a KMS/HSM wrapping key, unwrapped into memory at start | nothing from a disk, backup or snapshot; a *live* compromise can read the key from process memory or call Decrypt with the server's credentials |
| `kms` | never leaves the KMS/HSM; the server sends bytes and gets a signature | signing *while* it holds the server's credentials (each call is in the provider's audit log), never the key itself |

The secrets are `local` or `wrapped` (envelope encryption: `data.key` is
stored only wrapped and unwrapped at start). They cannot be `kms`, because the
server must hold the data key in memory to open shards; a live compromise of
the process therefore still reads the data key and every shard. `kms` mode
for signing is the real T3 mitigation; `wrapped` protects data at rest.

### Who can do Ed25519

Checked against the providers' documentation in December 2026:

| Provider | Ed25519 (envelope keys) | P-256 (release key) | Wrapping |
|---|---|---|---|
| AWS KMS | **Yes**: key spec `ECC_NIST_EDWARDS25519`, `ED25519_SHA_512`, `MessageType=RAW`, at most 4096 bytes per message (envelopes and certificates are far smaller) | `ECC_NIST_P256`, `ECDSA_SHA_256` | `SYMMETRIC_DEFAULT` |
| Google Cloud KMS | **Software protection level only**: `EC_SIGN_ED25519` (PureEdDSA, raw data) is not offered at the HSM or EXTERNAL levels | `EC_SIGN_P256_SHA256`, every protection level including HSM | `GOOGLE_SYMMETRIC_ENCRYPTION`, HSM available |
| PKCS#11 HSM | **Only if the token implements PKCS#11 v3.0 `CKM_EDDSA`** with `CKK_EC_EDWARDS` keys (SoftHSM2 2.6+ does; many HSMs and firmware versions do not) | `CKK_EC` P-256, `CKM_ECDSA` | `CKK_AES` 256, `CKM_AES_GCM` |

Where Ed25519 is not available in the HSM, **do not** expect a workaround in
this server: the envelope keyring must then be `wrapped` (Ed25519 key kept
locally, wrapped by the HSM's AES or Cloud KMS HSM key), and the release key
and device CA can still be `kms` (P-256 is available everywhere). On Cloud KMS
you can choose `kms` envelope keys at the SOFTWARE level (Google holds the
key, outside an HSM, but it still never reaches your server) or `wrapped`
under an HSM-level wrapping key. If a configured key cannot do Ed25519,
`init` / `keys rotate --kms-key` fail with a message saying so; nothing falls
back silently.

### Configuration

`[kms]` in `shard-server.toml`. Write it **before** `init` so the keys are
never on disk (`init` honours an existing `shard-server.toml`):

```toml
[kms]
backend = "aws"                         # local | aws | gcp | pkcs11
wrap_key = "arn:aws:kms:eu-west-1:111122223333:alias/lethe-wrap"
secrets = "wrapped"                     # local | wrapped
envelope = "kms"                        # local | wrapped | kms
envelope_key = "arn:aws:kms:eu-west-1:111122223333:key/…"   # first key of the keyring
release = "kms"
release_key = "arn:aws:kms:eu-west-1:111122223333:key/…"
device_ca = "kms"
device_ca_key = "arn:aws:kms:eu-west-1:111122223333:key/…"
aws_region = "eu-west-1"                # optional; also aws_profile, aws_endpoint_url
```

The SDKs are optional extras, imported only when configured and never needed
by the tests: `uv sync --extra shard-aws` (`shard-gcp`, `shard-pkcs11`), or in
Docker `--build-arg KMS_PACKAGES="boto3>=1.41,<2"`.

The server refuses to start while a role that `[kms]` protects still has a
plaintext copy on disk (`keys list` shows them as `plaintext_leftovers`).

Runtime behaviour: each worker needs the KMS at start (unwrap, public keys).
After that, `grant` and `verify` never call it (envelopes are verified
against cached public keys); `issue`, `rechallenge` and `migrate` make one
envelope signature and one device-certificate signature each, and every
launch-bound `release` makes one release signature, and the unauthenticated
CRL endpoint makes one envelope signature per known license, state and cache
bucket in each worker (unknown license IDs share one per bucket), so size
provider quotas for those rates. If signing fails, those requests return 500,
`/health` reports `kms_status: degraded`, and grants carry on.

#### AWS KMS

```bash
aws kms create-key --key-spec ECC_NIST_EDWARDS25519 --key-usage SIGN_VERIFY --description "lethe envelope 1"
aws kms create-key --key-spec ECC_NIST_P256        --key-usage SIGN_VERIFY --description "lethe release"
aws kms create-key --key-spec ECC_NIST_EDWARDS25519 --key-usage SIGN_VERIFY --description "lethe device CA"
aws kms create-key --key-spec SYMMETRIC_DEFAULT    --key-usage ENCRYPT_DECRYPT --description "lethe wrap"
aws kms enable-key-rotation --key-id <wrap key id>      # yearly backing-key rotation
```

Credentials come from the usual chain (instance profile / task role / IRSA,
or `aws_profile`). The server's role needs only:

| Key | Actions |
|---|---|
| envelope, release, device CA keys | `kms:Sign`, `kms:GetPublicKey` |
| wrapping key | `kms:Encrypt`, `kms:Decrypt`, conditioned on `kms:EncryptionContextKeys` = `lethe-purpose` |

Grant it nothing else (no `kms:CreateKey`, `kms:ScheduleKeyDeletion`,
`kms:PutKeyPolicy`). An operator role runs `keys rotate --kms-key` and
`keys rewrap`, which need the same actions plus `kms:Encrypt`/`kms:Decrypt` on
a new wrapping key. Every call is in CloudTrail with the encryption context
(`lethe-purpose`: `data-key`, `ip-salt`, `envelope-signing-key:N`,
`release-signing-key`, `device-ca-key`).

#### Google Cloud KMS

```bash
gcloud kms keyrings create lethe --location europe-west1
gcloud kms keys create envelope  --keyring lethe --location europe-west1 \
    --purpose asymmetric-signing --default-algorithm ec-sign-ed25519 --protection-level software
gcloud kms keys create release   --keyring lethe --location europe-west1 \
    --purpose asymmetric-signing --default-algorithm ec-sign-p256-sha256 --protection-level hsm
gcloud kms keys create device-ca --keyring lethe --location europe-west1 \
    --purpose asymmetric-signing --default-algorithm ec-sign-p256-sha256 --protection-level hsm
gcloud kms keys create wrap      --keyring lethe --location europe-west1 \
    --purpose encryption --protection-level hsm --rotation-period 365d \
    --next-rotation-time 2027-12-01T00:00:00Z
```

```toml
[kms]
backend = "gcp"
wrap_key = "projects/P/locations/europe-west1/keyRings/lethe/cryptoKeys/wrap"
secrets = "wrapped"
envelope = "kms"            # SOFTWARE level; use "wrapped" for HSM-only policies
envelope_key = "projects/P/locations/europe-west1/keyRings/lethe/cryptoKeys/envelope/cryptoKeyVersions/1"
release = "kms"
release_key = "projects/P/locations/europe-west1/keyRings/lethe/cryptoKeys/release/cryptoKeyVersions/1"
device_ca = "kms"
device_ca_key = "projects/P/locations/europe-west1/keyRings/lethe/cryptoKeys/device-ca/cryptoKeyVersions/1"
# gcp_credentials_file = "/data/sa.json"   # default: Application Default Credentials
```

Signing refs are **key versions**; the wrapping ref is a **key** (Cloud KMS
encrypts with the primary version and finds the right one to decrypt).
Every request and response is CRC32C-checked. The server's service account
needs `roles/cloudkms.signerVerifier` on the three signing keys and
`roles/cloudkms.cryptoKeyEncrypterDecrypter` on the wrapping key, nothing at
the key ring or project level. Calls appear in Cloud Audit Logs (enable Data
Access logs for Cloud KMS to see Sign/Decrypt).

#### PKCS#11 HSM

```toml
[kms]
backend = "pkcs11"
pkcs11_module = "/usr/lib/softhsm/libsofthsm2.so"    # the vendor's PKCS#11 library
pkcs11_token_label = "lethe"
pkcs11_pin_env = "LETHE_PKCS11_PIN"                  # the user PIN comes from this variable
wrap_key = "lethe-wrap-1"                            # object labels
secrets = "wrapped"
envelope = "kms"                                     # only with CKM_EDDSA; else "wrapped"
envelope_key = "lethe-envelope-1"
release = "kms"
release_key = "lethe-release"
device_ca = "kms"
device_ca_key = "lethe-device-ca"
```

Create the keys with the vendor's tool or OpenSC `pkcs11-tool`, as
non-extractable, sensitive token objects, the private and public halves
sharing one label:

```bash
pkcs11-tool --module $M --login --keypairgen --key-type EC:edwards25519 --label lethe-envelope-1
pkcs11-tool --module $M --login --keypairgen --key-type EC:prime256v1   --label lethe-release
pkcs11-tool --module $M --login --keypairgen --key-type EC:prime256v1   --label lethe-device-ca
pkcs11-tool --module $M --login --keygen     --key-type AES:32          --label lethe-wrap-1
```

Use a token user (CKU_USER) PIN that can sign and encrypt but not create,
export or destroy objects, if the HSM supports such roles. The session is
opened once per worker process and serialized with a lock.

### Rotation

* **Envelope keys** (yearly, `key_rotation_due_in_days` in `/health`):
  create a new Ed25519 key in the KMS/HSM (AWS: a new key; Cloud KMS: a new
  key version; PKCS#11: a new label), then `keys rotate --kms-key REF`. The
  server checks the key is Ed25519 and makes a probe signature first. Old
  keys keep verifying until `keys retire N`; then disable/destroy them in the
  provider. In `wrapped` mode `keys rotate` makes a new wrapped key.
* **Wrapping key**: AWS automatic rotation and Cloud KMS rotation periods
  change the backing material transparently (old blobs still decrypt); run
  `keys rewrap --force` afterwards to re-encrypt every blob under the newest
  material. To move to a *different* key, `keys rewrap --to NEW-REF`, then set
  `wrap_key = "NEW-REF"`, restart, and only later disable the old key.
* **Data key**: `keys rotate-data-key` makes a new key (wrapped under
  `wrap_key` when `secrets = "wrapped"`) and re-seals every stored shard
  under it in one transaction, then swaps the key file. Restart afterwards (a
  server still running refuses to store under the old key). A run that stops
  part-way is finished, or undone, by running it again. A data key passed in
  `LETHE_SHARD_DATA_KEY` cannot be rotated by the server: move it to a file,
  or wrap it with `keys rewrap`.
* **Release key**: rotating it means re-packing every launch-bound build (the
  public key is baked into the stub), exactly as with a local key. Point
  `release_key` at the new key and `keys export-release` for the packer.
* **Device CA**: point `device_ca_key` at a new key and move
  `tls/device-ca.pem` aside; a new CA certificate is made at start, and
  devices receive new client certificates at their next issue, rechallenge or
  migrate (until then, `client_cert_mode = "required"` refuses their old ones).

### Migrating an existing deployment

1. Back up the data directory. Create the KMS/HSM keys and add `[kms]`.
2. Envelope keys: `keys rotate --kms-key REF` (or nothing for `wrapped`).
3. `keys rewrap`: replaces `data.key` with a **new** data key, stored only
   wrapped, and re-seals every stored shard under it in one transaction, so
   the plaintext key in the step-1 backup opens nothing the server stores
   from now on. It wraps `ip_salt.key`, any rotated audit-chain keys
   (`audit-chain-N.key`) and `wrapped` role keys as they are
   (the **same** keys, so the release key needs no re-packing), and reduces
   older envelope keys to verify-only public keys when `envelope = "kms"`.
4. Back up again, then `keys rewrap --remove-plaintext` (each plaintext file
   is deleted only after its wrapped copy decrypts back to the same bytes;
   the old `data.key` once the database records the new one). Then
   **destroy the step-1 backup and every older one**: they hold the old
   data key and the plaintext role keys, and still open every shard stored
   before the migration. A deployment migrated by an older version kept its
   old data key: run `keys rotate-data-key` once. (`ip_salt.key`, the
   audit-hash and audit-chain secret, is wrapped but not replaced.)
5. Keys that moved to a *different* KMS key (`release = "kms"`,
   `device_ca = "kms"`) are not deleted for you: move the old
   `release-signing.key` / `device-ca.key` to offline storage yourself (and
   for the device CA, move `tls/device-ca.pem` aside, as above).
6. Restart. Existing envelopes and stored shards keep working.

### Scaling

One container with two gunicorn workers serves well beyond a typical
licensing load (grants are one indexed write each). The database is a single
SQLite file in WAL mode, so all workers must share one volume on one host.
Horizontal scale-out means moving `db.py` to PostgreSQL; the schema is plain
SQL for that reason.

## Security model in one screen

- **Transport** is TLS 1.3 to a pinned private CA, and, with
  `client_cert_mode = "required"`, mutually authenticated: grants travel only
  over a channel opened with the requesting device's own certificate.
- **Publication** needs the vendor's offline release key, which also signs the
  build's mode (`static` or `kr2` with its KR2 domains); replayed or stale
  uploads are refused (nonce + ±5 min timestamp).
- **Stored shards** are AES-256-GCM encrypted under `data.key`, bound to their
  build ID; `keys rotate-data-key` re-seals them under a new key.
- **Key files** are owner-only (Windows: a protected ACL; POSIX: `0700` /
  `0600`); the server will not start with one open to every local user, and
  never replaces a missing key on its own.
- **Envelopes** are Ed25519-signed; the server verifies them against its key
  history, and an envelope must be its device's *current* one, so a
  superseded envelope (replay) is refused (as `envelope_expired` while the
  device is still bound, so only its own key can refresh it).
- **Grants** require the device key's signature over the exact request, a
  fresh nonce and timestamp, a hardware score ≥ 50 within the binding's drift
  budget, an active license, an unrevoked binding and build, and an
  entitlement to the build's product. The shard travels HPKE-sealed to a key
  used once. `grant` serves only static builds and `release` only
  launch-bound ones, as the publisher signed.
- **Revocation**: hard (immediate), soft (grace week), per device, per build,
  or by retiring a signing key. CRL responses are signed and CDN-cacheable.
- **Audit**: every operation and operator change, with salted,
  monthly-rotated IP hashes, never a shard or token, in a keyed hash chain
  with a rotatable key that `audit verify` checks.
- **Anomalies**: license sharing, cumulative HWID drift (refused) and bursts
  of failed grants, authentication failures included, are flagged;
  auto-suspend is opt-in.
- **Activation codes** (optional): Ed25519-signed, so a leaked license UUID
  alone cannot bind a new device.
- **Telemetry** is opt-in, device-signed, schema-restricted and replay-proof.

## Limits

- **Build IDs are global.** The first publisher to publish a build ID owns
  it; a publisher of another product cannot then publish the same ID
  (`409 build_conflict`). A build ID is the hash of a fresh pack and cannot be
  guessed before the pack, so this matters only if IDs leak before upload on
  a server shared between vendors or teams.

- **Signing keys are local files by default.** With `[kms]` they can live
  in AWS KMS, Cloud KMS or a PKCS#11 HSM ([above](#keys-in-a-kms-or-hsm)),
  but those backends are so far tested only against in-memory fakes of each
  SDK (and an opt-in SoftHSM2 test), not against the live services. Even in
  `kms` mode a live server compromise can *use* the keys while it lasts, and
  always reads the data key and shards from memory.
- **The native broker is not itself protected.** `broker/` pins the CA,
  presents a TPM-held TLS key and keeps the Ed25519 device key encrypted
  under a non-exportable TPM key, but `lethe_broker.exe` is not packed with
  Lethe, and it has no offline window: every launch needs the server. Both
  are described in `broker/README.md`. While the Ed25519 key signs, it is in
  the broker's memory (the TPM cannot do Ed25519). The Python reference
  broker still hands its key to OpenSSL through a short-lived, encrypted temp
  file.
- **The device CA keys are files** (`device-ca.key`, `device-ca-p256.key`)
  next to the signing keys unless `device_ca` is `wrapped` or `kms`; a stolen
  device CA lets an attacker mint certificates, though not envelopes or
  grants, which still need the device and server keys. With `device_ca =
  "kms"` the P-256 issuer (certificates for TPM-held TLS keys) is the KMS key
  itself when that key is P-256; with an Ed25519 KMS key it is a local key
  wrapped under `wrap_key`, and without a `wrap_key` there is no P-256 issuer,
  so native brokers with a TPM TLS key cannot register.
- **The private TLS CA (`tls/ca.key`) and server key are not covered by
  `[kms]`.** Keep `ca.key` offline as described under TLS; the server leaf
  key must be readable by the TLS stack.
- **Anomaly detection** covers sharing, HWID drift and failure bursts from
  the server's own data. Geo/velocity signals and the attestation layer are
  not implemented, and thresholds are static (no per-customer baselines).
- **The activation key (`keys/activation-signing.key`) and the audit chain
  keys** (epoch 0 derived from `secrets/ip_salt.key`, later epochs in
  `secrets/audit-chain-N.key`) are plaintext files unless `[kms] secrets =
  "wrapped"`, which wraps them. Even wrapped, they are in server memory:
  whoever controls the running host can mint codes or rewrite the chain.
  `audit rotate-key` limits what an old copy of a chain key is worth, but only
  a head anchored off the host (`audit head`) catches a rewrite by whoever
  holds the current key.
- **Two-person CRL authorization** from the threat model is not enforced; the
  CLI is single-operator.
- **The stub does not verify envelopes offline yet.** Today the server is the
  only verifier, so every launch needs the network. Offline-first verification
  (design §3.2) needs the stub to carry the envelope public keys.
