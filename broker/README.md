# Native shard broker (`lethe_broker.exe`)

A native Windows broker for the Lethe shard server (protocol v3). It does what
`tools/shard_broker.py` does (register, run, migrate, HWID, opt-in telemetry)
and speaks the same protocol as `shard_server/client.py`. The differences are
where the keys live and how TLS is checked:

| | `tools/shard_broker.py` | `lethe_broker.exe` |
|---|---|---|
| Runtime | Python + `cryptography` | one static EXE (C, CNG, WinHTTP; static CRT) |
| Ed25519 device key | DPAPI file | encrypted under a **non-exportable TPM RSA key** (Microsoft Platform Crypto Provider); decrypted only to sign, then wiped |
| TLS client key | the Ed25519 device key, passed to OpenSSL through an encrypted temp file | a separate **non-exportable TPM P-256 key**; Schannel signs with it in the TPM |
| Server certificate | Python `ssl`, pinned CA (PEM text sealed in the state) | WinHTTP, TLS 1.3 only, CryptoAPI chain engine whose **exclusive** root is the pinned CA, checked before the request line, headers or body leave |
| State | `%LOCALAPPDATA%\LetheShardBroker\broker-state.bin` (DPAPI) | `%LOCALAPPDATA%\LetheShardBroker\broker-native-state.bin` (DPAPI, own entropy) |

If the machine has no usable TPM the broker says so on stderr and uses the
Microsoft Software Key Storage Provider instead (keys still non-exportable,
but not hardware-bound). `--software-keys` asks for that explicitly.

## Build and test

Needs Visual Studio 2022 (MSVC, CMake) and Windows 10 SDK; runs on Windows 11
/ Server 2022 or later (WinHTTP TLS 1.3).

```powershell
.\broker\build_broker.ps1          # Release build + CTest (12 suites)
# -> broker\build\Release\lethe_broker.exe
```

Compiler flags: `/W4 /WX /sdl /GS /guard:cf /permissive-`, static CRT.

Tests:

- **CTest** (`broker/tests/test_broker.c`): Ed25519 against RFC 8032 (tests
  1–3 plus 1023- and 4096-byte messages), X25519 against RFC 7748,
  ChaCha20-Poly1305 and HPKE open against `cryptography`, the JSON / base64 /
  KR2 / VSH4 / VSG4 / VSG3 codecs, every signed transcript, the PE build ID,
  HWID hashing, the state codec, the launch config reader (`sidecar`: size
  cap, repeated or escaped names, exact mode), and the launcher (`launch`: the
  EXE locked while open, the hello timeout, the frame wiped before the wait). The vectors in `tests/vectors.h` are
  generated from the Python implementation by `tests/gen_vectors.py`; rerun it
  after any protocol change.
- **pytest** (`tests/test_native_broker.py`, skipped unless the EXE is built
  or `LETHE_NATIVE_BROKER` points at it):
  - the native HWID reading equals `read_hwid()` on this machine;
  - register / status / forget over pinned TLS 1.3 against `serve()`, refusal
    of another CA, of a name mismatch and of plain HTTP, and that `forget`
    really deletes the TPM keys;
  - a peer outside the pin receives no request bytes; a missing, repeated-name
    or oversized launch config and an over-long path are refused before the
    state is read;
  - with `LETHE_NATIVE_STUB_PATH` and `LETHE_NATIVE_SAMPLE_EXE`: a static and
    a launch-bound packed sample both launched through the broker over mutual
    TLS, after an expired envelope (once with a valid rechallenge token, once
    with an expired one, which falls back to re-issue), with telemetry counted;
    the EXE cannot be renamed, rewritten or deleted while its grant is in
    flight, and a static build run with a `kr2` launch config is stopped.

## Use

```powershell
lethe_broker register --server https://shard.example.com --pin-pem shard-ca.pem --license <id> [--telemetry]
lethe_broker [--vsg app.packed.exe.vsg.json] run app.packed.exe [--] <program arguments>
lethe_broker migrate --server https://shard.example.com --pin-pem shard-ca.pem --token <migration token>
lethe_broker hwid       # this machine's hashed HWID vector (JSON)
lethe_broker status     # registration, key names and storage (no secrets)
lethe_broker forget     # delete the TPM keys and the state
```

`--state DIR` overrides the state directory. Errors go to stderr with exit
code 2; `run` otherwise exits with the program's exit code.

`run` needs the launch config the packer wrote next to the build
(`app.packed.exe.vsg.json`), or one named with `--vsg`: it holds the build's
mode (static or launch-bound), frame magics and KR2 domains. Without it the
broker refuses; it does not guess the mode from the image. A config larger
than 64 KiB, one that repeats a name, or one whose mode is not exactly
`"static"` or `"kr2"` is refused. Paths longer than `MAX_PATH` are refused, not
truncated.

## How it works

**Register / migrate.** Creates two persisted CNG keys named
`LetheShardBroker-<random>-seal` (RSA-2048, decrypt only) and `-tls` (ECDSA
P-256, sign only) in the TPM KSP. A fresh Ed25519 seed is generated, its public
key derived, and the seed RSA-OAEP-encrypted (SHA-256, or SHA-1 if the TPM
cannot do SHA-256 OAEP; probed at creation) under the seal key; the plaintext
seed is wiped. `issue`, `migrate` and every `rechallenge` carry `tls_pubkey` and `tls_signature`,
the device key's signature binding the P-256 key to this request (see
`docs/shard_backend_v3.yaml`). The server answers with an envelope, a
rechallenge token and a P-256 client certificate signed by its device CA's
P-256 issuer, carrying the Ed25519 key in the extension
`2.25.332957310303676094815961787495707748257`.

**Every signature** (grant, release, telemetry, TLS binding) unseals the seed
in the TPM, checks it matches the registered public key, signs, and wipes it.

**TLS.** WinHTTP restricted to TLS 1.3. When the handshake is done and before
the request line is written, a WinHTTP status callback
(`WINHTTP_CALLBACK_STATUS_SENDING_REQUEST`) takes the server certificate from
the connection and verifies it with a chain engine whose exclusive root store
is the pinned PEM, the SSL policy for the URL's host name, a check that the
chain ends in a pinned certificate, and a check that the negotiated protocol is
TLS 1.3. A peer that fails is disconnected there: it receives no request line,
headers (protocol version, request ID, user agent) or body. The check runs
again after the send as a second gate before the body. Keep-alive is off, so
every request is its own checked connection. The client certificate is a
CERT_CONTEXT whose key provider info names the TPM P-256 key; Schannel signs
the handshake with it in the TPM. Under TLS 1.3 the client certificate is sent
inside the handshake, before WinHTTP lets the broker check the server's
certificate, so a peer outside the pin that asks for one does receive it: its
subject is the license ID and it carries the device's Ed25519 public key. That
tells an on-path attacker the device runs this product and under which
license; nothing secret is sent and the signature it carries is bound to that
handshake. Avoiding it would take a first connection without a client
certificate, checked, then a second one with it.

**Run.** Reads the launch config, then opens the EXE for reading with only
`FILE_SHARE_READ`, so it cannot be rewritten, renamed or deleted until the
program has started, computes the Authenticode-style build ID from that handle,
and starts the program by the handle's final path (links resolved). A
launch-bound build (`"mode": "kr2"`) is started with stdin/stdout pipes;
the broker reads its 105-byte VSH4 hello (30 s; a program that sends none is
stopped and the run refused), sends a device-signed `release` with
the KR2 request built from it, writes the VSG4 frame, closes stdin and relays
stdout. The broker never sees that shard; it is sealed to the stub's per-launch
key. A static build gets a `grant`, the HPKE-sealed shard is opened with a
one-time X25519 key on a locked page, and the VSG3 frame is written to its
stdin and wiped before the broker waits for the program. On
`envelope_expired` the broker rechallenges, or re-issues with the same device
key if the token is no longer valid, and retries once. After a grant marked
`rechallenge_advised` the broker rechallenges before launching (a failure is
reported, not fatal). Children inherit only their
three standard handles and start in the EXE's directory.

**HWID.** The same five components and hashing as `read_hwid()`: WMI
`Win32_Processor` (Name|Manufacturer|Description), `Win32_ComputerSystemProduct`
UUID, `MachineGuid` from the 64-bit registry view, the `Win32_DiskDrive` with
the lowest index's serial number, and the MAC of the physical adapter with the
lowest DeviceID (culture-aware, case-insensitive, like PowerShell
`Sort-Object`).

## Not implemented

### Offline window

Today every launch needs the server (`grant` or `release`). An offline window
(design §3.2, "verify is offline-first") would need:

1. **A verifier that is not the broker.** If the broker cached the shard and
   decided offline, the protection would rest on the broker's own integrity.
   The cached secret must be useless without a check the stub performs.
2. **Server support for an offline grant**: a time-limited ticket signed by the
   envelope key, binding build ID, device key, HWID hash and an expiry, and the
   shard (or, for launch-bound builds, a KR2 response) sealed to a key the TPM
   holds and will only use under a policy (e.g. a TPM2 policy on a monotonic
   counter or PCRs), so copying the cache to another machine does nothing.
3. **The stub** carrying the envelope public keys (the server README's last
   Limit) and verifying the ticket's signature, expiry against a trusted clock
   source, and the HWID score itself.
4. **Rollback protection** for the cached ticket and CRL: a TPM NV monotonic
   counter, so restoring an older cache or winding the clock back does not
   extend the window.
5. **CRL caching** per design §3.4 (24 h cache, up to 7 days stale, then
   fail-closed).

### Packing the broker with Lethe

`lethe_broker.exe` is an ordinary unprotected EXE. Packing it with Lethe
would need:

1. **A packing mode without a shard.** The broker cannot depend on a server
   shard to start, since it is the thing that fetches shards. It would be
   packed in the static (local key) mode, with anti-debug and memory guards on.
2. **Stdio through the stub.** The broker reads and writes pipes, spawns
   children and must pass its exit code through. The packed form must keep its
   standard handles and its command line unchanged (check `stub/` launch
   behaviour for console programs and inherited handles).
3. **WMI/COM, CNG, NCrypt (TPM) and WinHTTP working in the loaded image.**
   These are ordinary imports, but the lifter / IAT handling must resolve
   `ncrypt.dll`, `winhttp.dll` and the COM class factories; this needs a
   test that runs the packed broker through the same pytest end-to-end flow.
4. **Identity continuity.** The state and key names do not depend on the
   broker's own hash, so a repacked broker keeps working; if the server ever
   pins the broker build (attestation), that would need a broker build ID in
   the protocol.
5. **Code signing** after packing (Authenticode), so SmartScreen and AV do not
   block a freshly packed EXE.

## Security notes

- The Ed25519 key is in the broker's memory for the duration of each
  signature; a TPM cannot sign Ed25519. A debugger attached to the broker
  during a launch can read it. The TLS key never leaves the TPM.
- `forget` deletes both TPM keys. A crashed `register` deletes the keys it
  created.
- The state file holds no secret in the clear: the envelope, token and
  certificate are DPAPI-protected (current user), and the device seed is
  additionally TPM-sealed.
