# V3 bootstrap compatibility contract

The V3 release chain is deliberately split into three executables. Their file
names, and the product name the bootstrap shows in error dialogs, are
build-time settings of the release, not part of Lethe:

| Role | CMake setting (`bootstrap/CMakeLists.txt`) | Default |
|---|---|---|
| Product name in error dialogs | `LETHE_PRODUCT_DISPLAY_NAME` | `Application` |
| Signed broker | `LETHE_BROKER_EXE_NAME` | `LetheBroker.exe` |
| Packed payload | `LETHE_PACKED_EXE_NAME` | `Application.packed.exe` |
| Broker-digest marker prefix | `LETHE_BROKER_BINDING_MARKER_PREFIX` | `LETHE_BROKER_SHA256:` |
| Broker SHA-256 (required) | `LETHE_BROKER_SHA256` | none; configure fails without it |

`LETHE_ORION_ACTIVATE_SHA256` is still accepted as a deprecated alias of
`LETHE_BROKER_SHA256`; if both are given they must be equal. Names are
compiled into C string literals, so CMake accepts only letters, digits, space
and `._()-` for the display name, bare `*.exe` file names (letters, digits,
`._-`) for the executables, and `[A-Z][A-Z0-9_]*:` for the marker prefix. The
broker and packed names must differ.

1. The **broker** (`LETHE_BROKER_EXE_NAME`) is the signed device-bound broker.
   It verifies the signed customer manifest, proves possession of the device
   key, obtains a short-lived V3 grant, decrypts the device-bound envelope in
   memory, and owns the packed-child process lifetime.
2. The **bootstrap** is `LetheShardBootstrap.exe`, staged under the product's
   launch name. It accepts the 40-byte `VSG3` frame only from the broker's
   inherited anonymous stdin pipe, forwards only that closed handle to the
   packed payload, and never reads a shard from an environment variable,
   command line, cache, or network request.
3. The **packed payload** (`LETHE_PACKED_EXE_NAME`) consumes exactly one
   `VSG3` frame, requires EOF, and zeroes its private copy after deriving the
   payload key.

A release that keeps the names of an existing deployment configures them
explicitly, for example:

```powershell
cmake -S bootstrap -B build -G "Visual Studio 17 2022" -A x64 `
  "-DLETHE_BROKER_SHA256=<broker sha256>" `
  "-DLETHE_PRODUCT_DISPLAY_NAME=<Product>" `
  "-DLETHE_BROKER_EXE_NAME=<Product>Activate.exe" `
  "-DLETHE_PACKED_EXE_NAME=<Product>.packed.exe" `
  "-DLETHE_BROKER_BINDING_MARKER_PREFIX=<PREFIX>:"
```

Quote each `-D` argument in PowerShell: unquoted, PowerShell splits
`-DNAME=File.exe` at the dot.

## Broker binding

The bootstrap is configured with the exact public SHA-256 of the release's
broker. The compiled bootstrap contains one public
`<LETHE_BROKER_BINDING_MARKER_PREFIX><digest>` marker (by default
`LETHE_BROKER_SHA256:<digest>`). Direct startup may delegate only to a sibling
broker whose bytes match that digest; it cannot launch the packed child or
reconstruct a grant itself. A release wrapper that searches a bootstrap for
the marker must use the prefix the bootstrap was built with; the V3 candidate
manifest written by `tools/qualify_v3_pipe_exe.py` records it as
`bootstrap_compatibility.binding_marker_prefix`.

The digest is release-integrity metadata, not a credential. Device proofs,
session state, shard publication, KMS access, and the grant private key remain
outside the bootstrap.

## Qualification requirements

Production assembly accepts this compatibility layer only when all of the
following are true:

- the Lethe commit and committed V3 profile
  (`docs/venice_server_shard_v3_qualification.json`) are clean and
  hash-pinned; `python tools/qualify_v3_pipe_exe.py --write-profile` re-pins
  the profile on a clean checkout;
- a fresh stub candidate records its complete native source input inventory;
- CTest proves the compatibility bootstrap's hashing and broker-marker logic;
- the VSG3 native tests reject absent, malformed, replay-shaped, and trailing
  frames before exercising the exact valid-frame path; and
- the final bootstrap and broker are separately attested by exact SHA-256
  before either is placed in the signed customer manifest.

This contract is a compatibility bridge, not an OS-level code-signing root.
The broker's signed manifest, device proof, backend entitlement checks, and
server revocation remain authoritative.
