"""Reference broker for the production shard server (Windows).

Shows end to end what a vendor's launcher does with ``shard_server``:

    register   generate a device key, read the HWID vector, ``issue`` an
               envelope for a license, and keep the state DPAPI-sealed
               (an existing registration in the state is deregistered first)
    run        refresh the envelope if needed and start the packed EXE. A
               launch-bound build (packed with --shard-release-pubkey) sends a
               VSH4 hello; the broker relays it as a device-signed ``release``
               and hands back the sealed VSG4 release, never seeing the shard.
               A static build gets a ``grant`` and the VSG3 frame.
    migrate    redeem a support-issued migration token on new hardware

This is a reference, not a hardened native broker: it runs as a
Python script, reads hardware identifiers through PowerShell/CIM, and is not
itself protected. A shipping broker implements the same protocol natively.

Usage
    python tools/shard_broker.py register --server https://shard.example.com \
        --pin-pem ca.pem (--license <uuid> | --activation-code LTH1-...) [--state DIR]
    python tools/shard_broker.py run app.packed.exe [--state DIR] [--vsg FILE] [-- program args]

A server-shard build's mode, frame magics and KR2 domains are per pack: the
packer writes them to ``app.packed.exe.vsg.json``, which ``run`` reads (``--vsg``
names one stored elsewhere). Without one ``run`` refuses: it cannot tell a
launch-bound build from a static one, and guessing "static" would fetch a
launch-bound build's shard with ``grant``.

The pinned CA is read once, at ``register``/``migrate``, and kept (PEM text) in
the sealed state; replacing the file later changes nothing.

The static path's VSG3 frame is a ``bytearray`` wiped as soon as it is written
to the program, before the broker waits for it. Copies Python cannot wipe stay
until their memory is reused: the ``bytes`` shard the client returns (and the
buffers its HPKE open used). The native broker (``broker/``) keeps the shard on
a locked page and wipes it.
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import struct
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from packer import launch_config  # noqa: E402
from packer.orchestrator import _pe_content_id  # noqa: E402
from shard_server.client import (  # noqa: E402
    Credential,
    ShardClient,
    ShardClientError,
    run_launch_bound,
)
from shard_server.hwid import HwidVector  # noqa: E402

STATE_FILE = "broker-state.bin"


# ---------------------------------------------------------------------------
# DPAPI (user scope, no UI) for the device key and rechallenge token
# ---------------------------------------------------------------------------
class _Blob(ctypes.Structure):
    _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _dpapi(data: bytes, protect: bool) -> bytes:
    if os.name != "nt":
        raise RuntimeError("the reference broker seals its state with DPAPI (Windows only)")
    crypt32, kernel32 = ctypes.windll.crypt32, ctypes.windll.kernel32
    buffer = ctypes.create_string_buffer(data, len(data))
    source = _Blob(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char)))
    result = _Blob()
    entropy_raw = b"lethe-shard-broker-v1"
    entropy_buf = ctypes.create_string_buffer(entropy_raw, len(entropy_raw))
    entropy = _Blob(len(entropy_raw), ctypes.cast(entropy_buf, ctypes.POINTER(ctypes.c_char)))
    flags = 0x1                                             # CRYPTPROTECT_UI_FORBIDDEN
    call = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    ok = call(ctypes.byref(source), None, ctypes.byref(entropy), None, None, flags,
              ctypes.byref(result))
    if not ok:
        raise ctypes.WinError()
    try:
        return ctypes.string_at(result.pbData, result.cbData)
    finally:
        kernel32.LocalFree(result.pbData)


def save_state(directory: str, state: dict) -> None:
    os.makedirs(directory, exist_ok=True)
    path = os.path.join(directory, STATE_FILE)
    with open(path + ".tmp", "wb") as handle:
        handle.write(_dpapi(json.dumps(state).encode("utf-8"), True))
    os.replace(path + ".tmp", path)


def load_state(directory: str) -> dict:
    with open(os.path.join(directory, STATE_FILE), "rb") as handle:
        return json.loads(_dpapi(handle.read(), False))


# ---------------------------------------------------------------------------
# HWID vector (design §2.2): every component hashed on-device
# ---------------------------------------------------------------------------
_HWID_SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$csp = Get-CimInstance Win32_ComputerSystemProduct | Select-Object -First 1
$disk = Get-CimInstance Win32_DiskDrive | Sort-Object Index | Select-Object -First 1
$nic = Get-CimInstance Win32_NetworkAdapter -Filter "PhysicalAdapter=True AND MACAddress IS NOT NULL" |
       Sort-Object DeviceID | Select-Object -First 1
$guid = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Cryptography').MachineGuid
[pscustomobject]@{
  cpu = "$($cpu.Name)|$($cpu.Manufacturer)|$($cpu.Description)"
  mb = "$($csp.UUID)"; os = "$guid"; drive = "$($disk.SerialNumber)".Trim(); mac = "$($nic.MACAddress)"
} | ConvertTo-Json -Compress
"""


def _sha(text: str) -> bytes:
    return hashlib.sha256(text.encode("utf-8")).digest() if text else bytes(32)


def read_hwid() -> HwidVector:
    output = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", _HWID_SCRIPT],
        capture_output=True, text=True, timeout=60, check=False).stdout
    raw = json.loads(output or "{}")
    mb = bytes(16)
    try:
        import uuid
        parsed = uuid.UUID(raw.get("mb", ""))
        if parsed.int not in (0, (1 << 128) - 1):            # placeholder UUIDs are unreadable
            mb = parsed.bytes
    except ValueError:
        pass
    # cpu "Description" carries family/model/stepping on Windows.
    return HwidVector((_sha(raw.get("cpu", "").strip("|")), mb, _sha(raw.get("os", "")),
                       _sha(raw.get("drive", "")), _sha(raw.get("mac", "").upper())))


# ---------------------------------------------------------------------------
def _credential(state: dict) -> Credential:
    return Credential(state["license_id"], bytes.fromhex(state["envelope"]),
                      bytes.fromhex(state["rechallenge_token"]), int(state["issued_at"]),
                      bytes.fromhex(state.get("client_certificate", "")))


def _store(state: dict, credential: Credential) -> None:
    state.update(license_id=credential.license_id, envelope=credential.envelope.hex(),
                 rechallenge_token=credential.rechallenge_token.hex(),
                 issued_at=credential.issued_at,
                 client_certificate=credential.client_certificate.hex())


def _key(state: dict) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(state["device_key"]))


def vsg3_frame(shard: bytes, magic: bytes = launch_config.LEGACY_VSG3_MAGIC) -> bytearray:
    """``magic | u16 3 | u16 32 | shard``, built in place in one buffer that the
    caller can wipe (no intermediate copies of the shard)."""
    if len(shard) != 32 or len(magic) != 4:
        raise ValueError("shard must be exactly 32 bytes and the magic 4")
    frame = bytearray(40)
    frame[0:4] = magic
    struct.pack_into("<HH", frame, 4, 3, 32)
    frame[8:40] = shard
    return frame


def _launch_static(argv: list[str], frame: bytearray, cwd: str | None) -> int:
    """Start the program, write ``frame`` to its stdin, wipe ``frame``, close
    stdin, and only then wait for the program (which may run for hours)."""
    child = subprocess.Popen(argv, stdin=subprocess.PIPE, cwd=cwd, bufsize=0)
    try:
        try:
            written = 0
            while written < len(frame):
                # Unbuffered: one WriteFile straight from the bytearray, no copy.
                written += child.stdin.write(memoryview(frame)[written:]) or 0
        except OSError:
            pass                    # a child that exits early closes the pipe; its business
        finally:
            frame[:] = bytes(len(frame))
            try:
                child.stdin.close()
            except OSError:
                pass
        return child.wait()
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()


def _read_pin(path: str) -> str:
    with open(path, encoding="ascii") as handle:
        pem = handle.read(1 << 20)
    if "-----BEGIN CERTIFICATE-----" not in pem:
        raise ValueError(f"the pin PEM {path} holds no certificate")
    return pem


def _pinned_ca(state: dict, state_dir: str) -> str:
    """The pinned CA's PEM text from the sealed state. A state saved before the
    broker kept the text holds only the path: that file is read this one last
    time and its text sealed into the state."""
    pem = state.get("pin_pem_data")
    if not pem:
        pem = _read_pin(state["pin_pem"])
        state["pin_pem_data"] = pem
        save_state(state_dir, state)
    if "-----BEGIN CERTIFICATE-----" not in pem:
        raise ValueError("the broker state holds no pinned CA; register again")
    return pem


def register(server: str, pin_pem: str, license_id: str, state_dir: str,
             telemetry: bool = False) -> None:
    """``license_id`` is a license UUID or a signed activation code (``LTH1-...``).

    With a code, the license UUID the state keeps comes from the issued
    envelope; later re-issues of this same device need only that UUID.

    Registering over an existing registration first gives that one up
    (``deregister``), so the old device key does not keep a device slot.
    """
    _deregister_existing(state_dir)
    key = Ed25519PrivateKey.generate()
    pin = _read_pin(pin_pem)
    client = ShardClient.connect(server, pin)
    credential = client.issue(license_id, read_hwid(), key)
    # The PEM text, not the path, is what later runs trust.
    state = {"server": server, "pin_pem": os.path.abspath(pin_pem), "pin_pem_data": pin,
             "telemetry": telemetry,
             "device_key": key.private_bytes(serialization.Encoding.Raw,
                                             serialization.PrivateFormat.Raw,
                                             serialization.NoEncryption()).hex()}
    _store(state, credential)
    save_state(state_dir, state)


def _deregister_existing(state_dir: str) -> None:
    try:
        state = load_state(state_dir)
    except FileNotFoundError:
        return
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"broker: the previous registration is unreadable and keeps its device slot "
              f"until the vendor releases it: {exc}", file=sys.stderr)
        return
    try:
        ShardClient.connect(state["server"], _pinned_ca(state, state_dir)).deregister(
            _credential(state), _key(state))
    except (ShardClientError, OSError, KeyError, ValueError) as exc:
        print(f"broker: the previous registration was not given up: {exc}", file=sys.stderr)


def migrate(token: str, state_dir: str, server: str, pin_pem: str) -> None:
    key = Ed25519PrivateKey.generate()
    pin = _read_pin(pin_pem)
    credential = ShardClient.connect(server, pin).migrate(token, read_hwid(), key)
    state = {"server": server, "pin_pem": os.path.abspath(pin_pem), "pin_pem_data": pin,
             "device_key": key.private_bytes(serialization.Encoding.Raw,
                                             serialization.PrivateFormat.Raw,
                                             serialization.NoEncryption()).hex()}
    _store(state, credential)
    save_state(state_dir, state)


def run(executable: str, state_dir: str, arguments=(), vsg: str | None = None) -> int:
    import time
    exe = os.path.abspath(executable)
    # The build's mode, frame magics and KR2 domains. Without them there is no
    # telling a launch-bound build from a static one, so the broker refuses.
    launch = launch_config.load(exe, vsg)
    if launch is None:
        raise ValueError(f"{launch_config.path_for(exe)} is missing: a server-shard build runs "
                         "only with the launch config the packer wrote next to it (or name it "
                         "with --vsg)")
    state = load_state(state_dir)
    client = ShardClient.connect(state["server"], _pinned_ca(state, state_dir))
    key, vector = _key(state), read_hwid()
    build_id = _pe_content_id(executable)
    cwd = os.path.dirname(exe) or None
    started = time.monotonic()
    outcome = {"reason": "none", "score": None}

    def refresh() -> None:
        # Expired time shard: rechallenge, or re-issue with the same device key.
        outcome["reason"] = "expired"
        try:
            fresh = client.rechallenge(_credential(state), vector, key)
        except ShardClientError:
            fresh = client.issue(state["license_id"], vector, key)
        _store(state, fresh)
        save_state(state_dir, state)

    def with_refresh(request):
        try:
            return request()
        except ShardClientError as exc:
            if exc.code != "envelope_expired":
                raise
            refresh()
            return request()

    if launch.launch_bound:
        # Launch-bound build: the shard is sealed to the stub's own per-launch
        # key. This broker relays the stub's hello and the sealed release and
        # never holds the shard itself.
        def fetch(hello: bytes) -> bytes:
            frame = with_refresh(
                lambda: client.release(build_id, _credential(state), vector, key, hello,
                                       launch))
            _send_telemetry(client, state, key, started, outcome)
            return frame
        code, _ = run_launch_bound([exe, *arguments], fetch, cwd=cwd,
                                   output=sys.stdout.buffer)
        return code

    grant = with_refresh(lambda: client.grant(build_id, _credential(state), vector, key))
    outcome["score"] = grant.score
    if grant.rechallenge_advised:
        if outcome["reason"] == "none":
            outcome["reason"] = "server_advised"
        try:
            _store(state, client.rechallenge(_credential(state), vector, key))
            save_state(state_dir, state)
        except ShardClientError as exc:
            print(f"broker: background refresh failed: {exc}", file=sys.stderr)
    _send_telemetry(client, state, key, started, outcome)
    frame = vsg3_frame(grant.shard, launch.vsg3_magic)
    del grant                       # the client's bytes copy; Python cannot wipe it
    return _launch_static([exe, *arguments], frame, cwd)


def _send_telemetry(client, state, key, started, outcome) -> None:
    """Opt-in launch metrics; never blocks or fails a launch."""
    import time
    if not state.get("telemetry"):
        return
    metrics = {"launch_latency_ms": min(int((time.monotonic() - started) * 1000), 600_000),
               "rechallenge_reason": outcome["reason"], "launch_outcome": "ok"}
    if outcome["score"] is not None:
        metrics["hwid_score"] = outcome["score"]
    try:
        client.telemetry(_credential(state), key, metrics)
    except (ShardClientError, OSError) as exc:
        print(f"broker: telemetry not sent: {exc}", file=sys.stderr)


def main(argv=None) -> int:
    default_state = os.path.join(os.environ.get("LOCALAPPDATA", "."), "LetheShardBroker")
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--state", default=default_state, help="DPAPI-sealed state directory")
    sub = parser.add_subparsers(dest="command", required=True)
    reg = sub.add_parser("register")
    reg.add_argument("--server", required=True)
    reg.add_argument("--pin-pem", required=True, help="the shard server's private CA")
    who = reg.add_mutually_exclusive_group(required=True)
    who.add_argument("--license", help="license UUID (or an activation code)")
    who.add_argument("--activation-code",
                     help="signed activation code (LTH1-...) from the vendor")
    reg.add_argument("--telemetry", action="store_true",
                     help="opt in to sending launch metrics (signed by this device)")
    mig = sub.add_parser("migrate")
    mig.add_argument("--server", required=True)
    mig.add_argument("--pin-pem", required=True)
    mig.add_argument("--token", required=True)
    launch = sub.add_parser("run")
    launch.add_argument("executable")
    launch.add_argument("--vsg", help="the build's launch config "
                                      "(default: <executable>.vsg.json; one is required)")
    launch.add_argument("arguments", nargs="*")
    sub.add_parser("hwid", help="print this machine's hashed HWID vector")
    args = parser.parse_args(argv)
    try:
        if args.command == "register":
            register(args.server, args.pin_pem, args.activation_code or args.license,
                     args.state, args.telemetry)
            print("registered")
        elif args.command == "migrate":
            migrate(args.token, args.state, args.server, args.pin_pem)
            print("migrated")
        elif args.command == "hwid":
            print(json.dumps(read_hwid().to_json(), indent=2))
        else:
            return run(args.executable, args.state, args.arguments, args.vsg)
        return 0
    except (OSError, ValueError, RuntimeError, ShardClientError) as exc:
        print(f"broker: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
