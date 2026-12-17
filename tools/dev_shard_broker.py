"""DEVELOPMENT broker: fetch a build's shard from the dev gate and launch it.

Stands in for the production broker during local testing. It identifies the
packed EXE by its signing-stable content ID, asks ``tools/dev_shard_gate.py``
for the shard, and starts the EXE with the 40-byte VSG3 frame as its entire
stdin (the stub requires end-of-file right after the frame, so the program
itself cannot read stdin). It performs no licence or device checks.

The frame magic is per pack: it is read from ``app.packed.exe.vsg.json``
(``--vsg`` names one stored elsewhere). Without one the broker refuses, since
it cannot tell a static build from a launch-bound one, which needs
``tools/shard_broker.py``.

Usage
    python tools/dev_shard_broker.py app.packed.exe \
        --gate https://localhost:8443 --pin-pem .dev-shard-gate/gate_cert.pem \
        [--vsg FILE] [-- program arguments]
"""
from __future__ import annotations

import argparse
import json
import os
import ssl
import struct
import subprocess
import sys
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from packer import launch_config  # noqa: E402
from packer.orchestrator import _pe_content_id  # noqa: E402

MAX_RESPONSE = 64 * 1024


def vsg3_frame(shard: bytes, magic: bytes = launch_config.LEGACY_VSG3_MAGIC) -> bytes:
    if len(shard) != 32:
        raise ValueError("shard must be exactly 32 bytes")
    return magic + struct.pack("<HH", 3, 32) + shard


def fetch_shard(gate_url: str, build_id: str, pin_pem: str) -> bytes:
    if not gate_url.startswith("https://"):
        raise ValueError("the gate URL must be https")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_verify_locations(cafile=pin_pem)   # trust only the pinned cert
    request = urllib.request.Request(
        gate_url.rstrip("/") + "/api/shard/v3/dev-grant",
        data=json.dumps({"build_id": build_id}).encode("ascii"),
        headers={"Content-Type": "application/json"}, method="POST")
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context))
    try:
        with opener.open(request, timeout=15) as response:
            payload = response.read(MAX_RESPONSE + 1)
    except urllib.error.HTTPError as exc:
        try:
            detail = json.loads(exc.read(MAX_RESPONSE)).get("error", "")
        except (ValueError, AttributeError):
            detail = ""
        raise RuntimeError(f"gate refused the grant: HTTP {exc.code} {detail}".strip()) from None
    if len(payload) > MAX_RESPONSE:
        raise RuntimeError("gate response is too large")
    data = json.loads(payload)
    if not data.get("ok") or data.get("build_id") != build_id:
        raise RuntimeError("gate returned an unexpected grant")
    return bytes.fromhex(data["shard"])


def launch(executable: str, gate_url: str, pin_pem: str, arguments=(),
           vsg: str | None = None) -> int:
    config = launch_config.load(os.path.abspath(executable), vsg)
    if config is None:
        raise ValueError(f"{launch_config.path_for(os.path.abspath(executable))} is missing: a "
                         "server-shard build runs only with the launch config the packer wrote "
                         "next to it (or name it with --vsg)")
    if config.launch_bound:
        raise ValueError("this is a launch-bound build; use tools/shard_broker.py")
    shard = fetch_shard(gate_url, _pe_content_id(executable), pin_pem)
    magic = config.vsg3_magic
    completed = subprocess.run(
        [os.path.abspath(executable), *arguments], input=vsg3_frame(shard, magic),
        cwd=os.path.dirname(os.path.abspath(executable)) or None, check=False)
    return completed.returncode


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("executable")
    parser.add_argument("--gate", required=True, help="https://localhost:<port>")
    parser.add_argument("--pin-pem", required=True, help="the gate's certificate")
    parser.add_argument("--vsg", help="the build's launch config "
                                      "(default: <executable>.vsg.json; one is required)")
    parser.add_argument("arguments", nargs="*", help="arguments after --")
    args = parser.parse_args(argv)
    try:
        return launch(args.executable, args.gate, args.pin_pem, args.arguments, args.vsg)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"dev broker: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
