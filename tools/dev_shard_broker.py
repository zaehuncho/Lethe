"""DEVELOPMENT broker: fetch a build's shard from the dev gate and launch it.

Stands in for the production broker during local testing. It identifies the
packed EXE by its signing-stable content ID, asks ``tools/dev_shard_gate.py``
for the shard, and starts the EXE with the 40-byte VSG3 frame as its entire
stdin (the stub requires end-of-file right after the frame, so the program
itself cannot read stdin). It performs no licence or device checks.

Usage
    python tools/dev_shard_broker.py app.packed.exe \
        --gate https://localhost:8443 --pin-pem .dev-shard-gate/gate_cert.pem \
        [-- program arguments]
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

from packer.orchestrator import _pe_content_id  # noqa: E402

MAX_RESPONSE = 64 * 1024


def vsg3_frame(shard: bytes) -> bytes:
    if len(shard) != 32:
        raise ValueError("shard must be exactly 32 bytes")
    return b"VSG3" + struct.pack("<HH", 3, 32) + shard


def fetch_shard(gate_url: str, build_id: str, pin_pem: str) -> bytes:
    if not gate_url.startswith("https://"):
        raise ValueError("the gate URL must be https")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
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


def launch(executable: str, gate_url: str, pin_pem: str, arguments=()) -> int:
    shard = fetch_shard(gate_url, _pe_content_id(executable), pin_pem)
    completed = subprocess.run(
        [os.path.abspath(executable), *arguments], input=vsg3_frame(shard),
        cwd=os.path.dirname(os.path.abspath(executable)) or None, check=False)
    return completed.returncode


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("executable")
    parser.add_argument("--gate", required=True, help="https://localhost:<port>")
    parser.add_argument("--pin-pem", required=True, help="the gate's certificate")
    parser.add_argument("arguments", nargs="*", help="arguments after --")
    args = parser.parse_args(argv)
    try:
        return launch(args.executable, args.gate, args.pin_pem, args.arguments)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"dev broker: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
