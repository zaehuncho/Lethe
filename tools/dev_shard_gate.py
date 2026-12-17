"""Local DEVELOPMENT shard gate: a reference for the V3 store contract.

This is not the production backend. It keeps shards in memory, has no KMS,
no customer/licence/device checks, and its grant endpoint hands the shard to
any caller that knows the build ID. It exists so the packer's upload client,
the VSG3 launch frame, and the stub can be exercised end to end on one
machine, and so a real backend has an executable description of what
``POST /api/shard/v3/store`` must accept and reject. It binds to loopback only.

Endpoints
    POST /api/shard/v3/store      the packer's signed publication request
    POST /api/shard/v3/dev-grant  DEV ONLY: {"build_id"} -> {"ok","build_id","shard"}
                                  (static builds only: a launch-bound build's
                                  shard is never granted, as in production)

Usage
    python tools/dev_shard_gate.py --publish-public-key release_pub.pem \
        --state-dir .dev-shard-gate [--port 8443]

The gate writes ``gate_cert.pem`` (self-signed, for ``localhost``) into the
state directory; pass it to the packer as ``--shard-pin-pem`` together with
``--shard-url https://localhost:<port> --allow-unpinned-host``.
"""
from __future__ import annotations

import argparse
import base64
import datetime
import ipaddress
import json
import os
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cryptography import x509  # noqa: E402
from cryptography.exceptions import InvalidSignature  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # noqa: E402
    Ed25519PublicKey,
)
from cryptography.x509.oid import NameOID  # noqa: E402

from packer.orchestrator import _v3_publish_message  # noqa: E402

MAX_BODY = 16 * 1024
MAX_CLOCK_SKEW_SECONDS = 300
STORE_FIELDS = frozenset({
    "build_id", "shard", "mode", "ttl_hours", "reason",
    "publish_timestamp", "publish_nonce", "signature",
})
STORE_KR2_FIELDS = frozenset({"kr2_salt_domain", "kr2_info_domain"})


class GateError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


def _is_hex(value: object, length: int) -> bool:
    return (isinstance(value, str) and len(value) == length
            and all(c in "0123456789abcdef" for c in value))


class DevShardGate:
    """In-memory store that enforces the V3 publication contract."""

    def __init__(self, publish_public_key: Ed25519PublicKey, *, clock=time.time) -> None:
        self._public_key = publish_public_key
        self._clock = clock
        self._lock = threading.Lock()
        # build_id -> (shard hex, expires, mode)
        self._shards: dict[str, tuple[str, float, str]] = {}
        self._nonces: dict[str, float] = {}               # nonce -> timestamp

    def store(self, body: object) -> dict:
        if not isinstance(body, dict):
            raise GateError(400, "request body must be a JSON object")
        if "mode" not in body:
            raise GateError(400, "publication must name the build's mode (static or kr2)")
        mode = body["mode"]
        if set(body) != (STORE_FIELDS | STORE_KR2_FIELDS if mode == "kr2" else STORE_FIELDS):
            raise GateError(400, "request fields do not match the V3 store contract")
        if mode not in ("static", "kr2"):
            raise GateError(400, "mode must be static or kr2")
        salt_hex = body.get("kr2_salt_domain")
        info_hex = body.get("kr2_info_domain")
        if mode == "kr2" and not (_is_hex(salt_hex, 40) and _is_hex(info_hex, 68)):
            raise GateError(400, "kr2 domains must be 20 and 34 bytes of lowercase hex")
        build_id, shard_hex = body["build_id"], body["shard"]
        ttl_hours, reason = body["ttl_hours"], body["reason"]
        timestamp, nonce = body["publish_timestamp"], body["publish_nonce"]
        if not _is_hex(build_id, 64):
            raise GateError(400, "build_id must be 64 lowercase hex characters")
        if not _is_hex(shard_hex, 64):
            raise GateError(400, "shard must be 32 bytes of lowercase hex")
        if type(ttl_hours) is not int or not 0 <= ttl_hours <= 24 * 3650:
            raise GateError(400, "ttl_hours is out of range")
        if (not isinstance(reason, str) or not reason or len(reason) > 200
                or any(ord(ch) < 32 or ord(ch) == 127 for ch in reason)):
            raise GateError(400, "reason is missing or malformed")
        if type(timestamp) is not int:
            raise GateError(400, "publish_timestamp must be an integer")
        if not isinstance(nonce, str) or not 16 <= len(nonce) <= 128:
            raise GateError(400, "publish_nonce is missing or malformed")
        try:
            signature = base64.urlsafe_b64decode(
                body["signature"] + "=" * (-len(body["signature"]) % 4))
        except (TypeError, ValueError):
            raise GateError(400, "signature is not base64url") from None

        # Authenticate before consulting any state, so an unsigned request
        # cannot probe which builds or nonces exist.
        message = _v3_publish_message(
            build_id=build_id, shard_hex=shard_hex, mode=mode, ttl_hours=ttl_hours,
            reason=reason, publish_timestamp=timestamp, publish_nonce=nonce,
            kr2_salt_domain_hex=salt_hex, kr2_info_domain_hex=info_hex)
        try:
            self._public_key.verify(signature, message)
        except InvalidSignature:
            raise GateError(403, "publication signature is invalid") from None

        now = self._clock()
        if abs(now - timestamp) > MAX_CLOCK_SKEW_SECONDS:
            raise GateError(403, "publication timestamp is outside the accepted window")
        with self._lock:
            for old, seen in list(self._nonces.items()):
                if now - seen > 2 * MAX_CLOCK_SKEW_SECONDS:
                    del self._nonces[old]
            if nonce in self._nonces:
                raise GateError(409, "publication nonce was already used")
            existing = self._shards.get(build_id)
            if existing is not None and existing[0] != shard_hex:
                raise GateError(409, "build_id already has a different shard")
            if existing is not None and existing[2] != mode:
                raise GateError(409, "build_id is already published with a different mode")
            self._nonces[nonce] = float(timestamp)
            expires = now + ttl_hours * 3600 if ttl_hours else 0.0
            self._shards[build_id] = (shard_hex, expires, mode)
        return {"ok": True, "build_id": build_id, "expires_at": int(expires) or None}

    def dev_grant(self, body: object) -> dict:
        if not isinstance(body, dict) or set(body) != {"build_id"}:
            raise GateError(400, "request must contain exactly build_id")
        build_id = body["build_id"]
        if not _is_hex(build_id, 64):
            raise GateError(400, "build_id must be 64 lowercase hex characters")
        with self._lock:
            entry = self._shards.get(build_id)
        if entry is None:
            raise GateError(404, "unknown build_id")
        shard_hex, expires, mode = entry
        if mode != "static":
            raise GateError(403, "a launch-bound build's shard is never granted")
        if expires and self._clock() >= expires:
            raise GateError(410, "shard has expired")
        return {"ok": True, "build_id": build_id, "shard": shard_hex}


def _handler_for(gate: DevShardGate):
    routes = {"/api/shard/v3/store": gate.store,
              "/api/shard/v3/dev-grant": gate.dev_grant}

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args) -> None:  # request bodies carry shards
            pass

        def _reply(self, status: int, payload: dict) -> None:
            data = json.dumps(payload).encode("ascii")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self) -> None:  # noqa: N802
            try:
                route = routes.get(self.path)
                if route is None:
                    raise GateError(404, "unknown endpoint")
                try:
                    length = int(self.headers.get("Content-Length", ""))
                except ValueError:
                    raise GateError(411, "Content-Length is required") from None
                if not 0 < length <= MAX_BODY:
                    raise GateError(413, "request body size is not acceptable")
                try:
                    body = json.loads(self.rfile.read(length))
                except ValueError:
                    raise GateError(400, "request body is not JSON") from None
                self._reply(200, route(body))
            except GateError as exc:
                self._reply(exc.status, {"ok": False, "error": exc.message})

    return Handler


def write_self_signed_cert(cert_path: str, key_path: str) -> None:
    """Create a loopback-only TLS identity for the development gate."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([
            x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(key, hashes.SHA256())
    )
    with open(key_path, "wb") as handle:
        handle.write(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
    with open(cert_path, "wb") as handle:
        handle.write(cert.public_bytes(serialization.Encoding.PEM))


def serve(gate: DevShardGate, *, state_dir: str, port: int = 0) -> ThreadingHTTPServer:
    """Start the gate on loopback; returns the server (call serve_forever)."""
    os.makedirs(state_dir, exist_ok=True)
    cert_path = os.path.join(state_dir, "gate_cert.pem")
    key_path = os.path.join(state_dir, "gate_key.pem")
    write_self_signed_cert(cert_path, key_path)
    server = ThreadingHTTPServer(("127.0.0.1", port), _handler_for(gate))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(cert_path, key_path)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.cert_path = cert_path  # type: ignore[attr-defined]
    return server


def load_publish_public_key(path: str) -> Ed25519PublicKey:
    with open(path, "rb") as handle:
        key = serialization.load_pem_public_key(handle.read())
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("publication key must be an Ed25519 public key")
    return key


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--publish-public-key", required=True,
                        help="PEM of the Ed25519 release public key")
    parser.add_argument("--state-dir", default=".dev-shard-gate")
    parser.add_argument("--port", type=int, default=8443)
    args = parser.parse_args(argv)
    gate = DevShardGate(load_publish_public_key(args.publish_public_key))
    server = serve(gate, state_dir=args.state_dir, port=args.port)
    print(f"DEV shard gate (not for production) on https://localhost:"
          f"{server.server_address[1]}  pin: {server.cert_path}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
