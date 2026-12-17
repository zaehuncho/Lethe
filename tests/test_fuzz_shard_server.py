"""Fuzzing the shard server's hostile-input surface (fuzz/README.md).

Property for every HTTP case: the WSGI app returns either a valid 200 or a
well-formed JSON error with a 4xx status (503 only from health), and never a
500 or an exception out of the app. The direct parser targets may only raise
their own documented error type.

Every case starts from a real, valid request captured from the reference
client, so mutations reach the checks behind authentication too: store bodies
are re-signed with the publisher key and grant/release/telemetry bodies with
the device key after a field is changed.

Default runs are short; ``LETHE_FUZZ_ITERATIONS`` and ``LETHE_FUZZ_SEED``
(tests/fuzz_support.py) run them long or on another seed.
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import secrets

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from packer import key_release_protocol as kr2_protocol
from shard_server import envelope as env_mod
from shard_server import hwid as hwid_mod
from shard_server import protocol as proto
from shard_server.client import ShardClient
from shard_server.errors import ApiError
from tests import fuzz_support as fz
from tests.test_shard_server import Deployment, FakeStub, vector, wsgi_transport

PROTOCOL_HEADER = {"X-Shard-Protocol": "3.0.0", "Content-Type": "application/json"}


# ---------------------------------------------------------------------------
# Seeds: one valid request per endpoint, captured from the reference client.
# ---------------------------------------------------------------------------
class Seeds:
    def __init__(self, dep: Deployment) -> None:
        self.dep = dep
        self.bodies: dict[str, dict] = {}
        dep.service.settings.rate_limits = {}       # rate limits would mask coverage
        captured: dict[str, bytes] = {}
        send = wsgi_transport(dep.app)

        def recording(method, path, headers, body, identity=None):
            if body:
                captured[path] = body
            return send(method, path, headers, body, identity)

        client = ShardClient(recording, clock_ms=dep.clock)
        self.build_id, _ = dep.publish()
        self.kr2_build_id, _ = dep.publish(mode="kr2")
        self.license_id = dep.license(max_devices=8)
        self.device_key = Ed25519PrivateKey.generate()
        self.credential = client.issue(self.license_id, vector(), self.device_key)
        client.verify(self.credential, vector())
        client.grant(self.build_id, self.credential, vector(), self.device_key)
        client.release(self.kr2_build_id, self.credential, vector(), self.device_key,
                       FakeStub().hello)
        client.telemetry(self.credential, self.device_key, {"hwid_score": 100,
                                                            "launch_outcome": "ok"})
        # Migration retires the license's devices, so it gets a license of its own.
        token = dep.service.create_migration_token(dep.license(max_devices=8))
        client.migrate(token, vector(cpu_id=b"\x09" * 32), Ed25519PrivateKey.generate())
        # Rechallenge last: it supersedes the envelope the other seeds carry.
        fresh = client.rechallenge(self.credential, vector())
        for path, body in captured.items():
            self.bodies[path] = json.loads(body)
        # Keep a live credential for re-signing: the newest envelope.
        self.credential = fresh
        for path in ("/api/shard/v3/verify", "/api/shard/v3/grant",
                     "/api/shard/v3/release", "/api/shard/v3/telemetry"):
            self.bodies[path]["envelope"] = base64.b64encode(fresh.envelope).decode()
        self.bodies["/api/shard/v3/store"] = self._store_body()

    def _store_body(self) -> dict:
        from packer import orchestrator
        original = orchestrator.time.time
        orchestrator.time.time = lambda: self.dep.clock.now / 1000
        try:
            return orchestrator._build_v3_publish_body(
                build_id=secrets.token_hex(32), shard=secrets.token_bytes(32), ttl_hours=1,
                reason="fuzz", signing_key_pem=str(self.dep.publish_key_path), mode="kr2",
                kr2_salt_domain=secrets.token_bytes(20), kr2_info_domain=secrets.token_bytes(34))
        finally:
            orchestrator.time.time = original

    # -- re-signing so a mutated field still passes authentication ------------
    def resign(self, path: str, body: object, r) -> object:
        if not isinstance(body, dict):
            return body
        body = dict(body)
        try:
            if path.endswith("/store"):
                message = proto.publish_message(
                    build_id=body["build_id"], shard_hex=body["shard"], mode=body["mode"],
                    ttl_hours=body["ttl_hours"], reason=body["reason"],
                    publish_timestamp=body["publish_timestamp"],
                    publish_nonce=body["publish_nonce"],
                    kr2_salt_domain_hex=body.get("kr2_salt_domain"),
                    kr2_info_domain_hex=body.get("kr2_info_domain"))
                body["signature"] = base64.urlsafe_b64encode(
                    self.dep.publish_key.sign(message)).rstrip(b"=").decode()
            elif path.endswith(("/grant", "/release", "/telemetry")):
                envelope = env_mod.parse(base64.b64decode(body["envelope"], validate=True))
                nonce = base64.b64decode(body["nonce"], validate=True)
                if path.endswith("/telemetry"):
                    transcript = proto.telemetry_transcript(
                        envelope_sha256=envelope.sha256, timestamp_ms=body["timestamp_ms"],
                        nonce=nonce, metrics=body["metrics"])
                else:
                    hw = hwid_mod.HwidVector.from_json(body["hwid_vector"])
                    if path.endswith("/grant"):
                        transcript = proto.grant_transcript(
                            build_id=body["build_id"], envelope_sha256=envelope.sha256,
                            hwid_vector_sha256=hw.hash(),
                            recipient_pubkey=base64.b64decode(body["recipient_pubkey"],
                                                              validate=True),
                            timestamp_ms=body["timestamp_ms"], nonce=nonce)
                    else:
                        transcript = proto.release_transcript(
                            build_id=body["build_id"], envelope_sha256=envelope.sha256,
                            hwid_vector_sha256=hw.hash(),
                            kr2_request_sha256=hashlib.sha256(base64.b64decode(
                                body["kr2_request"], validate=True)).digest(),
                            timestamp_ms=body["timestamp_ms"], nonce=nonce)
                body["signature"] = base64.b64encode(
                    self.device_key.sign(transcript)).decode()
        except Exception:                                   # noqa: BLE001
            return body                                     # unsignable: send as is
        return body

    def fresh_nonces(self, body: object) -> object:
        """A new nonce, so a valid-looking body is not just a replay."""
        if isinstance(body, dict):
            body = dict(body)
            if "nonce" in body:
                body["nonce"] = base64.b64encode(secrets.token_bytes(32)).decode()
            if "publish_nonce" in body:
                body["publish_nonce"] = secrets.token_urlsafe(24)
        return body


def _mutate_leaf(r, value):
    """Field-aware leaf mutation: KR2 frames and envelopes keep their structure."""
    if isinstance(value, str) and len(value) > 40:
        return fz.mutate_b64_value(r, value)
    return fz.random_json(r)


def _garbage_body(r) -> bytes:
    n = r.choice((1, 2, 100, 1000, 2000, 5000, 8000))
    return r.choice((
        b"[" * n + b"]" * n,
        b"{\"a\":" * n + b"1" + b"}" * n,
        b"[" * n,
        b"\"" + b"\\ud800" * (n // 6 + 1) + b"\"",
        b"1" * n,
        b"-" + b"9" * n,
        b"1e" + b"9" * min(n, 400),
        r.randbytes(n),
        b"\xff\xfe" + "{}".encode("utf-16-le"),
        b"\xef\xbb\xbf{}",
        b"NaN", b"Infinity", b"{\"a\":NaN}", b"null", b"true", b"\"\"", b"{}", b"[]",
    ))


class Harness:
    def __init__(self, dep: Deployment, seeds: Seeds) -> None:
        self.dep = dep
        self.seeds = seeds
        self.paths = sorted(seeds.bodies)

    def call(self, method: str, path: str, headers: dict, body: bytes | None,
             *, content_length: str | None = None, cert: bytes | None = None):
        environ = {
            "REQUEST_METHOD": method, "PATH_INFO": path, "REMOTE_ADDR": "203.0.113.9",
            "CONTENT_LENGTH": (content_length if content_length is not None
                               else (str(len(body)) if body else "")),
            "wsgi.input": io.BytesIO(body or b""),
        }
        if cert is not None:
            environ["shard.client_cert"] = cert
        for name, value in headers.items():
            environ["HTTP_" + name.upper().replace("-", "_")] = value
        captured = {}

        def start_response(status, response_headers):
            captured["status"] = int(status.split()[0])
            captured["headers"] = dict(response_headers)

        data = b"".join(self.dep.app(environ, start_response))
        return captured["status"], captured["headers"], data

    def check(self, label: str, status: int, headers: dict, data: bytes, path: str) -> None:
        assert status != 500, f"{label}: internal error\n{data[:300]!r}"
        payload = json.loads(data)
        assert headers.get("Content-Type") == "application/json", label
        assert int(headers["Content-Length"]) == len(data), label
        if status == 200:
            assert isinstance(payload, dict), label
            return
        allowed_5xx = status == 503 and path.endswith("/health")
        assert 400 <= status < 500 or allowed_5xx, f"{label}: status {status}"
        if not allowed_5xx:
            assert payload.get("ok") is False and isinstance(payload.get("code"), str) \
                and isinstance(payload.get("error"), str), f"{label}: {payload!r}"

    def one(self, r, index: int) -> None:
        path = r.choice(self.paths + ["/api/shard/v3/health", "/api/shard/v3/crl"])
        method, headers = "POST", dict(PROTOCOL_HEADER)
        content_length = None
        cert = None
        if path == "/api/shard/v3/health":
            method, body = r.choice(("GET", "GET", "POST", "PUT")), None
        elif path == "/api/shard/v3/crl":
            license_id = r.choice((self.seeds.license_id, str(secrets.token_hex(16)),
                                   "-" * 36, "0" * 36, self.seeds.license_id.upper()))
            path = f"/api/shard/v3/crl/{license_id}"
            method, body = r.choice(("GET", "GET", "POST")), None
        else:
            seed = self.seeds.bodies[path]
            mode = r.randrange(10)
            if mode <= 4:                                  # structure-aware, re-signed
                value = fz.mutate_json(r, seed, mutate_leaf=_mutate_leaf)
                value = self.seeds.fresh_nonces(value) if r.randrange(2) else value
                if r.randrange(4):
                    value = self.seeds.resign(path, value, r)
                body = json.dumps(value, ensure_ascii=bool(r.randrange(4))).encode(
                    "utf-8", "surrogatepass")
            elif mode <= 6:                                # byte-level on the JSON text
                raw = json.dumps(seed).encode()
                body = fz.mutate_bytes(r, raw, max_size=20 * 1024)
            elif mode == 7:                                # hostile documents
                body = _garbage_body(r)
            else:                                          # valid body, hostile transport
                body = json.dumps(self.seeds.resign(path, self.seeds.fresh_nonces(seed), r)
                                  ).encode()
                choice = r.randrange(7)
                if choice == 0:
                    headers["X-Shard-Protocol"] = r.choice(
                        ("", "3", "3.0", "4.0.0", "03.0.0", "3.0.0 ", "999.999.999",
                         "3.0.0\x00", "٣.0.0"))
                elif choice == 1:
                    content_length = r.choice(("", "-1", "0", "abc", "1e3", "16385",
                                               str(len(body) + 1), str(len(body) - 1),
                                               "99999999999999999999", " 5 "))
                elif choice == 2:
                    method = r.choice(("GET", "PUT", "DELETE", "", "post"))
                elif choice == 3:
                    headers["X-Request-Id"] = r.choice(
                        ("", "x", "{" + "0" * 32 + "}", str(secrets.token_hex(16)), "\ud800"))
                elif choice == 4:
                    cert = r.choice((b"", b"\x30\x00", r.randbytes(64), b"\x30" * 300))
                elif choice == 5:
                    path = path + r.choice(("/", "x", "/../store", "%00"))
                else:
                    headers["X-Forwarded-For"] = ", ".join(["1.2.3.4"] * r.randint(0, 5))
        label = f"case {index} (seed {fz.seed()}): {method} {path}"
        try:
            status, response_headers, data = self.call(method, path, headers, body,
                                                       content_length=content_length,
                                                       cert=cert)
        except Exception as exc:                            # noqa: BLE001
            pytest.fail(f"{label}: exception escaped the WSGI app: {exc!r}")
        self.check(label, status, response_headers, data, path)


@pytest.fixture(scope="module")
def harness(tmp_path_factory):
    dep = Deployment(tmp_path_factory.mktemp("fuzz-shard"))
    return Harness(dep, Seeds(dep))


def test_seed_requests_are_valid(harness):
    """Sanity: the captured seeds succeed, so mutations start from real requests."""
    for path in ("/api/shard/v3/verify", "/api/shard/v3/telemetry", "/api/shard/v3/grant"):
        body = harness.seeds.resign(path, harness.seeds.fresh_nonces(
            harness.seeds.bodies[path]), None)
        status, _h, data = harness.call("POST", path, PROTOCOL_HEADER, json.dumps(body).encode())
        assert status == 200, (path, data)


def test_every_endpoint_survives_mutated_requests(harness, capfd):
    r = fz.rng("shard-server-wsgi")
    for index in range(fz.iterations(400)):
        harness.one(r, index)
    # The app prints a traceback for every 500; there must be none.
    assert "internal error in request" not in capfd.readouterr().err


# ---------------------------------------------------------------------------
# Regressions for what the fuzzer found (each was a 500 before its fix).
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("body", [b"[" * 5000 + b"]" * 5000,
                                  b"{\"a\":" * 2000 + b"1" + b"}" * 2000],
                         ids=["arrays", "objects"])
def test_deeply_nested_json_body_is_a_400(harness, body):
    """json.loads raised RecursionError (not ValueError) -> 500 in app._read_json."""
    status, _h, data = harness.call("POST", "/api/shard/v3/verify", PROTOCOL_HEADER, body)
    assert status == 400 and json.loads(data)["code"] == "malformed_request"


@pytest.mark.parametrize("value", [["ok"], {"ok": 1}, None, 1])
def test_unhashable_enum_metric_is_a_400(harness, value):
    """validate_metrics did ``value not in frozenset`` -> TypeError for a list/dict."""
    with pytest.raises(ApiError) as exc:
        proto.validate_metrics({"launch_outcome": value})
    assert exc.value.status == 400
    seeds = harness.seeds
    body = seeds.fresh_nonces(seeds.bodies["/api/shard/v3/telemetry"])
    body["metrics"] = {"launch_outcome": value}
    status, _h, data = harness.call("POST", "/api/shard/v3/telemetry", PROTOCOL_HEADER,
                                    json.dumps(body).encode())
    assert status == 400 and json.loads(data)["code"] == "malformed_request"


@pytest.mark.parametrize("field", ["reason", "publish_nonce"])
def test_signed_store_with_a_lone_surrogate_is_a_400(harness, field):
    """A publisher-signed store whose reason/nonce held "\\udfff" reached SQLite,
    which cannot encode it (UnicodeEncodeError -> 500)."""
    seeds = harness.seeds
    body = seeds.fresh_nonces(seeds.bodies["/api/shard/v3/store"])
    body["build_id"] = secrets.token_hex(32)
    body[field] = body[field][:20] + "\udfff"
    body = seeds.resign("/api/shard/v3/store", body, None)
    status, _h, data = harness.call("POST", "/api/shard/v3/store", PROTOCOL_HEADER,
                                    json.dumps(body).encode())          # ensure_ascii escapes it
    assert status == 400 and json.loads(data)["code"] == "malformed_request", data


# ---------------------------------------------------------------------------
# Direct parser targets: only their own error type may escape.
# ---------------------------------------------------------------------------
def test_envelope_parse_raises_only_envelope_error(harness):
    seed = harness.seeds.credential.envelope
    r = fz.rng("envelope.parse")
    accepted = 0
    for index in range(fz.iterations(4000)):
        data = fz.mutate_bytes(r, seed, max_size=2048)
        try:
            parsed = env_mod.parse(data)
        except env_mod.EnvelopeError:
            continue
        except Exception as exc:                            # noqa: BLE001
            pytest.fail(f"case {index}: {exc!r} for {data.hex()}")
        accepted += 1
        assert parsed.raw == data and parsed.body.unsigned_bytes() == parsed.signed_bytes
    assert env_mod.parse(seed).raw == seed


def test_hwid_vector_from_json_raises_only_api_error():
    r = fz.rng("HwidVector.from_json")
    seed = vector().to_json()
    for index in range(fz.iterations(4000)):
        value = fz.mutate_json(r, seed) if r.randrange(4) else fz.random_json(r)
        try:
            parsed = hwid_mod.HwidVector.from_json(value)
        except ApiError as exc:
            assert exc.status == 400 and exc.code == "hwid_vector_invalid"
            continue
        except Exception as exc:                            # noqa: BLE001
            pytest.fail(f"case {index}: {exc!r} for {value!r}")
        assert [len(p) for p in parsed.components] == [s for _, s, *_ in hwid_mod.COMPONENTS]


def test_b64d_raises_only_api_error():
    r = fz.rng("protocol.b64d")
    for index in range(fz.iterations(4000)):
        value = (fz.mutate_b64_value(r, base64.b64encode(r.randbytes(32)).decode())
                 if r.randrange(2) else fz.random_json(r))
        if isinstance(value, str) and r.randrange(3) == 0:
            value = fz.mutate_bytes(r, value.encode("utf-8", "surrogatepass")).decode(
                "utf-8", "replace")
        size = r.choice((None, 0, 32, 64))
        try:
            raw = proto.b64d(value, size, "field")
        except ApiError as exc:
            assert exc.status == 400
            continue
        except Exception as exc:                            # noqa: BLE001
            pytest.fail(f"case {index}: {exc!r} for {value!r}")
        assert size is None or len(raw) == size


def test_validate_metrics_raises_only_api_error():
    r = fz.rng("protocol.validate_metrics")
    seed = {"hwid_score": 100, "launch_outcome": "ok", "rechallenge_reason": "none"}
    for index in range(fz.iterations(4000)):
        value = fz.mutate_json(r, seed) if r.randrange(4) else fz.random_json(r)
        try:
            proto.validate_metrics(value)
        except ApiError as exc:
            assert exc.status == 400
        except Exception as exc:                            # noqa: BLE001
            pytest.fail(f"case {index}: {exc!r} for {value!r}")


def _kr2_seeds() -> dict[str, bytes]:
    vectors = {}
    for name in ("key_release_v2.txt", "key_release_crypto_v2.txt"):
        path = fz.__file__.rsplit("fuzz_support.py", 1)[0] + "vectors/" + name
        with open(path, encoding="ascii") as handle:
            for line in handle:
                if "=" in line and not line.startswith("#"):
                    key, value = line.strip().split("=", 1)
                    vectors.setdefault(key, bytes.fromhex(value))
    return vectors


@pytest.mark.parametrize("decoder", ["decode_request", "decode_response", "decode_transcript"])
def test_kr2_decoders_raise_only_protocol_error(decoder):
    vectors = _kr2_seeds()
    splice = [vectors[k] for k in ("request", "response", "transcript",
                                   "response_bad_tag_signed")]
    decode = getattr(kr2_protocol, decoder)
    seed = vectors[decoder.split("_", 1)[1]]
    r = fz.rng(f"kr2.{decoder}")
    for index in range(fz.iterations(4000)):
        data = fz.mutate_bytes(r, seed, splice, max_size=8192)
        try:
            decoded = decode(data)
        except kr2_protocol.ProtocolError:
            continue
        except Exception as exc:                            # noqa: BLE001
            pytest.fail(f"case {index}: {exc!r} for {data.hex()}")
        # Canonical encoding: whatever decodes re-encodes to the same bytes.
        if decoder == "decode_request":
            assert kr2_protocol.encode_request(decoded) == data
        elif decoder == "decode_response":
            assert kr2_protocol.encode_response(decoded) == data
        else:
            assert kr2_protocol.encode_transcript(*decoded) == data
