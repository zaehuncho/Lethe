"""HTTP adapter: a dependency-free WSGI application over ``ShardService``.

Serve it with any WSGI server. The Docker image runs gunicorn; ``serve()``
below is a threaded stdlib server with optional TLS for Windows hosts, small
deployments, and tests.
"""
from __future__ import annotations

import hashlib
import json
import re
import socketserver
import ssl
import sys
import threading
import time
import traceback
import uuid
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server

from . import PROTOCOL_MAJOR, PROTOCOL_VERSION
from .errors import ApiError
from .metrics import CONTENT_TYPE as METRICS_CONTENT_TYPE
from .metrics import Metrics
from .metrics import authorized as metrics_authorized
from .service import RequestContext, ShardService

MAX_BODY = 16 * 1024
# The built-in server (serve) gives each connection a thread. Without these a
# client that never finishes its TLS handshake or its body held a thread
# forever, and unauthenticated connections grew threads and memory without
# bound (red-team R3-S-3).
CONNECTION_TIMEOUT_S = 10.0
MAX_CONNECTIONS = 256
_PROTOCOL_RE = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")
_CRL_RE = re.compile(r"^/api/shard/v3/crl/([0-9a-fA-F-]{36})$")
_REASONS = {200: "OK", 304: "Not Modified", 400: "Bad Request", 401: "Unauthorized", 403: "Forbidden",
            404: "Not Found", 405: "Method Not Allowed", 409: "Conflict", 410: "Gone",
            408: "Request Timeout", 411: "Length Required", 413: "Payload Too Large", 429: "Too Many Requests",
            500: "Internal Server Error", 503: "Service Unavailable"}

# path -> (service method name, requires X-Shard-Protocol)
_POST_ROUTES = {
    "/api/shard/v3/store": ("store", False),
    "/api/shard/v3/issue": ("issue", True),
    "/api/shard/v3/verify": ("verify", True),
    "/api/shard/v3/rechallenge": ("rechallenge", True),
    "/api/shard/v3/migrate": ("migrate", True),
    "/api/shard/v3/deregister": ("deregister", True),
    "/api/shard/v3/grant": ("grant", True),
    "/api/shard/v3/telemetry": ("telemetry", True),
    "/api/shard/v3/release": ("release", True),
}
CLIENT_CERT_ENVIRON = "shard.client_cert"   # DER, set by serve() below


class ShardApp:
    def __init__(self, service: ShardService) -> None:
        self.service = service
        self.metrics = Metrics()

    def __call__(self, environ, start_response):
        started = time.perf_counter()
        client_id = environ.get("HTTP_X_REQUEST_ID", "")
        try:
            client_id = str(uuid.UUID(client_id)) if client_id else None
        except ValueError:
            client_id = None
        ctx = RequestContext(request_id=str(uuid.uuid4()), client_request_id=client_id,
                             ip=self._client_ip(environ),
                             user_agent=environ.get("HTTP_USER_AGENT", ""),
                             client_cert=self._client_cert(environ))
        extra_headers: list[tuple[str, str]] = []
        outcome = "ok"
        try:
            status, payload, extra_headers = self._dispatch(environ, ctx)
        except ApiError as exc:
            status = exc.status
            outcome = exc.code
            payload = {"ok": False, "error": exc.message, "code": exc.code,
                       "message": exc.message, "request_id": client_id or ctx.request_id}
            if exc.retry_after is not None:
                extra_headers = [("Retry-After", str(exc.retry_after))]
        except Exception:                                  # noqa: BLE001
            # Never echo request data: bodies carry shards and tokens.
            print(f"internal error in request {ctx.request_id}:\n{traceback.format_exc()}",
                  file=sys.stderr, flush=True)
            status = 500
            outcome = "internal_error"
            payload = {"ok": False, "error": "internal error", "code": "internal_error",
                       "message": "internal error", "request_id": client_id or ctx.request_id}
        if isinstance(payload, bytes):                     # /metrics text, or an empty 304
            data = payload
        else:
            data = json.dumps(payload, separators=(",", ":")).encode("ascii")
        if status == 200 and isinstance(payload, dict) and payload.get("outcome") \
                and payload["outcome"] != "pass":
            outcome = str(payload["outcome"])               # verify answers 200 with a verdict
        self.metrics.observe(self._endpoint(environ), outcome, time.perf_counter() - started)
        content_type = next((v for n, v in extra_headers if n == "Content-Type"),
                            "application/json")
        extra_headers = [(n, v) for n, v in extra_headers if n != "Content-Type"]
        headers = [
            ("Content-Type", content_type),
            ("Content-Length", str(len(data))),
            ("X-Shard-Protocol", PROTOCOL_VERSION),
            ("X-Request-Id", client_id or ctx.request_id),
            ("X-Content-Type-Options", "nosniff"),
        ]
        if not any(name == "Cache-Control" for name, _ in extra_headers):
            headers.append(("Cache-Control", "no-store"))
        headers.extend(extra_headers)
        start_response(f"{status} {_REASONS.get(status, 'Error')}", headers)
        return [data]

    # -------------------------------------------------------------------------
    def _dispatch(self, environ, ctx: RequestContext):
        method = environ.get("REQUEST_METHOD", "GET")
        path = environ.get("PATH_INFO", "")
        if path in _POST_ROUTES:
            if method != "POST":
                raise ApiError(405, "malformed_request", "use POST")
            name, needs_protocol = _POST_ROUTES[path]
            if needs_protocol:
                self._check_protocol(environ)
            body = self._read_json(environ)
            return 200, getattr(self.service, name)(body, ctx), []
        if path == "/api/shard/v3/health":
            if method != "GET":
                raise ApiError(405, "malformed_request", "use GET")
            status, payload = self.service.health()
            return status, payload, []
        if path == "/metrics":
            if not metrics_authorized(self.service.settings, self.service.metrics_token,
                                      ctx.ip, environ.get("HTTP_AUTHORIZATION", "")):
                raise ApiError(404, "malformed_request", "unknown endpoint")
            if method != "GET":
                raise ApiError(405, "malformed_request", "use GET")
            return 200, self.metrics.render(self.service), [
                ("Content-Type", METRICS_CONTENT_TYPE)]
        match = _CRL_RE.match(path)
        if match:
            if method != "GET":
                raise ApiError(405, "malformed_request", "use GET")
            self._check_protocol(environ)
            entry = self.service.crl(match.group(1), ctx)
            # Signed, so it can sit behind a CDN: cacheable until next_update.
            body = json.dumps(entry, separators=(",", ":")).encode("ascii")
            etag = '"' + hashlib.sha256(body).hexdigest()[:32] + '"'
            max_age = max(0, entry["next_update"] - self.service._now() // 1000)
            headers = [("Cache-Control", f"public, max-age={max_age}, s-maxage={max_age}"),
                       ("ETag", etag), ("Vary", "X-Shard-Protocol")]
            wanted = [t.strip() for t in environ.get("HTTP_IF_NONE_MATCH", "").split(",")]
            if etag in wanted:
                return 304, b"", headers
            return 200, entry, headers
        raise ApiError(404, "malformed_request", "unknown endpoint")

    @staticmethod
    def _endpoint(environ) -> str:
        path = environ.get("PATH_INFO", "")
        if path in _POST_ROUTES:
            return _POST_ROUTES[path][0]
        if path == "/api/shard/v3/health":
            return "health"
        if path == "/metrics":
            return "metrics"
        if _CRL_RE.match(path):
            return "crl"
        return "unknown"

    @staticmethod
    def _check_protocol(environ) -> None:
        value = environ.get("HTTP_X_SHARD_PROTOCOL", "")
        match = _PROTOCOL_RE.match(value)
        if not match:
            raise ApiError(400, "protocol_mismatch", "X-Shard-Protocol header is required")
        if int(match.group(1)) != PROTOCOL_MAJOR:
            raise ApiError(400, "protocol_mismatch",
                           f"protocol {value} is not supported; server speaks {PROTOCOL_VERSION}")

    @staticmethod
    def _read_json(environ) -> object:
        try:
            length = int(environ.get("CONTENT_LENGTH") or "")
        except ValueError:
            raise ApiError(411, "malformed_request", "Content-Length is required") from None
        if not 0 < length <= MAX_BODY:
            raise ApiError(413, "malformed_request", "request body size is not acceptable")
        try:
            raw = environ["wsgi.input"].read(length)
        except OSError:            # includes the socket timeout
            raise ApiError(408, "malformed_request", "request body did not arrive in time") from None
        if len(raw) != length:
            raise ApiError(400, "malformed_request", "request body is truncated")
        try:
            return json.loads(raw)
        except (ValueError, RecursionError):
            # RecursionError: a body nested deeper than the decoder's stack
            # ("[[[[..." fits thousands of levels in MAX_BODY).
            raise ApiError(400, "malformed_request", "request body is not JSON") from None

    @staticmethod
    def _client_cert(environ) -> bytes | None:
        """The TLS client certificate verified by *this* process's TLS layer.

        Only certificates from the socket count. A header set by a proxy
        (``X-Client-Cert`` and the like) is ignored: anyone could send one.
        """
        der = environ.get(CLIENT_CERT_ENVIRON)
        if der:
            return der
        sock = environ.get("gunicorn.socket")
        getpeercert = getattr(sock, "getpeercert", None)
        if getpeercert is not None:
            try:
                return getpeercert(binary_form=True) or None
            except (ValueError, OSError):
                return None
        return None

    def _client_ip(self, environ) -> str:
        peer = environ.get("REMOTE_ADDR", "")
        hops = self.service.settings.trusted_proxy_hops
        if hops <= 0:
            return peer
        forwarded = [part.strip() for part in environ.get("HTTP_X_FORWARDED_FOR", "").split(",")
                     if part.strip()]
        return forwarded[-hops] if len(forwarded) >= hops else peer


class _QuietHandler(WSGIRequestHandler):
    # StreamRequestHandler.setup applies this to the socket, so it bounds the
    # TLS handshake (deferred to the first read), the request line, headers
    # and body alike.
    timeout = CONNECTION_TIMEOUT_S

    def log_message(self, *args) -> None:       # request lines are fine, bodies never logged
        pass

    def get_environ(self):
        environ = super().get_environ()
        environ.pop(CLIENT_CERT_ENVIRON, None)
        getpeercert = getattr(self.connection, "getpeercert", None)
        if getpeercert is not None:
            der = getpeercert(binary_form=True)
            if der:
                environ[CLIENT_CERT_ENVIRON] = der
        return environ


class _ThreadingWSGIServer(socketserver.ThreadingMixIn, WSGIServer):
    daemon_threads = True
    allow_reuse_address = True
    max_connections = MAX_CONNECTIONS

    def server_activate(self) -> None:
        super().server_activate()
        self._slots = threading.BoundedSemaphore(self.max_connections)

    def process_request(self, request, client_address) -> None:
        # Past the cap a connection is closed at once instead of getting a
        # thread; it costs the client a retry, not the server its memory.
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


def server_tls_context(tls_cert: str, tls_key: str = "",
                       device_ca: str = "") -> ssl.SSLContext:
    """TLS 1.3 only; asks for (but does not demand) a device client certificate.

    Client certificates stay optional at the handshake because the packer and
    first-time ``issue`` calls have none; ``client_cert_mode`` decides per
    endpoint. A certificate that *is* presented must chain to the device CA,
    or the handshake fails.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(tls_cert, tls_key or None)
    if device_ca:
        context.verify_mode = ssl.CERT_OPTIONAL
        context.load_verify_locations(cafile=device_ca)
    return context


def serve(app: ShardApp, host: str, port: int, *, tls_cert: str = "", tls_key: str = "",
          device_ca: str = ""):
    """Return a started-but-not-serving threaded server (call ``serve_forever``)."""
    server = make_server(host, port, app, server_class=_ThreadingWSGIServer,
                         handler_class=_QuietHandler)
    if tls_cert:
        context = server_tls_context(tls_cert, tls_key, device_ca)
        # Handshake in the per-connection thread, so a slow client cannot stall accept().
        server.socket = context.wrap_socket(server.socket, server_side=True,
                                            do_handshake_on_connect=False)
    return server
