"""gunicorn settings derived from the deployment's shard-server.toml."""
import os
import ssl

from shard_server import config

_settings = config.load(os.environ.get("LETHE_SHARD_DATA", "/data"))

bind = f"{_settings.host}:{_settings.port}"
if _settings.tls_cert:
    certfile = _settings.tls_cert
    keyfile = _settings.tls_key or None
    if _settings.client_cert_mode != "off":
        # Request (not demand) a device certificate; the app enforces per endpoint.
        cert_reqs = ssl.CERT_OPTIONAL
        ca_certs = _settings.device_ca_path
elif _settings.client_cert_mode != "off":
    raise RuntimeError("client_cert_mode needs tls_cert: mutual TLS only works when the "
                       "shard server terminates TLS itself")


def ssl_context(conf, default_ssl_context_factory):
    """gunicorn server hook: same TLS policy as the built-in server (TLS 1.3 only)."""
    context = default_ssl_context_factory()
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    return context


worker_class = "gthread"
workers = int(os.environ.get("LETHE_SHARD_WORKERS", "2"))
threads = int(os.environ.get("LETHE_SHARD_THREADS", "8"))
timeout = 30
graceful_timeout = 20
limit_request_line = 1024
limit_request_fields = 50
# Access log lines carry method, path and status only; request bodies (shards,
# tokens) are never logged.
accesslog = "-"
errorlog = "-"
access_log_format = '%(t)s "%(r)s" %(s)s %(b)s %(L)ss'
