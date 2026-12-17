# Lethe shard server. Build from the repository root:
#   docker build -f shard_server/Dockerfile -t lethe-shard-server .
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    LETHE_SHARD_DATA=/data

RUN groupadd --system --gid 10001 shard \
 && useradd --system --uid 10001 --gid shard --home-dir /nonexistent --shell /usr/sbin/nologin shard

WORKDIR /app
COPY shard_server/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt
# Optional KMS/HSM backend SDK (README "Keys in a KMS or HSM"), e.g.
#   --build-arg KMS_PACKAGES="boto3>=1.41,<2"
#   --build-arg KMS_PACKAGES="google-cloud-kms>=3,<4"
#   --build-arg KMS_PACKAGES="python-pkcs11>=0.9,<1"   (plus the vendor's PKCS#11 library)
ARG KMS_PACKAGES=""
RUN if [ -n "$KMS_PACKAGES" ]; then pip install --no-cache-dir "$KMS_PACKAGES"; fi
COPY shard_server /app/shard_server
# Launch-bound releases use the KR2 reference (pure Python + cryptography).
COPY packer/__init__.py packer/key_release_protocol.py packer/key_release_crypto.py /app/packer/

RUN mkdir -p /data && chown shard:shard /data
VOLUME ["/data"]
USER shard
EXPOSE 8443

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import json,ssl,urllib.request,os; \
from shard_server import config; s=config.load(os.environ['LETHE_SHARD_DATA']); \
c=ssl._create_unverified_context(); \
u=('https' if s.tls_cert else 'http')+'://127.0.0.1:%d/api/shard/v3/health'%s.port; \
r=urllib.request.urlopen(u,context=c if s.tls_cert else None,timeout=4); \
raise SystemExit(0 if json.load(r)['status']!='unhealthy' else 1)"

# Administration: docker compose exec shard-server python -m shard_server <command>
CMD ["gunicorn", "--config", "/app/shard_server/gunicorn.conf.py", "shard_server.wsgi:app"]
