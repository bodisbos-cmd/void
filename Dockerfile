FROM ghcr.io/xtls/xray-core:26.10.31 AS xray

# Docker Official Images are mirrored here by Docker's verified ECR account.
# This avoids depending on Docker Hub for the Python base image pull.
FROM public.ecr.aws/docker/library/python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    XRAY_BIN=/usr/local/bin/xray \
    COOKIE_SECURE=1

# Install system packages and remove package indexes from the image layer.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl nginx gosu \
 && rm -f /etc/nginx/sites-enabled/default \
 && rm -rf /var/lib/apt/lists/*

# Copy the official Xray binary from the upstream, version-pinned image.
COPY --from=xray /usr/local/bin/xray /usr/local/bin/xray
RUN /usr/local/bin/xray version

WORKDIR /app
COPY requirements.txt ./requirements.txt
# Runtime bytecode and pip's download cache are not needed in the final image.
RUN pip install --no-cache-dir --no-compile -r requirements.txt
COPY app ./app
COPY nginx/nginx.conf /etc/nginx/nginx.conf
COPY nginx/default.conf /etc/nginx/conf.d/default.conf
COPY nginx/site.html /etc/nginx/html/site.html
COPY scripts/start.sh /usr/local/bin/abyss-start
RUN chmod 0755 /usr/local/bin/abyss-start \
 && useradd --system --uid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin abyss \
 && mkdir -p /data /tmp/nginx-client-body /tmp/nginx-proxy /tmp/nginx-fastcgi /tmp/nginx-uwsgi /tmp/nginx-scgi \
 && chown -R abyss:abyss /data /tmp/nginx-client-body /tmp/nginx-proxy /tmp/nginx-fastcgi /tmp/nginx-uwsgi /tmp/nginx-scgi

# Start as root only so the mounted Railway volume can be fixed at runtime.
# The web application itself is launched as the unprivileged abyss user.
EXPOSE 8080
HEALTHCHECK --interval=60s --timeout=10s --start-period=90s --retries=3 CMD curl -fsS http://127.0.0.1:8080/health || exit 1
CMD ["/usr/local/bin/abyss-start"]
