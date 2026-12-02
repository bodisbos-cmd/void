FROM ghcr.io/xtls/xray-core:26.10.31 AS xray

# Pin the official Astral GHCR runtime image to avoid the Public ECR
# data-limit 429s observed while building on CI and to keep Python at 3.12.
FROM ghcr.io/astral-sh/uv:0.13.10-python3.12-trixie-slim@sha256:a3fdff607889036fef414975e3701d14a2b6734ffec10cbdd5ce60d2b6c8853a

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
# Install the locked runtime requirements into the image's system Python.
RUN uv --version \
 && python --version \
 && uv pip install --system --no-cache -r requirements.txt
COPY app ./app
COPY scripts/genpaths.py /app/scripts/genpaths.py
COPY scripts/render_nginx_config.py /app/scripts/render_nginx_config.py
COPY nginx/nginx.conf /etc/nginx/nginx.conf
COPY nginx/default.conf /etc/nginx/conf.d/default.conf.template
COPY nginx/ws.inc /etc/nginx/ws.inc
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
