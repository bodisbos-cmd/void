import json
import os
import re
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_nginx_connection_capacity_is_bounded_and_above_default():
    config = (ROOT / "nginx" / "nginx.conf").read_text(encoding="utf-8")
    assert "worker_processes 1;" in config
    assert "worker_connections 2048;" in config
    assert "multi_accept on;" in config
    assert "keepalive_timeout 60s;" in config
    assert "keepalive_requests 10000;" in config
    assert "access_log off;" in config
    assert "map $http_upgrade $connection_upgrade" in config
    assert "upstream panel_app" in config
    # Each request-based XHTTP inbound gets its own bounded upstream keepalive pool.
    for upstream in (
        "xray_xhttp_auto",
        "xray_xhttp_packet",
        "xray_xhttp_stream_up",
        "xray_xhttp_stream_one",
        "xray_xhttp_stream_up_alt",
        "xray_xhttp_stream_one_alt",
    ):
        assert f"upstream {upstream} {{" in config
        assert "keepalive 16;" in config


def _generate_inbounds(tmp_path):
    env = os.environ.copy()
    env["DATA_DIR"] = str(tmp_path)
    subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "genpaths.py")],
        check=True,
        env=env,
        cwd=ROOT,
    )
    include = tmp_path / "inbounds.inc"
    return include.read_text(encoding="utf-8")


def _parse_inbound_routes(text):
    routes = {}
    current_path = None
    for line in text.splitlines():
        location = re.match(r"\s*location\s+(?:=|\^~)\s+(\S+)\s+\{", line)
        if location:
            current_path = location.group(1)
            continue
        proxy = re.search(r"\bproxy_pass\s+http://127\.0\.0\.1:(\d+);", line)
        if current_path and proxy:
            routes[int(proxy.group(1))] = current_path
            current_path = None
        elif line.strip() == "}":
            current_path = None
    return routes


def test_nginx_xhttp_routes_use_matching_generated_ports(tmp_path):
    generated = _generate_inbounds(tmp_path)
    routes = _parse_inbound_routes(generated)
    expected_prefixes = {
        10003: "/stream/",
        10004: "/packet/",
        10005: "/stream-up/",
        10006: "/stream-one/",
        10012: "/stream-up-alt/",
        10013: "/stream-one-alt/",
    }
    for port, prefix in expected_prefixes.items():
        assert port in routes
        assert routes[port].startswith(prefix)
        assert f"proxy_pass http://127.0.0.1:{port};" in generated
    config = (ROOT / "nginx" / "default.conf").read_text(encoding="utf-8")
    ws_include = (ROOT / "nginx" / "ws.inc").read_text(encoding="utf-8")
    assert 'include "__VOID_INBOUNDS_INCLUDE__";' in config
    assert 'proxy_set_header Connection "upgrade";' in ws_include
    assert "proxy_buffering off;" in ws_include
    assert "proxy_request_buffering off;" in ws_include
    assert "proxy_request_buffering off;" in generated
    assert 'proxy_set_header Connection "";' in generated
    assert "proxy_pass http://panel_app;" in config


def test_railway_restarts_failed_or_stopped_service_and_waits_for_health():
    config = json.loads((ROOT / "railway.json").read_text(encoding="utf-8"))
    assert config["deploy"]["healthcheckPath"] == "/health"
    assert config["deploy"]["healthcheckTimeout"] == 120
    assert config["deploy"]["restartPolicyType"] == "ON_FAILURE"
    assert config["deploy"]["restartPolicyMaxRetries"] == 5


def test_docker_build_avoids_external_frontend_and_railway_invalid_cache_mount_ids():
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    # Do not pull docker/dockerfile:1 as an extra image before resolving the
    # two actual runtime image dependencies. BuildKit bundles a Dockerfile
    # frontend, so this project does not need an external syntax image.
    assert not dockerfile.startswith("# syntax=")
    assert "FROM ghcr.io/astral-sh/uv:0.13.10-python3.12-trixie-slim@sha256:a3fdff607889036fef414975e3701d14a2b6734ffec10cbdd5ce60d2b6c8853a" in dockerfile
    assert "uv pip install --system --no-cache -r requirements.txt" in dockerfile
    assert "public.ecr.aws/docker/library/python" not in dockerfile
    assert "apt-get update" in dockerfile
    assert "apt-get install -y --no-install-recommends" in dockerfile
    assert "rm -rf /var/lib/apt/lists/*" in dockerfile
    assert "--mount=type=cache" not in dockerfile
    assert "DATA_DIR=/data" not in dockerfile
    assert "HEALTHCHECK --interval=60s --timeout=10s --start-period=90s --retries=3 CMD curl -fsS http://127.0.0.1:8080/health || exit 1" in dockerfile
    assert "COPY nginx/site.html /etc/nginx/html/site.html" in dockerfile
    assert "COPY nginx/ws.inc /etc/nginx/ws.inc" in dockerfile
    assert "COPY scripts/genpaths.py /app/scripts/genpaths.py" in dockerfile
    assert (ROOT / "nginx" / "site.html").is_file()
    assert (ROOT / "nginx" / "ws.inc").is_file()
    assert (ROOT / "scripts" / "genpaths.py").is_file()


def test_railway_volume_mount_path_is_detected_without_manual_data_dir_variable():
    source = (ROOT / "app" / "main.py").read_text(encoding="utf-8")
    start = (ROOT / "scripts" / "start.sh").read_text(encoding="utf-8")
    assert 'os.getenv("RAILWAY_VOLUME_MOUNT_PATH") or "/data"' in source
    assert 'DATA_DIR="${DATA_DIR:-${RAILWAY_VOLUME_MOUNT_PATH:-/data}}"' in start
    assert 'touch "$DATA_DIR/.abyss-write-test"' in start


def test_profile_paths_are_random_unique_and_persisted(tmp_path):
    first = _generate_inbounds(tmp_path)
    routes = _parse_inbound_routes(first)
    expected_ports = {
        10001, 10002, 10003, 10004, 10005, 10006, 10007,
        10008, 10009, 10010, 10011, 10012, 10013,
    }
    assert set(routes) == expected_ports
    assert len(set(routes.values())) == 13
    assert all(re.fullmatch(r"/[a-z0-9-]+/[0-9a-f]{24}", path) for path in routes.values())

    # The same persistent SQLite settings must produce identical paths after restart.
    second = _generate_inbounds(tmp_path)
    assert second == first


def test_nginx_include_is_rendered_from_railway_volume_mount_path(tmp_path):
    mount = tmp_path / "persistent-volume"
    mount.mkdir()
    output = tmp_path / "rendered" / "default.conf"
    env = os.environ.copy()
    env.pop("DATA_DIR", None)
    env["RAILWAY_VOLUME_MOUNT_PATH"] = str(mount)
    env["NGINX_CONFIG_TEMPLATE"] = str(ROOT / "nginx" / "default.conf")
    env["NGINX_CONFIG_OUTPUT"] = str(output)
    subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "render_nginx_config.py")],
        check=True,
        env=env,
        cwd=ROOT,
    )
    rendered = output.read_text(encoding="utf-8")
    expected = 'include "' + str(mount / "inbounds.inc") + '";'
    assert expected in rendered
    assert "__VOID_INBOUNDS_INCLUDE__" not in rendered
