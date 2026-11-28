import json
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


def test_nginx_xhttp_routes_use_matching_upstreams():
    config = (ROOT / "nginx" / "default.conf").read_text(encoding="utf-8")
    for route, upstream in (
        ("/assets/stream-up-alt", "xray_xhttp_stream_up_alt"),
        ("/assets/stream-one-alt", "xray_xhttp_stream_one_alt"),
        ("/assets/stream-up", "xray_xhttp_stream_up"),
        ("/assets/stream-one", "xray_xhttp_stream_one"),
        ("/assets/packet", "xray_xhttp_packet"),
        ("/assets/stream", "xray_xhttp_auto"),
    ):
        assert f"location ^~ {route}" in config
        assert f"proxy_pass http://{upstream};" in config
    assert config.count("proxy_request_buffering off;") >= 6
    assert config.count("proxy_set_header Connection $connection_upgrade;") == 7
    assert "proxy_pass http://panel_app;" in config
    assert config.count('proxy_set_header Connection "";') >= 6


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
    assert (ROOT / "nginx" / "site.html").is_file()


def test_railway_volume_mount_path_is_detected_without_manual_data_dir_variable():
    source = (ROOT / "app" / "main.py").read_text(encoding="utf-8")
    start = (ROOT / "scripts" / "start.sh").read_text(encoding="utf-8")
    assert 'os.getenv("RAILWAY_VOLUME_MOUNT_PATH") or "/data"' in source
    assert 'DATA_DIR="${DATA_DIR:-${RAILWAY_VOLUME_MOUNT_PATH:-/data}}"' in start
    assert 'touch "$DATA_DIR/.abyss-write-test"' in start


def test_profile_paths_match_exact_nginx_asset_locations():
    import re

    source = (ROOT / "app" / "main.py").read_text(encoding="utf-8")
    nginx = (ROOT / "nginx" / "default.conf").read_text(encoding="utf-8")
    profile_paths = re.findall(r'"path":"(/assets/[^"]+)"', source.split("DATA_DIR=", 1)[0])
    nginx_paths = [line.strip().split()[2] for line in nginx.splitlines() if line.strip().startswith("location ") and "/assets/" in line]
    assert len(profile_paths) == 13
    assert len(set(profile_paths)) == 13
    assert set(profile_paths) == set(nginx_paths)
