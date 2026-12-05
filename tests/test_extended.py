import base64
import html
import json
import os
import re
import sys
import http.client
import hashlib
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ["DATA_DIR"] = "/tmp/abyss-panel-extended-test-import"
os.environ["COOKIE_SECURE"] = "0"
os.environ["ABYSS_TEST_MODE"] = "1"

from fastapi.testclient import TestClient
import pytest
import app.main as panel
import app.extended as extended


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(panel, "DATA_DIR", tmp_path)
    monkeypatch.setattr(panel, "DB_PATH", tmp_path / "panel.sqlite3")
    monkeypatch.setattr(panel, "XRAY_CONFIG", tmp_path / "xray.json")
    monkeypatch.setattr(panel, "xray_proc", None)

    async def fake_start_xray():
        panel.XRAY_CONFIG.write_text('{"test": true}', encoding="utf-8")

    monkeypatch.setattr(panel, "start_xray", fake_start_xray)
    with TestClient(panel.app) as c:
        yield c


def admin_login(client):
    page = client.get("/login")
    token = re.search(r'name="csrf_token" value="([^"]+)"', page.text).group(1)
    response = client.post("/login", data={
        "username": "admin", "password": "admin", "csrf_token": html.unescape(token)
    }, follow_redirects=False)
    assert response.status_code == 303
    return client.get("/api/overview").json()["csrf"]


def test_api_key_scopes_and_bot_client_lifecycle(client):
    csrf = admin_login(client)
    created = client.post("/api/admin/api-keys", json={
        "name": "test bot",
        "scopes": ["clients:read", "clients:write", "subscriptions:read", "metrics:read"],
    }, headers={"X-CSRF-Token": csrf})
    assert created.status_code == 200, created.text
    token = created.json()["token"]
    assert token.startswith("aby_")
    assert token not in str(client.get("/api/admin/api-keys").json())

    auth = {"Authorization": "Bearer " + token}
    assert client.get("/api/v1/health", headers=auth).json()["ok"] is True
    denied = client.get("/api/v1/clients")
    assert denied.status_code == 401

    made = client.post("/api/v1/clients", json={
        "name": "API client", "duration_days": 14, "quota_gb": 3,
    }, headers=auth)
    assert made.status_code == 200, made.text
    item = made.json()
    assert item["subscription_url"].endswith("/sub/" + item["subscription_url"].rsplit("/", 1)[1])
    assert item["subscription_page_url"] == item["subscription_url"]
    cid = item["id"]

    listing = client.get("/api/v1/clients", headers=auth)
    assert listing.status_code == 200
    assert any(x["id"] == cid for x in listing.json()["clients"])
    sub = client.get(f"/api/v1/clients/{cid}/subscription", headers=auth)
    assert sub.status_code == 200
    assert sub.json()["subscription_url"] == item["subscription_url"]

    # Renewal and quota changes are available to the sales bot without replacing the client UUID.
    renewed = client.patch(f"/api/v1/clients/{cid}",
        json={"duration_days": 30, "quota_gb": 7}, headers=auth)
    assert renewed.status_code == 200, renewed.text
    current = next(x for x in client.get("/api/v1/clients", headers=auth).json()["clients"] if x["id"] == cid)
    assert current["quota_bytes"] == 7 * 1024**3
    with panel.db() as c:
        c.execute("UPDATE clients SET used_bytes=12345 WHERE id=?", (cid,))
    reset = client.post(f"/api/v1/clients/{cid}/reset-usage", headers=auth)
    assert reset.status_code == 200, reset.text
    assert next(x for x in client.get("/api/v1/clients", headers=auth).json()["clients"] if x["id"] == cid)["used_bytes"] == 0
    metrics = client.get("/api/v1/system/metrics", headers=auth)
    assert metrics.status_code == 200 and "traffic_bytes_per_second" in metrics.json()["current"]

    paused = client.patch(f"/api/v1/clients/{cid}", json={"enabled": False}, headers=auth)
    assert paused.status_code == 200
    deleted = client.delete(f"/api/v1/clients/{cid}", headers=auth)
    assert deleted.status_code == 200

    key_id = created.json()["id"]
    revoked = client.delete(f"/api/admin/api-keys/{key_id}", headers={"X-CSRF-Token": csrf})
    assert revoked.status_code == 200
    assert client.get("/api/v1/clients", headers=auth).status_code == 401


def test_api_key_requires_scopes_and_rejects_invalid_payloads(client):
    csrf = admin_login(client)
    no_csrf = client.post("/api/admin/api-keys", json={"name": "no csrf", "scopes": ["clients:read"]})
    assert no_csrf.status_code == 403
    made = client.post("/api/admin/api-keys", json={
        "name": "read only", "scopes": ["clients:read"]
    }, headers={"X-CSRF-Token": csrf})
    assert made.status_code == 200
    auth = {"Authorization": "Bearer " + made.json()["token"]}
    assert client.get("/api/v1/clients", headers=auth).status_code == 200
    assert client.get("/api/v1/system/metrics", headers=auth).status_code == 403
    assert client.post("/api/v1/clients", json={"name": "blocked"}, headers=auth).status_code == 403
    invalid = client.post("/api/admin/api-keys", json={
        "name": "bad", "scopes": ["root:all"]
    }, headers={"X-CSRF-Token": csrf})
    assert invalid.status_code == 422


def test_system_metrics_is_admin_only_and_has_safe_shape(client):
    assert client.get("/api/system/metrics").status_code == 401
    admin_login(client)
    response = client.get("/api/system/metrics")
    assert response.status_code == 200, response.text
    data = response.json()
    assert "current" in data and "history" in data
    assert data["current"]["metrics_scope"] == "container"
    assert isinstance(data["current"]["clients_total"], int)
    assert "cpu_percent" in data["current"]
    assert "traffic_bytes_per_second" in data["current"]


def test_backup_download_and_restore_rejects_bad_files(client):
    csrf = admin_login(client)
    created = client.post("/api/clients", json={"name": "before backup"},
                          headers={"X-CSRF-Token": csrf})
    assert created.status_code == 200
    backup = client.get("/api/backup")
    assert backup.status_code == 200
    assert "application/zip" in backup.headers["content-type"]
    assert "void-backup.zip" in backup.headers["content-disposition"]

    deleted = client.delete(f"/api/clients/{created.json()['id']}",
                            headers={"X-CSRF-Token": csrf})
    assert deleted.status_code == 200
    assert client.get("/api/overview").json()["total"] == 0

    restored = client.post("/api/backup/restore",
        files={"backup": ("backup.zip", backup.content, "application/zip")},
        headers={"X-CSRF-Token": csrf})
    assert restored.status_code == 200, restored.text
    assert client.get("/api/overview").json()["total"] == 1

    invalid = client.post("/api/backup/restore",
        files={"backup": ("bad.zip", b"not a zip", "application/zip")},
        headers={"X-CSRF-Token": csrf})
    assert invalid.status_code == 400


def test_subscription_diagnostics_help_and_official_downloads(client):
    csrf = admin_login(client)
    created = client.post("/api/clients", json={"name": "diagnostic user"},
                          headers={"X-CSRF-Token": csrf})
    cid = created.json()["id"]
    info = client.get(f"/api/clients/{cid}/subscription").json()
    token = info["page_url"].rsplit("/", 1)[1]
    diag = client.get(f"/s/{token}/diagnostics")
    assert diag.status_code == 200, diag.text
    assert diag.json()["profile_count"] == 9
    help_page = client.get(f"/s/{token}/help")
    assert help_page.status_code == 200
    assert "v2rayNG" in help_page.text
    assert "https://github.com/2dust/v2rayNG/releases" in help_page.text
    assert "https://apps.apple.com/app/hiddify-proxy-vpn/id6596777532" in help_page.text
    assert "https://github.com/2dust/v2rayN/releases" in help_page.text
    page = client.get(info["page_url"].replace("https://testserver", "http://testserver"), headers={"Accept": "text/html,application/xhtml+xml", "User-Agent": "Mozilla/5.0 Chrome/130"})
    assert page.status_code == 200
    assert "بررسی اتصال" in page.text
    assert "دانلود برنامه‌های رسمی" in page.text
    assert "XHTTP" in page.text and "auto" in page.text and "packet-up" in page.text
    assert "xhttp-stream-up" not in page.text and "xhttp-stream-one" not in page.text
    assert "Trojan" in page.text and "VMess" in page.text and "Shadowsocks 2022" in page.text
    assert 'id="measureProfileLatency"' in page.text
    assert 'data-profile-choice="ws"' in page.text
    assert "تست پینگ کانفیگ‌ها" in page.text
    assert "زمان تقریبی پاسخ مسیر هر کانفیگ از سمت سرور" in page.text
    assert "data-latency-save" not in page.text
    assert "data-latency-input" not in page.text
    assert 'data-mark="ok"' not in page.text and 'data-mark="fail"' not in page.text


def test_profile_feedback_accepts_and_validates_measured_latency(client):
    csrf = admin_login(client)
    created = client.post("/api/clients", json={"name": "latency feedback user"},
                          headers={"X-CSRF-Token": csrf})
    assert created.status_code == 200, created.text
    info = client.get(f"/api/clients/{created.json()['id']}/subscription").json()
    token = info["page_url"].rsplit("/", 1)[1]

    saved = client.post(f"/sub/{token}/feedback", json={
        "carrier": "mci", "profile_key": "ws", "result": "ok", "latency_ms": 73,
    })
    assert saved.status_code == 200, saved.text
    with panel.db() as conn:
        row = conn.execute(
            "SELECT latency_ms,result FROM profile_feedback WHERE client_id=? AND carrier=? AND profile_key=?",
            (created.json()["id"], "mci", "ws"),
        ).fetchone()
    assert row["latency_ms"] == 73
    assert row["result"] == "ok"

    for invalid in (0, 60001, True, "73"):
        response = client.post(f"/sub/{token}/feedback", json={
            "carrier": "mci", "profile_key": "ws", "result": "ok", "latency_ms": invalid,
        })
        assert response.status_code == 422

    mismatch = client.post(f"/sub/{token}/feedback", json={
        "carrier": "mci", "profile_key": "ws", "result": "fail", "latency_ms": 73,
    })
    assert mismatch.status_code == 422


def test_dashboard_does_not_receive_duplicate_legacy_injection(client):
    admin_login(client)
    page = client.get("/")
    assert page.status_code == 200
    # The main app owns a single sidebar and a single dashboard monitoring surface.
    assert 'id="abyssMenuButton"' not in page.text
    assert 'id="abyssDrawer"' not in page.text
    assert 'id="metricsPanel"' not in page.text
    assert 'id="apiPanel"' not in page.text
    assert 'id="backupPanel"' not in page.text
    assert 'id="adminPanel"' not in page.text
    assert 'id="dashboardResourceGauges"' in page.text
    assert 'id="dashCpuGauge"' in page.text and 'id="dashRamGauge"' in page.text
    assert 'id="dashDiskGauge"' in page.text and 'id="dashSpeedGauge"' in page.text
    assert 'setInterval(mt,5000)' not in page.text
    assert 'data-nav="metrics"' not in page.text


def test_subscription_html_escapes_names_and_shows_friendly_disabled_state(client):
    csrf = admin_login(client)
    created = client.post("/api/clients", json={"name": '<img src=x onerror="alert(1)">'}, headers={"X-CSRF-Token": csrf})
    assert created.status_code == 200
    cid = created.json()["id"]
    info = client.get(f"/api/clients/{cid}/subscription").json()
    page = client.get(info["page_url"].replace("https://testserver", "http://testserver"), headers={"Accept": "text/html,application/xhtml+xml", "User-Agent": "Mozilla/5.0 Chrome/130"})
    assert page.status_code == 200
    assert "&lt;img" in page.text
    assert '<img src=x onerror="alert(1)">' not in page.text

    paused = client.patch(f"/api/clients/{cid}", json={"enabled": False}, headers={"X-CSRF-Token": csrf})
    assert paused.status_code == 200
    unavailable = client.get(info["page_url"].replace("https://testserver", "http://testserver"))
    assert unavailable.status_code == 404
    assert "اشتراک در دسترس نیست" in unavailable.text


def _login_as(client, username, password):
    page = client.get("/login")
    token = re.search(r'name="csrf_token" value="([^"]+)"', page.text).group(1)
    response = client.post("/login", data={
        "username": username, "password": password, "csrf_token": html.unescape(token)
    }, follow_redirects=False)
    assert response.status_code == 303
    return client.get("/api/overview").json()["csrf"]


def test_multi_admin_roles_and_owner_only_controls(client):
    owner_csrf = admin_login(client)
    made = client.post("/api/admin/users", json={
        "username": "readonly", "password": "StrongPass123456", "role": "admin"
    }, headers={"X-CSRF-Token": owner_csrf})
    assert made.status_code == 200, made.text
    user_id = made.json()["id"]
    assert client.get("/api/admin/users").status_code == 200

    client.get("/logout")
    admin_csrf = _login_as(client, "readonly", "StrongPass123456")
    assert client.get("/api/overview").json()["user"]["role"] == "admin"
    assert client.get("/api/admin/users").status_code == 403
    assert client.get("/api/admin/api-keys").status_code == 403
    made_client = client.post("/api/clients", json={"name": "managed by admin"},
                              headers={"X-CSRF-Token": admin_csrf})
    assert made_client.status_code == 200, made_client.text

    client.get("/logout")
    owner_csrf = _login_as(client, "admin", "admin")
    changed = client.patch(f"/api/admin/users/{user_id}", json={"role": "viewer"},
                           headers={"X-CSRF-Token": owner_csrf})
    assert changed.status_code == 200, changed.text

    client.get("/logout")
    viewer_csrf = _login_as(client, "readonly", "StrongPass123456")
    assert client.get("/api/overview").json()["user"]["role"] == "viewer"
    assert client.get("/api/admin/users").status_code == 403
    assert client.get("/api/admin/api-keys").status_code == 403
    cid = client.get("/api/overview").json()["clients"][0]["id"]
    denied = client.patch(f"/api/clients/{cid}", json={"enabled": False},
                          headers={"X-CSRF-Token": viewer_csrf})
    assert denied.status_code == 403


def test_profile_route_diagnostics_is_not_misrepresented_as_vpn_ping(client, monkeypatch):
    csrf = admin_login(client)

    class FakeResponse:
        status = 404
        def read(self, size=-1): return b""

    class FakeConnection:
        def __init__(self, *args, **kwargs): pass
        def request(self, *args, **kwargs): pass
        def getresponse(self): return FakeResponse()
        def close(self): pass

    class FakeSocket:
        def __enter__(self): return self
        def __exit__(self, exc_type, exc, tb): return False

    monkeypatch.setattr(panel.socket, "create_connection", lambda *args, **kwargs: FakeSocket())
    monkeypatch.setattr(http.client, "HTTPConnection", FakeConnection)
    response = client.get("/api/system/profiles/check")
    assert response.status_code == 200, response.text
    data = response.json()
    assert len(data["checks"]) == 13
    assert all(item["route_ok"] for item in data["checks"] if item["enabled"] and item["network"] == "xhttp")
    assert all(not item["route_ok"] for item in data["checks"] if item["enabled"] and item["network"] in {"ws", "httpupgrade"})
    assert all(item["status"] == "disabled" for item in data["checks"] if not item["enabled"])
    assert "پینگ دستگاه یا سرعت کامل تونل نیست" in data["note"]

    made = client.post("/api/clients", json={"name": "route diagnostic"},
                       headers={"X-CSRF-Token": csrf})
    token = client.get(f"/api/clients/{made.json()['id']}/subscription").json()["page_url"].rsplit("/", 1)[1]
    customer_diag = client.get(f"/s/{token}/diagnostics")
    assert customer_diag.status_code == 200, customer_diag.text
    assert len(customer_diag.json()["route_checks"]) == 9
    assert all(item["http_status"] != 502 for item in customer_diag.json()["route_checks"])
    assert "not device-side ping" in customer_diag.json()["note"]


def test_interactive_api_docs_require_an_admin_session(client):
    assert client.get("/api-docs").status_code == 401
    assert client.get("/api-docs/openapi.json").status_code == 401
    admin_login(client)
    page = client.get("/api-docs")
    assert page.status_code == 200
    assert "/api-docs/openapi.json" in page.text
    schema = client.get("/api-docs/openapi.json")
    assert schema.status_code == 200
    paths = schema.json()["paths"]
    assert "/api/v1/clients" in paths
    assert "/api/v1/clients/{client_id}/reset-usage" in paths
    assert "/api/v1/system/metrics" in paths


def test_api_tokens_can_expire_and_are_revoked_on_use(client):
    csrf = admin_login(client)
    invalid = client.post("/api/admin/api-keys", json={
        "name": "bad expiry", "scopes": ["clients:read"], "expires_in_days": 0
    }, headers={"X-CSRF-Token": csrf})
    assert invalid.status_code == 422
    made = client.post("/api/admin/api-keys", json={
        "name": "temporary bot", "scopes": ["clients:read"], "expires_in_days": 1
    }, headers={"X-CSRF-Token": csrf})
    assert made.status_code == 200, made.text
    token = made.json()["token"]
    key_id = made.json()["id"]
    assert made.json()["expires_at"]
    with panel.db() as c:
        c.execute("UPDATE api_keys SET expires_at=? WHERE id=?", ("2000-01-01T00:00:00+00:00", key_id))
    expired = client.get("/api/v1/clients", headers={"Authorization": "Bearer " + token})
    assert expired.status_code == 401
    key = next(x for x in client.get("/api/admin/api-keys").json()["keys"] if x["id"] == key_id)
    assert key["enabled"] is False


def test_all_protocol_profiles_generate_distinct_valid_uri_schemes(client):
    csrf = admin_login(client)
    made = client.post("/api/clients", json={"name": "protocol matrix"}, headers={"X-CSRF-Token": csrf})
    assert made.status_code == 200, made.text
    cid = made.json()["id"]
    info = client.get(f"/api/clients/{cid}/subscription").json()
    token = info["page_url"].rsplit("/", 1)[1]
    links = client.get(f"/sub/{token}").text
    decoded = base64.b64decode(links).decode().splitlines()
    assert len(decoded) == 9, decoded
    assert sum(x.startswith("vless://") for x in decoded) == 6
    assert sum(x.startswith("trojan://") for x in decoded) == 1
    assert sum(x.startswith("vmess://") for x in decoded) == 1
    assert sum(x.startswith("ss://") for x in decoded) == 1
    names = []
    for item in decoded:
        if item.startswith("vmess://"):
            names.append(json.loads(base64.b64decode(item[len("vmess://"):]))["ps"])
        else:
            names.append(unquote(urlsplit(item).fragment))
    assert names[0] == "AbyssTunnel 🌐 | 0.00 GB / نامحدود ✅ | بدون انقضا"
    assert names[1:] == ["AbyssTunnel 🌐"] * (len(decoded) - 1)
    config = panel.make_xray_config()
    inbound = [x for x in config["inbounds"] if x.get("tag", "").startswith("in-")]
    assert len(inbound) == 9
    # The Shadowsocks inbound is counted separately from URI generation and smoke coverage.
    assert {x["protocol"] for x in inbound} == {"vless", "trojan", "vmess", "shadowsocks"}
    assert any(x["protocol"] == "shadowsocks" for x in config["inbounds"])
    assert len({x["port"] for x in inbound}) == 9
    for item in inbound:
        assert item["streamSettings"]["network"] in {"ws", "httpupgrade", "xhttp"}

    # Validate the exported subscription itself against the actual Xray config.
    # These checks catch a valid-looking URI that points to the wrong listener,
    # uses the wrong transport/path, or carries a mismatched client credential.
    client_uuid = next(row["client_uuid"] for row in panel.get_clients(True) if row["id"] == cid)
    profiles_by_key = {profile["key"]: profile for profile in panel.PROFILES}
    expected_host = urlsplit(info["url"]).hostname
    inbounds_by_tag = {item["tag"]: item for item in config["inbounds"]}
    uri_keys = set()
    for link in decoded:
        if link.startswith("vmess://"):
            vmess = json.loads(base64.b64decode(link[len("vmess://"):]))
            key = "vmess_ws"
            scheme = "vmess"
            host = vmess["add"]
            path = vmess["path"]
            network = vmess["net"]
            mode = None
            assert vmess["id"] == client_uuid
            assert vmess["port"] == "443"
            assert vmess["tls"] == "tls"
            assert vmess["host"] == expected_host
            assert vmess["sni"] == expected_host
        elif link.startswith("ss://"):
            parsed = urlsplit(link)
            plugin = parse_qs(parsed.query).get("plugin", [None])[0]
            assert plugin, link
            plugin_parts = plugin.split(";")
            plugin_settings = {}
            for part in plugin_parts[1:]:
                field, separator, value = part.partition("=")
                if separator:
                    plugin_settings[field] = value
            key = "ss_ws"
            scheme = "shadowsocks"
            host = parsed.hostname
            path = plugin_settings.get("path")
            network = "ws"
            mode = None
            expected_user_password = base64.b64encode(
                hashlib.sha256(client_uuid.encode()).digest()[:16]
            ).decode()
            expected_combined_password = panel.get_ss2022_server_password() + ":" + expected_user_password
            assert parsed.port == 443
            assert parsed.username == "2022-blake3-aes-128-gcm"
            assert unquote(parsed.password or "") == expected_combined_password
            assert plugin_parts[0] == "v2ray-plugin"
            assert "tls" in plugin_parts
            assert plugin_settings.get("host") == expected_host
        else:
            parsed = urlsplit(link)
            query = parse_qs(parsed.query)
            path = query["path"][0]
            network = query["type"][0]
            mode = query.get("mode", [None])[0]
            key = next(profile["key"] for profile in panel.PROFILES if profile["path"] == path)
            scheme = parsed.scheme
            host = parsed.hostname
            assert parsed.port == 443
            assert parsed.username == client_uuid
            assert query["security"] == ["tls"]
            assert query["sni"] == [expected_host]
            assert query["host"] == [expected_host]
            if scheme == "vless":
                assert query["encryption"] == ["none"]
        profile = profiles_by_key[key]
        assert host == expected_host
        assert path == profile["path"]
        assert network == profile["network"]
        assert mode == profile["mode"]
        assert scheme == profile.get("protocol", "vless")
        inbound_config = inbounds_by_tag["in-" + key]
        assert inbound_config["protocol"] == scheme
        assert inbound_config["port"] == profile["port"]
        stream = inbound_config["streamSettings"]
        assert stream["network"] == network
        settings_key = {
            "ws": "wsSettings",
            "httpupgrade": "httpupgradeSettings",
            "xhttp": "xhttpSettings",
        }[network]
        assert stream[settings_key]["path"] == path
        if mode:
            assert stream[settings_key]["mode"] == mode
        uri_keys.add(key)
    assert uri_keys == {
        "ws", "httpupgrade", "xhttp_auto", "xhttp_packet_up",
        "trojan_ws", "vmess_ws", "ws_alt", "httpupgrade_alt", "ss_ws",
    }

def test_diagnostics_never_use_untrusted_request_host_for_outbound_probes(client, monkeypatch):
    csrf = admin_login(client)
    monkeypatch.setattr(panel, "BASE_URL", "https://panel.example")
    monkeypatch.setattr(panel, "PUBLIC_DOMAIN", "railway-panel.example")

    probed_origins = []

    def fake_probe(profile, base_url=None, sample_count=3):
        probed_origins.append(base_url)
        return {
            "key": profile["key"],
            "label": profile["label"],
            "enabled": profile.get("enabled", True),
            "route_ok": True,
            "latency_ms": 10.0,
            "route_latency_ms": 10.0,
            "measurement_type": "server_public_endpoint_round_trip" if base_url else "server_local_route_response",
            "sample_count": sample_count,
            "successful_samples": sample_count,
            "sample_loss_percent": 0.0,
            "tunnel_tested": False,
        }

    monkeypatch.setattr(extended, "_probe_profile", fake_probe)

    system = client.get(
        "/api/system/profiles/check",
        headers={"Host": "169.254.169.254:80", "X-Forwarded-Proto": "http"},
    )
    assert system.status_code == 200, system.text
    assert probed_origins
    assert set(probed_origins) == {"https://panel.example"}

    made = client.post(
        "/api/clients",
        json={"name": "host-header diagnostic"},
        headers={"X-CSRF-Token": csrf},
    )
    assert made.status_code == 200, made.text
    info = client.get(f"/api/clients/{made.json()['id']}/subscription").json()
    token = info["page_url"].rsplit("/", 1)[1]

    probed_origins.clear()
    customer = client.get(
        f"/s/{token}/diagnostics",
        headers={"Host": "10.0.0.25:2375", "X-Forwarded-Proto": "http"},
    )
    assert customer.status_code == 200, customer.text
    assert probed_origins
    assert set(probed_origins) == {"https://panel.example"}


def test_diagnostics_fall_back_to_configured_railway_domain_or_local_route(monkeypatch):
    monkeypatch.setattr(panel, "BASE_URL", "")
    monkeypatch.setattr(panel, "PUBLIC_DOMAIN", "void-production.up.railway.app")
    assert extended._diagnostic_base_url(type("P", (), {"_globals": {
        "BASE_URL": panel.BASE_URL,
        "PUBLIC_DOMAIN": panel.PUBLIC_DOMAIN,
    }})()) == "https://void-production.up.railway.app"

    monkeypatch.setattr(panel, "PUBLIC_DOMAIN", "")
    assert extended._diagnostic_base_url(type("P", (), {"_globals": {
        "BASE_URL": panel.BASE_URL,
        "PUBLIC_DOMAIN": panel.PUBLIC_DOMAIN,
    }})()) is None
