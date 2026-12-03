import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.location import _flag, lookup_server_location


def test_country_flag_converts_two_letter_iso_code():
    assert _flag("NL") == "🇳🇱"
    assert _flag("us") == "🇺🇸"
    assert _flag("NLD") == "🌐"
    assert _flag("") == "🌐"


def test_server_location_override_does_not_require_geoip(tmp_path, monkeypatch):
    monkeypatch.setenv("ABYSS_LOCATION_FLAG", "🇩🇪")
    monkeypatch.setenv("ABYSS_LOCATION_COUNTRY", "Germany")
    location = lookup_server_location(tmp_path)
    assert location == {
        "country": "Germany",
        "country_code": "",
        "flag": "🇩🇪",
        "source": "environment_override",
    }


def test_server_location_is_cached_without_repeated_provider_requests(tmp_path, monkeypatch):
    calls = {"count": 0}

    def lookup():
        calls["count"] += 1
        return {"country": "Netherlands", "country_code": "NL", "flag": "🇳🇱", "source": "server_public_ip"}

    monkeypatch.delenv("ABYSS_LOCATION_FLAG", raising=False)
    monkeypatch.delenv("ABYSS_LOCATION_COUNTRY", raising=False)
    monkeypatch.setattr("app.location._lookup_ipwhois", lookup)

    first = lookup_server_location(tmp_path)
    second = lookup_server_location(tmp_path)
    assert first["country"] == "Netherlands"
    assert second["flag"] == "🇳🇱"
    assert calls["count"] == 1


def test_test_mode_honors_explicit_server_location_overrides(tmp_path, monkeypatch):
    import asyncio
    import os

    os.environ.setdefault("ABYSS_TEST_MODE", "1")
    os.environ.setdefault("DATA_DIR", str(tmp_path))
    import app.main as panel

    monkeypatch.setenv("ABYSS_TEST_MODE", "1")
    monkeypatch.setenv("ABYSS_LOCATION_FLAG", "🇳🇱")
    monkeypatch.setenv("ABYSS_LOCATION_COUNTRY", "Netherlands")
    monkeypatch.setattr(panel, "DATA_DIR", tmp_path)
    monkeypatch.setattr(panel, "DB_PATH", tmp_path / "panel.sqlite3")
    monkeypatch.setattr(panel, "XRAY_CONFIG", tmp_path / "xray.json")
    monkeypatch.setattr(panel, "XRAY_PID_FILE", tmp_path / "xray.pid")
    monkeypatch.setattr(panel, "INBOUNDS_INC", tmp_path / "inbounds.inc")
    monkeypatch.setattr(panel, "xray_proc", None)

    async def fake_start_xray():
        return None

    async def fake_monitor():
        await asyncio.Event().wait()

    monkeypatch.setattr(panel, "start_xray", fake_start_xray)
    monkeypatch.setattr(panel, "monitor", fake_monitor)

    async def run_lifespan():
        async with panel.lifespan(panel.app):
            assert panel.SERVER_LOCATION == {
                "country": "Netherlands",
                "country_code": "",
                "flag": "🇳🇱",
                "source": "environment_override",
            }
            assert panel.ABYSS_LOCATION_FLAG == "🇳🇱"

    asyncio.run(run_lifespan())
