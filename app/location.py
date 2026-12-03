"""Best-effort country estimate for the server's public egress IP.

Only the server calls the GeoIP provider. No subscriber/device IP is sent.
The result is cached locally for 24 hours; administrators can override it
with ABYSS_LOCATION_FLAG and ABYSS_LOCATION_COUNTRY.
"""
from __future__ import annotations

import http.client
import json
import os
import time
from pathlib import Path

_CACHE_NAME = "server-location.json"
_CACHE_TTL = 24 * 60 * 60


def _flag(code: str) -> str:
    code = str(code or "").strip().upper()
    if len(code) != 2 or not code.isalpha():
        return "🌐"
    return "".join(chr(127397 + ord(char)) for char in code)


def _lookup_ipwhois(timeout: float = 2.5) -> dict:
    connection = http.client.HTTPSConnection("ipwho.is", timeout=timeout)
    try:
        connection.request("GET", "/", headers={"Accept": "application/json", "User-Agent": "Void-Server-Location/1.0"})
        response = connection.getresponse()
        if response.status != 200:
            return {}
        payload = json.loads(response.read(32768).decode("utf-8"))
        if not isinstance(payload, dict) or payload.get("success") is not True:
            return {}
        country_code = str(payload.get("country_code") or "").upper()
        country = str(payload.get("country") or "").strip()
        if len(country_code) != 2 or not country:
            return {}
        return {"country": country[:80], "country_code": country_code, "flag": _flag(country_code), "source": "server_public_ip"}
    except (OSError, ValueError, UnicodeDecodeError, http.client.HTTPException):
        return {}
    finally:
        connection.close()


def lookup_server_location(data_dir: str | Path, force: bool = False) -> dict:
    override_flag = os.getenv("ABYSS_LOCATION_FLAG", "").strip()
    override_country = os.getenv("ABYSS_LOCATION_COUNTRY", "").strip()
    if override_flag or override_country:
        return {
            "country": override_country[:80] or "Configured location",
            "country_code": "",
            "flag": override_flag or "🌐",
            "source": "environment_override",
        }

    cache_path = Path(data_dir) / _CACHE_NAME
    now = int(time.time())
    if not force:
        try:
            cached = json.loads(cache_path.read_text(encoding="utf-8"))
            if isinstance(cached, dict) and now - int(cached.get("checked_at", 0)) < _CACHE_TTL:
                location = cached.get("location")
                if isinstance(location, dict) and location.get("country") and location.get("flag"):
                    return location
        except (OSError, ValueError, TypeError):
            pass

    location = _lookup_ipwhois()
    if location:
        try:
            cache_path.parent.mkdir(parents=True, exist_ok=True)
            temporary = cache_path.with_suffix(".tmp")
            temporary.write_text(json.dumps({"checked_at": now, "location": location}, ensure_ascii=False), encoding="utf-8")
            try:
                temporary.chmod(0o600)
            except OSError:
                pass
            temporary.replace(cache_path)
        except OSError:
            pass
        return location
    return {"country": "نامشخص", "country_code": "", "flag": "🌐", "source": "unavailable"}


__all__ = ["lookup_server_location", "_flag"]
