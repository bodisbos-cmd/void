#!/usr/bin/env python3
"""Generate persisted random Nginx transport locations before Nginx starts."""
import os
import re
import secrets
import sqlite3
from pathlib import Path

_raw = os.getenv("DATA_DIR") or os.getenv("RAILWAY_VOLUME_MOUNT_PATH") or "/data"
DATA = Path(_raw)
if not DATA.is_dir():
    raise SystemExit(f"[genpaths] DATA_DIR={_raw} is not a directory; check the Railway volume mount")
DB = DATA / "panel.sqlite3"
INC = DATA / "inbounds.inc"

# Keep these keys, ports, and prefixes in sync with app/main.py PROFILES.
PREFIXES = {
    "ws": (10001, "ws"),
    "httpupgrade": (10002, "hu"),
    "xhttp_auto": (10003, "stream"),
    "xhttp_packet_up": (10004, "packet"),
    "xhttp_stream_up": (10005, "stream-up"),
    "xhttp_stream_one": (10006, "stream-one"),
    "trojan_ws": (10007, "trojan"),
    "vmess_ws": (10008, "vmess"),
    "ws_alt": (10010, "connect"),
    "httpupgrade_alt": (10011, "upgrade"),
    "xhttp_stream_up_alt": (10012, "stream-up-alt"),
    "xhttp_stream_one_alt": (10013, "stream-one-alt"),
    "ss_ws": (10009, "ss"),
}
WS_KEYS = {
    "ws", "httpupgrade", "trojan_ws", "vmess_ws",
    "ws_alt", "httpupgrade_alt", "ss_ws",
}


def main():
    DATA.mkdir(parents=True, exist_ok=True)
    # Create only the settings table when the panel database is brand new.
    # app.main.init_db() creates the rest of the schema on application startup.
    conn = sqlite3.connect(DB, timeout=30)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA busy_timeout=30000")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
        )
        saved = {
            row["key"]: row["value"]
            for row in conn.execute(
                "SELECT key,value FROM settings WHERE key LIKE 'asset_path:%'"
            )
        }
        used_paths = set()
        for key, (_, prefix) in PREFIXES.items():
            setting = "asset_path:" + key
            existing = saved.get(setting)
            expected = r"/" + re.escape(prefix) + r"/[0-9a-f]{24}"
            if not existing or not re.fullmatch(expected, str(existing)) or existing in used_paths:
                generated = "/" + prefix + "/" + secrets.token_hex(12)
                while generated in used_paths:
                    generated = "/" + prefix + "/" + secrets.token_hex(12)
                conn.execute(
                    "INSERT INTO settings(key,value) VALUES(?,?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    (setting, generated),
                )
                saved[setting] = generated
            used_paths.add(saved[setting])
        conn.commit()
        saved = {
            row["key"]: row["value"]
            for row in conn.execute(
                "SELECT key,value FROM settings WHERE key LIKE 'asset_path:%'"
            )
        }
    finally:
        conn.close()

    lines = []
    for key, (port, _) in PREFIXES.items():
        path = saved["asset_path:" + key]
        if key in WS_KEYS:
            lines.append(
                f"location = {path} {{\n"
                f"    proxy_pass http://127.0.0.1:{port};\n"
                f"    include /etc/nginx/ws.inc;\n"
                f"}}"
            )
        else:
            lines.append(
                f"location ^~ {path} {{\n"
                f"    proxy_pass http://127.0.0.1:{port};\n"
                f"    proxy_http_version 1.1;\n"
                f"    proxy_set_header Host $host;\n"
                f"    proxy_set_header Connection \"\";\n"
                f"    proxy_connect_timeout 10s;\n"
                f"    proxy_read_timeout 300s;\n"
                f"    proxy_send_timeout 300s;\n"
                f"    proxy_socket_keepalive on;\n"
                f"    proxy_buffering off;\n"
                f"    proxy_request_buffering off;\n"
                f"}}"
            )

    temporary = INC.with_name(INC.name + ".tmp")
    temporary.write_text("\n".join(lines) + "\n", encoding="utf-8")
    temporary.replace(INC)


if __name__ == "__main__":
    main()
