import os
import re
import sqlite3
import subprocess
import sys
from pathlib import Path


PREFIXES = {
    "ws": "ws",
    "httpupgrade": "hu",
    "xhttp_auto": "stream",
    "xhttp_packet_up": "packet",
    "xhttp_stream_up": "stream-up",
    "xhttp_stream_one": "stream-one",
    "trojan_ws": "trojan",
    "vmess_ws": "vmess",
    "ws_alt": "connect",
    "httpupgrade_alt": "upgrade",
    "xhttp_stream_up_alt": "stream-up-alt",
    "xhttp_stream_one_alt": "stream-one-alt",
    "ss_ws": "ss",
}


def test_genpaths_replaces_malformed_persisted_paths_before_nginx_config(tmp_path):
    database = tmp_path / "panel.sqlite3"
    malicious = "/ws/" + ("a" * 24) + '\n}\nserver { listen 9999; }\nlocation /backdoor { }'

    with sqlite3.connect(database) as conn:
        conn.execute("CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        conn.execute(
            "INSERT INTO settings(key,value) VALUES('asset_path:ws',?)",
            (malicious,),
        )
        conn.commit()

    script = Path(__file__).resolve().parents[1] / "scripts" / "genpaths.py"
    env = os.environ.copy()
    env["DATA_DIR"] = str(tmp_path)
    env.pop("RAILWAY_VOLUME_MOUNT_PATH", None)
    result = subprocess.run(
        [sys.executable, str(script)],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert result.returncode == 0, result.stderr

    with sqlite3.connect(database) as conn:
        saved = dict(conn.execute(
            "SELECT substr(key,12),value FROM settings WHERE key LIKE 'asset_path:%'"
        ))

    assert set(saved) == set(PREFIXES)
    assert len(set(saved.values())) == len(PREFIXES)
    for key, prefix in PREFIXES.items():
        assert re.fullmatch(r"/" + re.escape(prefix) + r"/[0-9a-f]{24}", saved[key])

    include = (tmp_path / "inbounds.inc").read_text(encoding="utf-8")
    locations = re.findall(r"^location (?:=|\^~) (\S+) \{$", include, flags=re.MULTILINE)
    assert len(locations) == len(PREFIXES)
    assert set(locations) == set(saved.values())
    assert "server { listen 9999" not in include
    assert "/backdoor" not in include
    assert malicious not in include
